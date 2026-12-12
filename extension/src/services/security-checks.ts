import { createHash } from "node:crypto";
import {
  DiscoveredEndpoint,
  HttpResponse,
  OpenApiSecuritySchemeRef,
  RequestExecutionErrorCode,
  STATE_CHANGING_METHODS,
} from "../types/api";
import {
  PlannedSecurityCheck,
  SecurityCheckCategory,
  SecurityCheckExecutionResult,
  SecurityCheckId,
  SecurityCheckPlan,
  SecurityEvidenceCode,
  SecurityFinding,
  SecurityObservationIndicator,
  SecurityScanDiagnostic,
  SecurityScanOptions,
  SecuritySeverity,
} from "../types/security";
import { GeneratedTestCase, TestCategory } from "../types/testing";
import { validateLoopbackBaseUrl } from "./loopback-policy";
import { generateDeterministicTests } from "./test-generator";

export const DEFAULT_MAX_PLANNED_SECURITY_CHECKS = 100;
export const SYNTHETIC_CORS_UNTRUSTED_ORIGIN =
  "https://untrusted-origin.example.invalid";

const MAX_INSPECTED_BODY_CHARS = 512 * 1024; // Bound in-memory error scanning to 512 KB

const ALL_SECURITY_CATEGORIES: readonly SecurityCheckCategory[] = [
  "authentication",
  "authorization",
  "input-validation",
  "error-disclosure",
  "security-headers",
  "tls-transport",
];

const SAFE_INPUT_PROBE_CATEGORIES: ReadonlySet<TestCategory> = new Set([
  "missing-required-query",
  "invalid-param-type",
  "invalid-enum-value",
  "missing-body-field",
  "invalid-body-field-type",
  "boundary-numeric-violation",
  "boundary-string-violation",
]);

// Bounded, linear/non-catastrophic patterns evaluated strictly in host memory
const STACK_TRACE_PATTERNS: readonly RegExp[] = [
  /\bat\s+[A-Za-z0-9_$.<>/-]+\s+\([^()\r\n]{1,200}:\d+:\d+\)/,
  /Traceback \(most recent call last\):/,
  /Exception in thread "[^"\r\n]{1,80}"/,
  /UnhandledPromiseRejection/,
];

const DATABASE_ERROR_PATTERNS: readonly RegExp[] = [
  /SQL syntax/i,
  /PostgreSQL query failed/i,
  /PrismaClient(?:KnownRequestError|InitializationError|ValidationError)/,
  /SequelizeDatabaseError/,
  /MongooseError/,
  /syntax error at or near/i,
  /ORA-\d{5}/,
  /SQLite\/JDBCDriver/i,
  /column "[^"\r\n]{1,64}" does not exist/i,
];

const INTERNAL_PATH_PATTERNS: readonly RegExp[] = [
  /\/var\/www\/[A-Za-z0-9._/-]{1,80}/i,
  /[A-Za-z]:\\Users\\[A-Za-z0-9._ -]{1,64}\\/i,
  /\/home\/[A-Za-z0-9._-]{1,40}\//i,
  /\/app\/node_modules\/[A-Za-z0-9._/-]{1,80}/i,
];

const DEV_DEBUG_PATTERNS: readonly RegExp[] = [
  /webpack-internal:\/\//i,
  /__next_error__/,
  /NODE_ENV["'\s:=]+development/i,
  /Whitelabel Error Page/i,
];

const LOGIN_OR_ERROR_BODY_HINTS: readonly RegExp[] = [
  /"error"\s*:/i,
  /\bunauthorized\b/i,
  /\bauthentication required\b/i,
  /\baccess denied\b/i,
  /\bplease log ?in\b/i,
  /\bsign in to\b/i,
  /<form[^>]{0,200}password/i,
];

export function buildDeterministicFindingId(input: {
  workspaceFolder: string;
  endpointId: string;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  evidenceCode: SecurityEvidenceCode;
}): string {
  const digest = createHash("sha256")
    .update(
      `${input.workspaceFolder}\0${input.endpointId}\0${input.checkId}\0${input.category}\0${input.evidenceCode}`
    )
    .digest("hex")
    .slice(0, 20);
  return `secf_${digest}`;
}

export function deduplicateFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const seen = new Map<string, SecurityFinding>();
  for (const f of findings) {
    if (!seen.has(f.findingId)) {
      seen.set(f.findingId, f);
    }
  }
  return Array.from(seen.values());
}

function buildPlanId(
  endpointId: string,
  checkId: SecurityCheckId,
  variant = "default"
): string {
  const digest = createHash("sha256")
    .update(`${endpointId}\0${checkId}\0${variant}`)
    .digest("hex")
    .slice(0, 20);
  return `secp_${digest}`;
}

function isSupportedAuthScheme(scheme: OpenApiSecuritySchemeRef): boolean {
  if (scheme.type === "http") {
    const s = scheme.scheme?.toLowerCase();
    return s === "bearer" || s === "basic";
  }
  if (scheme.type === "apiKey") {
    return scheme.in === "header" || scheme.in === "query";
  }
  return false;
}

function isAuthRequiredForEndpoint(
  endpoint: DiscoveredEndpoint,
  options: SecurityScanOptions
): {
  required: boolean;
  unknownRequirement: boolean;
  reason: string;
  unsupportedOnly: boolean;
  combinedOnly: boolean;
} {
  const userPolicy = options.endpointAuthPolicies?.[endpoint.id];
  if (userPolicy === "public") {
    return {
      required: false,
      unknownRequirement: false,
      reason: "Endpoint explicitly marked public by user policy.",
      unsupportedOnly: false,
      combinedOnly: false,
    };
  }

  const contract = endpoint.openapiContract;
  if (userPolicy === "required") {
    const alts = contract?.securityAlternatives ?? [];
    const combinedOnly = alts.length > 0 && alts.every((g) => g.length > 1);
    const unsupportedOnly =
      alts.length > 0 && !alts.some((g) => g.length === 1 && isSupportedAuthScheme(g[0]));
    return {
      required: true,
      unknownRequirement: false,
      reason: "Authentication enforcement explicitly configured as required.",
      unsupportedOnly: !combinedOnly && unsupportedOnly,
      combinedOnly,
    };
  }

  // Inferred source-code endpoints without OpenAPI contracts have UNKNOWN auth requirements — never assume public
  if (!contract && endpoint.confidence === "inferred") {
    return {
      required: false,
      unknownRequirement: true,
      reason:
        "Inferred source-code endpoint has unknown authentication requirements; mark auth policy explicitly rather than assuming public.",
      unsupportedOnly: false,
      combinedOnly: false,
    };
  }

  if (!contract || contract.securityExplicitlyPublic || !contract.securityRequired) {
    return {
      required: false,
      unknownRequirement: false,
      reason: contract?.securityExplicitlyPublic
        ? "OpenAPI operation allows unauthenticated access (security: [] or anonymous {} alternative)."
        : "OpenAPI operation does not declare mandatory authentication.",
      unsupportedOnly: false,
      combinedOnly: false,
    };
  }

  const alts = contract.securityAlternatives;
  const combinedOnly = alts.length > 0 && alts.every((g) => g.length > 1);
  const anySingleSupported = alts.some(
    (g) => g.length === 1 && isSupportedAuthScheme(g[0])
  );
  return {
    required: true,
    unknownRequirement: false,
    reason: "OpenAPI operation declares required security.",
    unsupportedOnly: !combinedOnly && !anySingleSupported && alts.length > 0,
    combinedOnly,
  };
}

function pickSafeBaselineCase(
  generated: GeneratedTestCase[]
): GeneratedTestCase | undefined {
  return generated.find(
    (tc) => tc.category === "valid-baseline" || tc.category === "smoke-inferred"
  );
}

/**
 * Deterministically plans applicable security checks for discovered workspace endpoints.
 * Performs zero network calls, zero file reads, and zero credential writes.
 */
export function planSecurityChecks(
  endpoints: DiscoveredEndpoint[],
  options: SecurityScanOptions
): SecurityCheckPlan {
  const maxChecks =
    options.maxPlannedChecks && options.maxPlannedChecks > 0
      ? Math.min(Math.floor(options.maxPlannedChecks), DEFAULT_MAX_PLANNED_SECURITY_CHECKS)
      : DEFAULT_MAX_PLANNED_SECURITY_CHECKS;

  const baseCheck = validateLoopbackBaseUrl(options.baseUrl);
  const targetOrigin =
    baseCheck.valid && baseCheck.url ? baseCheck.url.origin : "http://localhost:3000";
  const isLocalHttp = targetOrigin.startsWith("http://");

  const activeCategories = new Set<SecurityCheckCategory>(
    options.categories && options.categories.length > 0
      ? options.categories
      : ALL_SECURITY_CATEGORIES
  );

  const sortedEndpoints = [...endpoints]
    .filter((ep) => ep.workspaceFolder === options.workspaceFolder)
    .sort((a, b) => {
      const ka = `${a.workspaceFolder}\0${a.specId ?? ""}\0${a.path}\0${a.method}\0${a.id}`;
      const kb = `${b.workspaceFolder}\0${b.specId ?? ""}\0${b.path}\0${b.method}\0${b.id}`;
      return ka.localeCompare(kb);
    });

  const checks: PlannedSecurityCheck[] = [];
  const diagnostics: SecurityScanDiagnostic[] = [];
  let planTruncated = false;
  let candidateChecks = 0;
  let candidateApplicableChecks = 0;
  let plannedApplicableChecks = 0;
  const omittedTotalByCategory: Partial<Record<SecurityCheckCategory, number>> = {};
  const omittedApplicableByCategory: Partial<Record<SecurityCheckCategory, number>> = {};

  const pushCheck = (check: PlannedSecurityCheck): boolean => {
    candidateChecks += 1;
    const isApplicableToDenominator = check.applicability !== "not-applicable";
    if (isApplicableToDenominator) {
      candidateApplicableChecks += 1;
    }
    if (checks.length >= maxChecks) {
      planTruncated = true;
      omittedTotalByCategory[check.category] =
        (omittedTotalByCategory[check.category] ?? 0) + 1;
      if (isApplicableToDenominator) {
        omittedApplicableByCategory[check.category] =
          (omittedApplicableByCategory[check.category] ?? 0) + 1;
      }
      return false;
    }
    checks.push(check);
    if (isApplicableToDenominator) {
      plannedApplicableChecks += 1;
    }
    return true;
  };

  let mutatingPlannedSkippedCount = 0;
  let authzUntestedCount = 0;

  for (const endpoint of sortedEndpoints) {
    const mutating = STATE_CHANGING_METHODS.has(endpoint.method);

    if (endpoint.confidence === "inferred") {
      diagnostics.push({
        code: "INFERRED_ENDPOINT_CONSERVATIVE",
        severity: "info",
        endpointId: endpoint.id,
        message: `Endpoint ${endpoint.method} ${endpoint.path} is statically inferred without an OpenAPI contract; security checks are conservative.`,
      });
    }

    const gen = generateDeterministicTests([endpoint], {
      configuredInputsByEndpoint: options.configuredInputsByEndpoint,
    });
    const baselineCase = pickSafeBaselineCase(gen.tests);

    const hasUnresolvedNonAuthInputs = (tc: GeneratedTestCase | undefined): boolean => {
      if (!tc) return false;
      return tc.missingRequiredInputs.some((m) => m.kind !== "auth-credential");
    };

    // 1. Authentication checks
    if (activeCategories.has("authentication")) {
      const authReq = isAuthRequiredForEndpoint(endpoint, options);
      const missingAuthCase = gen.tests.find((t) => t.category === "missing-auth");
      const invalidAuthCase = gen.tests.find((t) => t.category === "invalid-auth");

      const planAuthCheck = (
        checkId: "auth.missing-credentials" | "auth.invalid-credentials",
        tc: GeneratedTestCase | undefined
      ): void => {
        if (authReq.unknownRequirement) {
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "untested",
            applicabilityReason: authReq.reason,
            evidenceCodeIfStatic: "UNKNOWN_AUTH_REQUIREMENT",
            endpointRef: endpoint,
          });
          return;
        }
        if (!authReq.required) {
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "not-applicable",
            applicabilityReason: authReq.reason,
            evidenceCodeIfStatic: "PUBLIC_ENDPOINT_NO_AUTH_REQUIRED",
            endpointRef: endpoint,
          });
          return;
        }
        if (authReq.combinedOnly) {
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "skipped",
            applicabilityReason:
              "Combined multi-scheme OpenAPI authentication requirements are not automatically testable with a single credential.",
            evidenceCodeIfStatic: "COMBINED_AUTH_UNSUPPORTED",
            endpointRef: endpoint,
          });
          return;
        }
        if (authReq.unsupportedOnly) {
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "skipped",
            applicabilityReason:
              "Endpoint uses an unsupported authentication scheme (e.g. OAuth2, OpenID Connect, or cookie API key).",
            evidenceCodeIfStatic: "UNSUPPORTED_AUTH_SCHEME",
            endpointRef: endpoint,
          });
          return;
        }
        if (mutating && !options.allowMutatingMethods) {
          mutatingPlannedSkippedCount += 1;
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: true,
            applicability: "skipped",
            applicabilityReason: `State-changing method ${endpoint.method} is excluded from default security scans.`,
            evidenceCodeIfStatic: "MUTATING_EXCLUDED",
            endpointRef: endpoint,
          });
          return;
        }

        const effectiveCase = tc ?? baselineCase;
        if (hasUnresolvedNonAuthInputs(effectiveCase)) {
          pushCheck({
            planId: buildPlanId(endpoint.id, checkId),
            checkId,
            category: "authentication",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "skipped",
            applicabilityReason:
              "Required path, query, header, or body configuration is missing for this endpoint.",
            evidenceCodeIfStatic: "MISSING_REQUIRED_CONFIG",
            endpointRef: endpoint,
          });
          return;
        }

        pushCheck({
          planId: buildPlanId(endpoint.id, checkId),
          checkId,
          category: "authentication",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "applicable",
          applicabilityReason: authReq.reason,
          probeTestCase: effectiveCase,
          endpointRef: endpoint,
        });
      };

      planAuthCheck("auth.missing-credentials", missingAuthCase);
      planAuthCheck("auth.invalid-credentials", invalidAuthCase);
    }

    // 2. Authorization boundary check (conservative dual-identity prerequisites)
    if (activeCategories.has("authorization")) {
      const dual = options.dualIdentityConfig;
      const hasPrimary = Boolean(dual?.primaryAuth && dual.primaryAuth.type !== "none");
      const hasSecondary = Boolean(dual?.secondaryAuth && dual.secondaryAuth.type !== "none");
      const hasDistinctIdentities = Boolean(dual?.distinctIdentitiesConfirmed);
      const hasDisposable = Boolean(dual?.disposableFixtureConfirmed);
      const hasResourceIds = Boolean(
        dual?.resourceIdsByEndpoint?.[endpoint.id] &&
          Object.keys(dual.resourceIdsByEndpoint[endpoint.id]).length > 0
      );
      const hasOwnership = Boolean(dual?.ownershipMap?.[endpoint.id]);
      const hasAccessPolicy = Boolean(dual?.expectedAccessPolicy?.[endpoint.id]);

      const authzReq = isAuthRequiredForEndpoint(endpoint, options);
      if (authzReq.unknownRequirement) {
        authzUntestedCount += 1;
        pushCheck({
          planId: buildPlanId(endpoint.id, "authz.dual-identity-boundary"),
          checkId: "authz.dual-identity-boundary",
          category: "authorization",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "untested",
          applicabilityReason: authzReq.reason,
          evidenceCodeIfStatic: "UNKNOWN_AUTH_REQUIREMENT",
          endpointRef: endpoint,
        });
      } else if (!authzReq.required) {
        pushCheck({
          planId: buildPlanId(endpoint.id, "authz.dual-identity-boundary"),
          checkId: "authz.dual-identity-boundary",
          category: "authorization",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "not-applicable",
          applicabilityReason:
            "Authorization boundary testing requires an authenticated access-controlled endpoint.",
          evidenceCodeIfStatic: "PUBLIC_ENDPOINT_NO_AUTH_REQUIRED",
          endpointRef: endpoint,
        });
      } else if (
        !hasPrimary ||
        !hasSecondary ||
        !hasDistinctIdentities ||
        !hasDisposable ||
        !hasResourceIds ||
        !hasOwnership ||
        !hasAccessPolicy
      ) {
        authzUntestedCount += 1;
        const missingIdentity = !hasPrimary || !hasSecondary || !hasDistinctIdentities;
        pushCheck({
          planId: buildPlanId(endpoint.id, "authz.dual-identity-boundary"),
          checkId: "authz.dual-identity-boundary",
          category: "authorization",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "untested",
          applicabilityReason: missingIdentity
            ? "Requires two explicitly configured distinct local test identities and disposable fixture confirmation."
            : "Requires explicit user-supplied resource IDs, resource ownership metadata, and expected access policy.",
          evidenceCodeIfStatic: missingIdentity
            ? "DUAL_IDENTITY_CONFIG_MISSING"
            : "AUTHZ_OWNERSHIP_POLICY_MISSING",
          endpointRef: endpoint,
        });
      } else {
        // Active dual-identity cross-account probing is intentionally deferred unless dedicated dual-session runner is approved
        authzUntestedCount += 1;
        pushCheck({
          planId: buildPlanId(endpoint.id, "authz.dual-identity-boundary"),
          checkId: "authz.dual-identity-boundary",
          category: "authorization",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "untested",
          applicabilityReason:
            "Dual-identity authorization probing is deferred to preserve strict single-identity origin-scoped SecretStorage isolation.",
          evidenceCodeIfStatic: "AUTHZ_OWNERSHIP_POLICY_MISSING",
          endpointRef: endpoint,
        });
      }
    }

    // 3. Input validation check (reuses bounded deterministic Phase 3B negative cases)
    if (activeCategories.has("input-validation")) {
      const negativeCandidates = gen.tests.filter((tc) =>
        SAFE_INPUT_PROBE_CATEGORIES.has(tc.category)
      );

      if (!endpoint.openapiContract || negativeCandidates.length === 0) {
        pushCheck({
          planId: buildPlanId(endpoint.id, "validation.negative-contract"),
          checkId: "validation.negative-contract",
          category: "input-validation",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "not-applicable",
          applicabilityReason: endpoint.openapiContract
            ? "OpenAPI contract declares no testable input validation constraints for safe negative probes."
            : "Endpoint was statically inferred without an OpenAPI validation contract.",
          endpointRef: endpoint,
        });
      } else if (mutating && !options.allowMutatingMethods) {
        mutatingPlannedSkippedCount += 1;
        pushCheck({
          planId: buildPlanId(endpoint.id, "validation.negative-contract"),
          checkId: "validation.negative-contract",
          category: "input-validation",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: true,
          applicability: "skipped",
          applicabilityReason: `State-changing method ${endpoint.method} is excluded from default security scans.`,
          evidenceCodeIfStatic: "MUTATING_EXCLUDED",
          endpointRef: endpoint,
        });
      } else {
        const readyNegative = negativeCandidates.find(
          (tc) => !hasUnresolvedNonAuthInputs(tc)
        );
        if (!readyNegative) {
          pushCheck({
            planId: buildPlanId(endpoint.id, "validation.negative-contract"),
            checkId: "validation.negative-contract",
            category: "input-validation",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "skipped",
            applicabilityReason:
              "Required endpoint configuration is missing before sending negative input validation probes.",
            evidenceCodeIfStatic: "MISSING_REQUIRED_CONFIG",
            endpointRef: endpoint,
          });
        } else {
          pushCheck({
            planId: buildPlanId(endpoint.id, "validation.negative-contract"),
            checkId: "validation.negative-contract",
            category: "input-validation",
            endpointId: endpoint.id,
            workspaceFolder: endpoint.workspaceFolder,
            method: endpoint.method,
            pathTemplate: endpoint.path,
            mutatingMethod: mutating,
            applicability: "applicable",
            applicabilityReason: `Reuses deterministic negative test "${readyNegative.category}".`,
            probeTestCase: readyNegative,
            endpointRef: endpoint,
          });
        }
      }
    }

    // 4. Error disclosure check (passive inspection on captured responses or single safe baseline)
    if (activeCategories.has("error-disclosure")) {
      if (mutating && !options.allowMutatingMethods) {
        mutatingPlannedSkippedCount += 1;
        pushCheck({
          planId: buildPlanId(endpoint.id, "error.sensitive-disclosure"),
          checkId: "error.sensitive-disclosure",
          category: "error-disclosure",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: true,
          applicability: "skipped",
          applicabilityReason: `State-changing method ${endpoint.method} is excluded unless explicitly enabled.`,
          evidenceCodeIfStatic: "MUTATING_EXCLUDED",
          endpointRef: endpoint,
        });
      } else if (hasUnresolvedNonAuthInputs(baselineCase)) {
        pushCheck({
          planId: buildPlanId(endpoint.id, "error.sensitive-disclosure"),
          checkId: "error.sensitive-disclosure",
          category: "error-disclosure",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "skipped",
          applicabilityReason:
            "Missing required endpoint input parameters prevent safe error-disclosure probing.",
          evidenceCodeIfStatic: "MISSING_REQUIRED_CONFIG",
          endpointRef: endpoint,
        });
      } else {
        pushCheck({
          planId: buildPlanId(endpoint.id, "error.sensitive-disclosure"),
          checkId: "error.sensitive-disclosure",
          category: "error-disclosure",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "applicable",
          applicabilityReason:
            "Inspects captured response payloads in temporary memory for stack trace, DB, path, or debug indicators.",
          probeTestCase: baselineCase,
          endpointRef: endpoint,
        });
      }
    }

    // 5. Security headers & CORS check
    if (activeCategories.has("security-headers")) {
      if (mutating && !options.allowMutatingMethods) {
        mutatingPlannedSkippedCount += 1;
        pushCheck({
          planId: buildPlanId(endpoint.id, "headers.transport-and-cors"),
          checkId: "headers.transport-and-cors",
          category: "security-headers",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: true,
          applicability: "skipped",
          applicabilityReason: `State-changing method ${endpoint.method} is excluded unless explicitly enabled.`,
          evidenceCodeIfStatic: "MUTATING_EXCLUDED",
          endpointRef: endpoint,
        });
      } else if (hasUnresolvedNonAuthInputs(baselineCase)) {
        pushCheck({
          planId: buildPlanId(endpoint.id, "headers.transport-and-cors"),
          checkId: "headers.transport-and-cors",
          category: "security-headers",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "skipped",
          applicabilityReason:
            "Missing required endpoint input parameters prevent header inspection.",
          evidenceCodeIfStatic: "MISSING_REQUIRED_CONFIG",
          endpointRef: endpoint,
        });
      } else {
        pushCheck({
          planId: buildPlanId(endpoint.id, "headers.transport-and-cors"),
          checkId: "headers.transport-and-cors",
          category: "security-headers",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "applicable",
          applicabilityReason:
            "Evaluates response headers contextually using media type, authentication scope, and local development rules.",
          probeTestCase: baselineCase,
          endpointRef: endpoint,
        });
      }
    }

    // 6. TLS transport behavior check
    if (activeCategories.has("tls-transport")) {
      if (isLocalHttp) {
        pushCheck({
          planId: buildPlanId(endpoint.id, "tls.transport-hygiene"),
          checkId: "tls.transport-hygiene",
          category: "tls-transport",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "not-applicable",
          applicabilityReason:
            "Target uses plain local HTTP loopback transport; HTTPS/TLS verification and HSTS do not apply.",
          evidenceCodeIfStatic: "LOCAL_HTTP_PLAIN_TRANSPORT",
          endpointRef: endpoint,
        });
      } else {
        pushCheck({
          planId: buildPlanId(endpoint.id, "tls.transport-hygiene"),
          checkId: "tls.transport-hygiene",
          category: "tls-transport",
          endpointId: endpoint.id,
          workspaceFolder: endpoint.workspaceFolder,
          method: endpoint.method,
          pathTemplate: endpoint.path,
          mutatingMethod: mutating,
          applicability: "applicable",
          applicabilityReason:
            "Observes strict TLS certificate verification and hostname identity checks over HTTPS loopback.",
          probeTestCase: baselineCase,
          endpointRef: endpoint,
        });
      }
    }
  }

  if (planTruncated) {
    diagnostics.push({
      code: "SCAN_LIMIT_CHECK_CAP",
      severity: "warning",
      message: `Security check plan reached limit (${maxChecks} checks); remaining checks were not planned.`,
    });
  }
  if (mutatingPlannedSkippedCount > 0) {
    diagnostics.push({
      code: "MUTATING_CHECKS_EXCLUDED",
      severity: "info",
      message: `Excluded ${mutatingPlannedSkippedCount} security check(s) on state-changing HTTP methods by default.`,
    });
  }
  if (authzUntestedCount > 0) {
    diagnostics.push({
      code: "AUTHZ_UNTESTED_MISSING_CONFIG",
      severity: "info",
      message: `${authzUntestedCount} authorization boundary check(s) marked untested due to missing dual-identity, ownership, or access-policy configuration.`,
    });
  }
  if (isLocalHttp && activeCategories.has("tls-transport")) {
    diagnostics.push({
      code: "TLS_LOCAL_CONTEXT",
      severity: "info",
      message:
        "Local HTTP development origin detected; HSTS and TLS certificate enforcement are treated as non-applicable context observations.",
    });
  }

  const omittedDueToLimits = Math.max(0, candidateChecks - checks.length);
  const omittedApplicableChecks = Math.max(
    0,
    candidateApplicableChecks - plannedApplicableChecks
  );

  return {
    plannedAt: new Date().toISOString(),
    workspaceFolder: options.workspaceFolder,
    targetOrigin,
    candidateChecks,
    candidateApplicableChecks,
    omittedDueToLimits,
    omittedApplicableChecks,
    omittedTotalByCategory:
      Object.keys(omittedTotalByCategory).length > 0
        ? omittedTotalByCategory
        : undefined,
    omittedApplicableByCategory:
      Object.keys(omittedApplicableByCategory).length > 0
        ? omittedApplicableByCategory
        : undefined,
    checks,
    planTruncated,
    diagnostics,
  };
}

function getHeaderCaseInsensitive(
  headers: Record<string, string>,
  headerName: string
): string | undefined {
  const lower = headerName.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      const desc = Object.getOwnPropertyDescriptor(headers, key);
      if (desc && typeof desc.value === "string") {
        return desc.value;
      }
    }
  }
  return undefined;
}

export function evaluateAuthProbeResponse(params: {
  check: PlannedSecurityCheck;
  response: HttpResponse;
  durationMs: number;
  timestamp?: string;
}): {
  result: SecurityCheckExecutionResult;
  finding?: SecurityFinding;
} {
  const { check, response, durationMs } = params;
  const ts = params.timestamp ?? new Date().toISOString();
  const status = response.status;

  if (status === 401 || status === 403) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "passed",
        executedNetworkRequest: true,
        conclusive: true,
        evidenceCodes: ["AUTH_REJECTED_401_403"],
        observations: [{ code: "AUTH_REJECTED_401_403", count: 1 }],
        findingIds: [],
        httpStatus: status,
        durationMs,
        note: `Endpoint rejected unauthenticated/invalid request with HTTP ${status}.`,
      },
    };
  }

  if (status >= 300 && status <= 399) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "inconclusive",
        executedNetworkRequest: true,
        conclusive: false,
        confidence: "informational",
        evidenceCodes: ["AUTH_REDIRECT_3XX"],
        observations: [{ code: "AUTH_REDIRECT_3XX", count: 1 }],
        findingIds: [],
        httpStatus: status,
        durationMs,
        note: `Endpoint returned HTTP ${status} redirect without executing protected handler directly.`,
      },
    };
  }

  if (status === 404) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "inconclusive",
        executedNetworkRequest: true,
        conclusive: false,
        confidence: "informational",
        evidenceCodes: ["AUTH_NOT_FOUND_404"],
        observations: [{ code: "AUTH_NOT_FOUND_404", count: 1 }],
        findingIds: [],
        httpStatus: status,
        durationMs,
        note: "Endpoint returned HTTP 404; authentication enforcement could not be confirmed.",
      },
    };
  }

  if (status >= 500) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "inconclusive",
        executedNetworkRequest: true,
        conclusive: false,
        confidence: "informational",
        evidenceCodes: ["AUTH_SERVER_ERROR_5XX"],
        observations: [{ code: "AUTH_SERVER_ERROR_5XX", count: 1 }],
        findingIds: [],
        httpStatus: status,
        durationMs,
        note: `Endpoint returned HTTP ${status}; authentication result is inconclusive.`,
      },
    };
  }

  if (status >= 200 && status <= 299) {
    const sample = response.bodyText.slice(0, 64 * 1024);
    const looksLikeLoginOrAppError = LOGIN_OR_ERROR_BODY_HINTS.some((rx) =>
      rx.test(sample)
    );

    if (looksLikeLoginOrAppError) {
      return {
        result: {
          planId: check.planId,
          checkId: check.checkId,
          category: check.category,
          endpointId: check.endpointId,
          method: check.method,
          pathTemplate: check.pathTemplate,
          outcome: "inconclusive",
          executedNetworkRequest: true,
          conclusive: false,
          confidence: "informational",
          evidenceCodes: ["UNAUTHENTICATED_LOGIN_OR_ERROR_2XX"],
          observations: [{ code: "UNAUTHENTICATED_LOGIN_OR_ERROR_2XX", count: 1 }],
          findingIds: [],
          httpStatus: status,
          durationMs,
          note: `Endpoint returned HTTP ${status} with login or application error content rather than verified protected resource data.`,
        },
      };
    }

    const findingId = buildDeterministicFindingId({
      workspaceFolder: check.workspaceFolder,
      endpointId: check.endpointId,
      checkId: check.checkId,
      category: "authentication",
      evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
    });

    const finding: SecurityFinding = {
      findingId,
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "authentication",
      outcome: "finding",
      severity: "medium",
      confidence: "suspected",
      evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
      observations: [{ code: "UNAUTHENTICATED_2XX_OBSERVED", count: 1 }],
      httpStatus: status,
      explanation: `Probe (${check.checkId}) received HTTP ${status} on an endpoint marked as requiring authentication without proof of rejection.`,
      recommendation:
        "Verify whether authentication middleware runs before business logic and enforce HTTP 401/403 rejection when valid credentials are absent or invalid.",
      localDevContext:
        "HTTP 2xx alone does not prove an exploitable bypass; verify whether the endpoint serves intentionally public data or a local dev auth mock.",
      timestamp: ts,
    };

    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "finding",
        executedNetworkRequest: true,
        conclusive: false,
        severity: finding.severity,
        confidence: finding.confidence,
        evidenceCodes: ["UNAUTHENTICATED_2XX_OBSERVED"],
        observations: finding.observations,
        findingIds: [findingId],
        httpStatus: status,
        durationMs,
        note: `Unexpected HTTP ${status} without accepted credentials; manual verification recommended.`,
      },
      finding,
    };
  }

  return {
    result: {
      planId: check.planId,
      checkId: check.checkId,
      category: check.category,
      endpointId: check.endpointId,
      method: check.method,
      pathTemplate: check.pathTemplate,
      outcome: "inconclusive",
      executedNetworkRequest: true,
      conclusive: false,
      evidenceCodes: ["AUTH_SERVER_ERROR_5XX"],
      observations: [],
      findingIds: [],
      httpStatus: status,
      durationMs,
      note: `Observed HTTP ${status} during authentication check.`,
    },
  };
}

export function evaluateInputValidationProbeResponse(params: {
  check: PlannedSecurityCheck;
  response: HttpResponse;
  durationMs: number;
  timestamp?: string;
}): {
  result: SecurityCheckExecutionResult;
  finding?: SecurityFinding;
} {
  const { check, response, durationMs } = params;
  const ts = params.timestamp ?? new Date().toISOString();
  const status = response.status;

  if (status === 400 || status === 422) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "passed",
        executedNetworkRequest: true,
        conclusive: true,
        evidenceCodes: ["VALIDATION_4XX_OBSERVED"],
        observations: [{ code: "VALIDATION_4XX_OBSERVED", count: 1 }],
        findingIds: [],
        httpStatus: status,
        durationMs,
        note: `Endpoint rejected invalid contract input cleanly with HTTP ${status}.`,
      },
    };
  }

  if (status >= 500) {
    const findingId = buildDeterministicFindingId({
      workspaceFolder: check.workspaceFolder,
      endpointId: check.endpointId,
      checkId: check.checkId,
      category: "input-validation",
      evidenceCode: "INPUT_VALIDATION_5XX_CRASH",
    });

    const finding: SecurityFinding = {
      findingId,
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "input-validation",
      outcome: "finding",
      severity: "low",
      confidence: "suspected",
      evidenceCode: "INPUT_VALIDATION_5XX_CRASH",
      observations: [{ code: "INPUT_VALIDATION_5XX_CRASH", count: 1 }],
      httpStatus: status,
      explanation: `Safe negative contract probe received HTTP ${status} instead of controlled client validation rejection (400/422).`,
      recommendation:
        "Validate request parameters and JSON bodies before business execution and return structured 4xx validation errors instead of unhandled 5xx errors.",
      localDevContext:
        "HTTP 5xx indicates a potential error-handling weakness rather than proof of exploitability.",
      timestamp: ts,
    };

    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "finding",
        executedNetworkRequest: true,
        conclusive: true,
        severity: finding.severity,
        confidence: finding.confidence,
        evidenceCodes: ["INPUT_VALIDATION_5XX_CRASH"],
        observations: finding.observations,
        findingIds: [findingId],
        httpStatus: status,
        durationMs,
        note: `Input validation probe triggered HTTP ${status}.`,
      },
      finding,
    };
  }

  const hasDoc4xx =
    check.endpointRef?.openapiContract?.responses.some(
      (r) => r.statusCode === 400 || r.statusCode === 422
    ) ?? false;

  const code: SecurityEvidenceCode =
    status >= 200 && status <= 299
      ? "UNEXPECTED_INVALID_INPUT_2XX"
      : "VALIDATION_BEHAVIOR_UNDOCUMENTED";

  return {
    result: {
      planId: check.planId,
      checkId: check.checkId,
      category: check.category,
      endpointId: check.endpointId,
      method: check.method,
      pathTemplate: check.pathTemplate,
      outcome: "inconclusive",
      executedNetworkRequest: true,
      conclusive: false,
      confidence: "informational",
      evidenceCodes: [code],
      observations: [{ code, count: 1 }],
      findingIds: [],
      httpStatus: status,
      durationMs,
      note:
        status >= 200 && status <= 299
          ? hasDoc4xx
            ? `Endpoint returned HTTP ${status} despite contract validation constraints and documented 400/422 responses.`
            : `Endpoint returned HTTP ${status} on invalid-input probe; server may treat field as optional or apply defaults.`
          : `Endpoint returned HTTP ${status} during input validation probe.`,
    },
  };
}

export function evaluateErrorDisclosureResponse(params: {
  check: PlannedSecurityCheck;
  responses: HttpResponse[];
  executedNetworkRequest: boolean;
  durationMs: number;
  timestamp?: string;
}): {
  result: SecurityCheckExecutionResult;
  findings: SecurityFinding[];
} {
  const { check, responses, executedNetworkRequest, durationMs } = params;
  const ts = params.timestamp ?? new Date().toISOString();

  if (responses.length === 0) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "inconclusive",
        executedNetworkRequest,
        conclusive: false,
        evidenceCodes: [],
        observations: [],
        findingIds: [],
        httpStatus: null,
        durationMs,
        note: "No response payload available to inspect for error disclosure.",
      },
      findings: [],
    };
  }

  let stackCount = 0;
  let dbCount = 0;
  let pathCount = 0;
  let debugCount = 0;
  let representativeStatus = responses[0].status;

  for (const res of responses) {
    const sample = res.bodyText.slice(0, MAX_INSPECTED_BODY_CHARS);
    if (!sample) continue;

    if (STACK_TRACE_PATTERNS.some((rx) => rx.test(sample))) {
      stackCount += 1;
      representativeStatus = res.status;
    }
    if (DATABASE_ERROR_PATTERNS.some((rx) => rx.test(sample))) {
      dbCount += 1;
      representativeStatus = res.status;
    }
    if (INTERNAL_PATH_PATTERNS.some((rx) => rx.test(sample))) {
      pathCount += 1;
      representativeStatus = res.status;
    }
    if (DEV_DEBUG_PATTERNS.some((rx) => rx.test(sample))) {
      debugCount += 1;
      representativeStatus = res.status;
    }
  }

  const observations: SecurityObservationIndicator[] = [];
  if (stackCount > 0) observations.push({ code: "STACK_TRACE_INDICATOR", count: stackCount });
  if (dbCount > 0) observations.push({ code: "DATABASE_ERROR_INDICATOR", count: dbCount });
  if (pathCount > 0) observations.push({ code: "INTERNAL_PATH_INDICATOR", count: pathCount });
  if (debugCount > 0) observations.push({ code: "DEVELOPMENT_DEBUG_INDICATOR", count: debugCount });

  if (observations.length === 0) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "passed",
        executedNetworkRequest,
        conclusive: true,
        evidenceCodes: ["NO_ERROR_DISCLOSURE_INDICATORS"],
        observations: [{ code: "NO_ERROR_DISCLOSURE_INDICATORS", count: responses.length }],
        findingIds: [],
        httpStatus: representativeStatus,
        durationMs,
        note: "Inspected responses did not exhibit stack trace, ORM/SQL, or internal path disclosure indicators.",
      },
      findings: [],
    };
  }

  const primaryCode: SecurityEvidenceCode =
    dbCount > 0
      ? "DATABASE_ERROR_INDICATOR"
      : stackCount > 0
      ? "STACK_TRACE_INDICATOR"
      : pathCount > 0
      ? "INTERNAL_PATH_INDICATOR"
      : "DEVELOPMENT_DEBUG_INDICATOR";

  const severity: SecuritySeverity = dbCount > 0 ? "medium" : "low";
  const findingId = buildDeterministicFindingId({
    workspaceFolder: check.workspaceFolder,
    endpointId: check.endpointId,
    checkId: check.checkId,
    category: "error-disclosure",
    evidenceCode: primaryCode,
  });

  const finding: SecurityFinding = {
    findingId,
    endpointId: check.endpointId,
    endpointPath: check.pathTemplate,
    method: check.method,
    checkId: check.checkId,
    category: "error-disclosure",
    outcome: "finding",
    severity,
    confidence: dbCount > 0 ? "suspected" : "informational",
    evidenceCode: primaryCode,
    observations,
    httpStatus: representativeStatus,
    explanation: `Response inspection detected technical diagnostic indicators (${observations
      .map((o) => o.code)
      .join(", ")}). Raw matched content is omitted to prevent leakage.`,
    recommendation:
      "Configure production error handling to return opaque error codes and suppress stack traces, database details, and filesystem paths.",
    localDevContext:
      "Local development servers frequently include stack frames and workspace paths by default; verify behavior under a production build before treating as a production issue.",
    timestamp: ts,
  };

  return {
    result: {
      planId: check.planId,
      checkId: check.checkId,
      category: check.category,
      endpointId: check.endpointId,
      method: check.method,
      pathTemplate: check.pathTemplate,
      outcome: "finding",
      executedNetworkRequest,
      conclusive: finding.confidence !== "suspected",
      severity: finding.severity,
      confidence: finding.confidence,
      evidenceCodes: observations.map((o) => o.code),
      observations,
      findingIds: [findingId],
      httpStatus: representativeStatus,
      durationMs,
      note: `Detected ${observations.map((o) => `${o.code}(${o.count})`).join(", ")} without persisting raw snippets.`,
    },
    findings: [finding],
  };
}

export function evaluateSecurityHeadersResponse(params: {
  check: PlannedSecurityCheck;
  response: HttpResponse;
  targetOrigin: string;
  isSensitiveAuthenticated: boolean;
  executedNetworkRequest: boolean;
  durationMs: number;
  corsProbeOrigin?: string;
  timestamp?: string;
}): {
  result: SecurityCheckExecutionResult;
  findings: SecurityFinding[];
} {
  const {
    check,
    response,
    targetOrigin,
    isSensitiveAuthenticated,
    executedNetworkRequest,
    durationMs,
  } = params;
  const ts = params.timestamp ?? new Date().toISOString();
  const isLocalHttp = targetOrigin.startsWith("http://");

  const findings: SecurityFinding[] = [];
  const evidenceCodes: SecurityEvidenceCode[] = [];
  const observations: SecurityObservationIndicator[] = [];

  if (isLocalHttp) {
    evidenceCodes.push("LOCAL_HTTP_HSTS_NOT_APPLICABLE");
  }

  const contentType = (
    getHeaderCaseInsensitive(response.headers, "content-type") ??
    response.contentType ??
    ""
  ).toLowerCase();
  const nosniff = getHeaderCaseInsensitive(response.headers, "x-content-type-options");
  const isJsonOnlyResponse =
    contentType.includes("application/json") || contentType.includes("+json");
  const isBrowserDocumentType =
    contentType.includes("text/html") ||
    contentType.includes("javascript") ||
    contentType.includes("text/plain");

  if (
    response.status !== 204 &&
    !isJsonOnlyResponse &&
    isBrowserDocumentType &&
    (!nosniff || !nosniff.toLowerCase().includes("nosniff"))
  ) {
    const code: SecurityEvidenceCode = "MISSING_X_CONTENT_TYPE_OPTIONS";
    evidenceCodes.push(code);
    observations.push({ code, count: 1 });
    findings.push({
      findingId: buildDeterministicFindingId({
        workspaceFolder: check.workspaceFolder,
        endpointId: check.endpointId,
        checkId: check.checkId,
        category: "security-headers",
        evidenceCode: code,
      }),
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "security-headers",
      outcome: "finding",
      severity: "low",
      confidence: "confirmed",
      evidenceCode: code,
      observations: [{ code, count: 1 }],
      httpStatus: response.status,
      explanation:
        "Non-JSON/document response lacks X-Content-Type-Options: nosniff, which prevents MIME-type sniffing in browsers.",
      recommendation:
        "Set X-Content-Type-Options: nosniff on responses that may be rendered or sniffed by browsers.",
      localDevContext:
        "API endpoints returning strict application/json are excluded from mandatory browser header noise.",
      timestamp: ts,
    });
  }

  // Evaluate Cache-Control only on explicitly identified sensitive authenticated responses
  if (isSensitiveAuthenticated && response.status >= 200 && response.status <= 299) {
    const cacheControl = (
      getHeaderCaseInsensitive(response.headers, "cache-control") ?? ""
    ).toLowerCase();
    const hasSafeCacheDirective =
      cacheControl.includes("no-store") || cacheControl.includes("private");
    if (!hasSafeCacheDirective) {
      const code: SecurityEvidenceCode = "SENSITIVE_CACHE_CONTROL_WEAK";
      evidenceCodes.push(code);
      observations.push({ code, count: 1 });
      findings.push({
        findingId: buildDeterministicFindingId({
          workspaceFolder: check.workspaceFolder,
          endpointId: check.endpointId,
          checkId: check.checkId,
          category: "security-headers",
          evidenceCode: code,
        }),
        endpointId: check.endpointId,
        endpointPath: check.pathTemplate,
        method: check.method,
        checkId: check.checkId,
        category: "security-headers",
        outcome: "finding",
        severity: "low",
        confidence: "suspected",
        evidenceCode: code,
        observations: [{ code, count: 1 }],
        httpStatus: response.status,
        explanation:
          "Sensitive authenticated endpoint response does not include Cache-Control: no-store or private directives.",
        recommendation:
          "Add Cache-Control: no-store on responses carrying sensitive authenticated user or account data.",
        localDevContext:
          "Required only where shared caches or browser history could retain sensitive authenticated payloads.",
        timestamp: ts,
      });
    }
  }

  // Evaluate CORS headers conservatively
  const acao = getHeaderCaseInsensitive(response.headers, "access-control-allow-origin");
  const acac = getHeaderCaseInsensitive(response.headers, "access-control-allow-credentials");
  const probeOrigin = params.corsProbeOrigin ?? SYNTHETIC_CORS_UNTRUSTED_ORIGIN;

  if (
    acao &&
    acao.trim().toLowerCase() === probeOrigin.toLowerCase() &&
    acac?.trim().toLowerCase() === "true"
  ) {
    const code: SecurityEvidenceCode = "PERMISSIVE_CORS_WITH_CREDENTIALS";
    evidenceCodes.push(code);
    observations.push({ code, count: 1 });
    findings.push({
      findingId: buildDeterministicFindingId({
        workspaceFolder: check.workspaceFolder,
        endpointId: check.endpointId,
        checkId: check.checkId,
        category: "security-headers",
        evidenceCode: code,
      }),
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "security-headers",
      outcome: "finding",
      severity: "medium",
      confidence: "suspected",
      evidenceCode: code,
      observations: [{ code, count: 1 }],
      httpStatus: response.status,
      explanation:
        "Response reflected the synthetic untrusted Origin header alongside Access-Control-Allow-Credentials: true.",
      recommendation:
        "Validate request Origin against an explicit trusted allowlist before echoing Access-Control-Allow-Origin with credentials enabled.",
      localDevContext:
        "Actual cross-origin exposure depends on ambient browser credentials (cookies or HTTP auth) and local dev CORS middleware settings.",
      timestamp: ts,
    });
  } else if (acao?.trim() === "*" && isSensitiveAuthenticated) {
    const code: SecurityEvidenceCode = "CORS_WILDCARD_ALLOW_ORIGIN";
    evidenceCodes.push(code);
    observations.push({ code, count: 1 });
    findings.push({
      findingId: buildDeterministicFindingId({
        workspaceFolder: check.workspaceFolder,
        endpointId: check.endpointId,
        checkId: check.checkId,
        category: "security-headers",
        evidenceCode: code,
      }),
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "security-headers",
      outcome: "finding",
      severity: "informational",
      confidence: "informational",
      evidenceCode: code,
      observations: [{ code, count: 1 }],
      httpStatus: response.status,
      explanation:
        "Sensitive authenticated endpoint sets Access-Control-Allow-Origin: * (browsers do not attach credentials with wildcard CORS).",
      recommendation:
        "Restrict CORS origins explicitly if cross-origin browser requests are unintended.",
      localDevContext:
        "Public JSON APIs often intentionally use wildcard CORS; severity is informational here.",
      timestamp: ts,
    });
  }

  if (findings.length === 0) {
    evidenceCodes.push("HEADERS_CONTEXT_ACCEPTABLE");
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "passed",
        executedNetworkRequest,
        conclusive: true,
        evidenceCodes,
        observations: [{ code: "HEADERS_CONTEXT_ACCEPTABLE", count: 1 }],
        findingIds: [],
        httpStatus: response.status,
        durationMs,
        note: "Response headers satisfied context-aware API/browser applicability checks.",
      },
      findings: [],
    };
  }

  const maxSev = findings[0].severity;
  return {
    result: {
      planId: check.planId,
      checkId: check.checkId,
      category: check.category,
      endpointId: check.endpointId,
      method: check.method,
      pathTemplate: check.pathTemplate,
      outcome: "finding",
      executedNetworkRequest,
      conclusive: findings.some((f) => f.confidence === "confirmed"),
      severity: maxSev,
      confidence: findings[0].confidence,
      evidenceCodes,
      observations,
      findingIds: findings.map((f) => f.findingId),
      httpStatus: response.status,
      durationMs,
      note: `Recorded ${findings.length} contextual header observation(s).`,
    },
    findings,
  };
}

export function evaluateTlsTransportObservation(params: {
  check: PlannedSecurityCheck;
  targetOrigin: string;
  transportErrorCode?: RequestExecutionErrorCode;
  transportSuccess: boolean;
  httpStatus: number | null;
  executedNetworkRequest: boolean;
  durationMs: number;
  timestamp?: string;
}): {
  result: SecurityCheckExecutionResult;
  finding?: SecurityFinding;
} {
  const {
    check,
    targetOrigin,
    transportErrorCode,
    transportSuccess,
    httpStatus,
    executedNetworkRequest,
    durationMs,
  } = params;
  const ts = params.timestamp ?? new Date().toISOString();

  if (targetOrigin.startsWith("http://")) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "not-applicable",
        executedNetworkRequest,
        conclusive: false,
        evidenceCodes: ["LOCAL_HTTP_PLAIN_TRANSPORT"],
        observations: [{ code: "LOCAL_HTTP_PLAIN_TRANSPORT", count: 1 }],
        findingIds: [],
        httpStatus,
        durationMs,
        note: "Plain local HTTP loopback target; TLS check is not applicable.",
      },
    };
  }

  if (transportErrorCode === "TLS_ERROR") {
    const code: SecurityEvidenceCode = "TLS_VERIFICATION_FAILED";
    const findingId = buildDeterministicFindingId({
      workspaceFolder: check.workspaceFolder,
      endpointId: check.endpointId,
      checkId: check.checkId,
      category: "tls-transport",
      evidenceCode: code,
    });

    const finding: SecurityFinding = {
      findingId,
      endpointId: check.endpointId,
      endpointPath: check.pathTemplate,
      method: check.method,
      checkId: check.checkId,
      category: "tls-transport",
      outcome: "finding",
      severity: "low",
      confidence: "confirmed",
      evidenceCode: code,
      observations: [{ code, count: 1 }],
      httpStatus: null,
      explanation:
        "Strict TLS certificate or hostname identity verification rejected the HTTPS loopback endpoint.",
      recommendation:
        "Ensure local HTTPS uses a valid certificate matching the exact loopback hostname or configure a trusted CA without disabling TLS verification.",
      localDevContext:
        "Self-signed or mismatched local development certificates are expected to fail strict TLS checks and do not by themselves prove an exploitable flaw.",
      timestamp: ts,
    };

    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "finding",
        executedNetworkRequest,
        conclusive: true,
        severity: finding.severity,
        confidence: finding.confidence,
        evidenceCodes: [code],
        observations: finding.observations,
        findingIds: [findingId],
        httpStatus: null,
        transportErrorCode,
        durationMs,
        note: "HTTPS loopback target failed strict TLS certificate/hostname verification.",
      },
      finding,
    };
  }

  if (transportSuccess) {
    return {
      result: {
        planId: check.planId,
        checkId: check.checkId,
        category: check.category,
        endpointId: check.endpointId,
        method: check.method,
        pathTemplate: check.pathTemplate,
        outcome: "passed",
        executedNetworkRequest,
        conclusive: true,
        evidenceCodes: ["HTTPS_TLS_VERIFIED"],
        observations: [{ code: "HTTPS_TLS_VERIFIED", count: 1 }],
        findingIds: [],
        httpStatus,
        durationMs,
        note: "HTTPS loopback connection passed strict TLS certificate and hostname verification.",
      },
    };
  }

  return {
    result: {
      planId: check.planId,
      checkId: check.checkId,
      category: check.category,
      endpointId: check.endpointId,
      method: check.method,
      pathTemplate: check.pathTemplate,
      outcome: "error",
      executedNetworkRequest,
      conclusive: false,
      evidenceCodes: ["TRANSPORT_ERROR"],
      observations: [{ code: "TRANSPORT_ERROR", count: 1 }],
      findingIds: [],
      httpStatus: null,
      transportErrorCode,
      durationMs,
      note: "HTTPS transport failed before TLS evaluation completed.",
    },
  };
}

export function buildStaticCheckResult(
  check: PlannedSecurityCheck
): SecurityCheckExecutionResult {
  const outcome =
    check.applicability === "not-applicable"
      ? "not-applicable"
      : check.applicability === "untested"
      ? "untested"
      : "skipped";

  return {
    planId: check.planId,
    checkId: check.checkId,
    category: check.category,
    endpointId: check.endpointId,
    method: check.method,
    pathTemplate: check.pathTemplate,
    outcome,
    executedNetworkRequest: false,
    conclusive: false,
    evidenceCodes: check.evidenceCodeIfStatic ? [check.evidenceCodeIfStatic] : [],
    observations: check.evidenceCodeIfStatic
      ? [{ code: check.evidenceCodeIfStatic, count: 1 }]
      : [],
    findingIds: [],
    httpStatus: null,
    durationMs: 0,
    note: check.applicabilityReason,
  };
}
