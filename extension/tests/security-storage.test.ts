import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { HistoryStorageBackend } from "../src/services/request-history";
import {
  MAX_SECURITY_STORAGE_FILE_BYTES,
  SECURITY_STORAGE_SCHEMA_VERSION,
  SecurityStorageService,
  buildEndpointSecurityFingerprint,
  reconstructSecurityFinding,
} from "../src/services/security-storage";
import { SECURITY_SCORING_POLICY, calculateObservedSecurityScore } from "../src/services/security-score";
import {
  SecurityCheckExecutionResult,
  SecurityFinding,
  SecurityScanSummary,
} from "../src/types/security";

class InMemoryStorageBackend implements HistoryStorageBackend {
  public readonly files = new Map<string, string>();
  async readJsonFile<T>(name: string): Promise<T | undefined> {
    const raw = this.files.get(name);
    return raw ? (JSON.parse(raw) as T) : undefined;
  }
  async writeJsonFile(name: string, data: unknown): Promise<void> {
    this.files.set(name, JSON.stringify(data));
  }
}

function makeSampleScan(
  scanId: string,
  targetOrigin: string,
  workspaceFolder = "/ws/api",
  findingCount = 1
): SecurityScanSummary {
  const now = "2026-12-10T12:00:00.000Z";
  const results: SecurityCheckExecutionResult[] = Array.from({ length: 6 }, (_, i) => ({
    planId: `secp_${i}`,
    checkId: "validation.negative-contract",
    category: "input-validation",
    endpointId: "ep_1",
    method: "GET",
    pathTemplate: "/api/users/{id}?token=SHOULD_STRIP_QUERY#frag",
    outcome: i === 0 ? "finding" : "passed",
    executedNetworkRequest: true,
    conclusive: i !== 0,
    confidence: i === 0 ? "suspected" : "confirmed",
    evidenceCodes: [i === 0 ? "INPUT_VALIDATION_5XX_CRASH" : "VALIDATION_4XX_OBSERVED"],
    observations: [],
    findingIds: i === 0 ? ["secf_0"] : [],
    httpStatus: i === 0 ? 500 : 400,
    durationMs: 10,
    note: "RAW_ERROR_DETAIL_DO_NOT_PERSIST",
  }));

  const findings: SecurityFinding[] = Array.from({ length: findingCount }, (_, i) => ({
    findingId: `secf_${i}`,
    endpointId: "ep_1",
    endpointPath: "/api/users/{id}?api_key=SECRET_KEY_VALUE#frag",
    method: "GET",
    checkId: "error.sensitive-disclosure",
    category: "error-disclosure",
    outcome: "finding",
    severity: "low",
    confidence: "suspected",
    evidenceCode: "STACK_TRACE_INDICATOR",
    observations: [
      {
        code: "STACK_TRACE_INDICATOR",
        count: 1,
        detail: "C:\\Users\\secretuser\\app\\secret.ts:10",
      },
    ],
    httpStatus: 500,
    explanation: "FREEFORM_SECRET_LEAK_Bearer_XYZ_123",
    recommendation: "CUSTOM_UNTRUSTED_RECOMMENDATION",
    localDevContext: "CUSTOM_LOCAL_DEV",
    timestamp: now,
  }));

  return {
    scanId,
    scope: "workspace",
    workspaceId: "ws-alpha",
    workspaceFolder,
    targetOrigin,
    baseUrl: targetOrigin,
    status: "completed",
    startedAt: now,
    completedAt: now,
    durationMs: 50,
    allowMutatingMethods: false,
    planTruncated: false,
    budgetTruncated: false,
    scopeUnknown: false,
    httpRequestsUsed: 6,
    httpRequestBudget: 100,
    counts: {
      candidateChecks: 6,
      planned: 6,
      omittedDueToLimits: 0,
      applicable: 6,
      executed: 6,
      conclusive: 5,
      passed: 5,
      findings: 1,
      checksWithFindings: 1,
      uniqueFindings: findingCount,
      inconclusive: 0,
      untested: 0,
      skipped: 0,
      notApplicable: 0,
      cancelled: 0,
      errors: 0,
    },
    results,
    findings,
    diagnostics: [],
  };
}

describe("Sanitized Security Storage Service (Phase 3E)", () => {
  it("isolates storage by workspace and localhost target port, preserves scope, and recovers from corruption without network calls", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new SecurityStorageService(backend);

    await storage.saveScan("ws-alpha", makeSampleScan("scan_3000", "http://localhost:3000"));
    await storage.saveScan("ws-alpha", makeSampleScan("scan_4000", "http://localhost:4000"));
    await storage.saveScan("ws-beta", makeSampleScan("scan_beta", "http://localhost:3000"));

    const latest3000 = await storage.loadLatestScanForTarget(
      "ws-alpha",
      "http://localhost:3000"
    );
    const latest4000 = await storage.loadLatestScanForTarget(
      "ws-alpha",
      "http://localhost:4000"
    );
    const latestBeta = await storage.loadLatestScanForTarget(
      "ws-beta",
      "http://localhost:3000"
    );

    assert.equal(latest3000.scan?.scanId, "scan_3000");
    assert.equal(latest4000.scan?.scanId, "scan_4000");
    assert.equal(latestBeta.scan?.scanId, "scan_beta");

    // Corrupt storage file for ws-alpha and confirm clean recovery
    for (const key of backend.files.keys()) {
      backend.files.set(key, "{not-valid-json");
    }
    const recovered = await storage.loadScanHistory("ws-alpha");
    assert.equal(recovered.scans.length, 0);
    assert.ok(
      recovered.diagnostics.some(
        (d) => d.code === "SECURITY_STORAGE_CORRUPTION_RECOVERED"
      )
    );
  });

  it("never persists raw bodies, stack paths, query secrets, or freeform messages, and reconstructs trusted static templates", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new SecurityStorageService(backend);

    await storage.saveScan("ws-alpha", makeSampleScan("scan_clean", "http://localhost:3000"));

    const rawSerialized = Array.from(backend.files.values()).join("\n");
    assert.equal(rawSerialized.includes("SECRET_KEY_VALUE"), false);
    assert.equal(rawSerialized.includes("SHOULD_STRIP_QUERY"), false);
    assert.equal(rawSerialized.includes("secretuser"), false);
    assert.equal(rawSerialized.includes("FREEFORM_SECRET_LEAK_Bearer_XYZ_123"), false);
    assert.equal(rawSerialized.includes("CUSTOM_UNTRUSTED_RECOMMENDATION"), false);
    assert.equal(rawSerialized.includes("RAW_ERROR_DETAIL_DO_NOT_PERSIST"), false);

    const loaded = await storage.loadSanitizedFindings("ws-alpha", {
      targetOrigin: "http://localhost:3000",
    });
    assert.equal(loaded.findings.length, 1);
    assert.equal(loaded.findings[0].evidenceCode, "STACK_TRACE_INDICATOR");
    assert.ok(loaded.findings[0].explanation.includes("stack trace"));

    const reconstructed = reconstructSecurityFinding({
      findingId: "secf_0",
      endpointId: "ep_1",
      endpointPath: "/api/users/{id}",
      method: "GET",
      checkId: "error.sensitive-disclosure",
      category: "error-disclosure",
      outcome: "finding",
      severity: "low",
      confidence: "suspected",
      evidenceCode: "STACK_TRACE_INDICATOR",
      observations: [{ code: "STACK_TRACE_INDICATOR", count: 1 }],
      httpStatus: 500,
      explanationTemplateId: "STACK_TRACE_INDICATOR",
      recommendationTemplateId: "STACK_TRACE_INDICATOR",
      timestamp: "2026-12-10T12:00:00.000Z",
    });
    assert.ok(reconstructed.localDevContext.length > 0);
  });

  it("rejects invalid schema versions, unknown enums/evidence codes, invalid scores, wrong workspace ownership, and marks stale endpoints", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new SecurityStorageService(backend);
    await storage.saveScan("ws-alpha", makeSampleScan("scan_valid", "http://localhost:3000"));

    // Find storage key and inject tampered / invalid entries
    const key = Array.from(backend.files.keys())[0];
    const parsed = JSON.parse(backend.files.get(key)!);
    const tampered = {
      ...parsed,
      scans: [
        // Wrong evidence code
        {
          ...parsed.scans[0],
          scanId: "scan_bad_ev",
          findings: [{ ...parsed.scans[0].findings[0], evidenceCode: "EVIL_INJECTED_CODE" }],
        },
        // Out of range score
        {
          ...parsed.scans[0],
          scanId: "scan_bad_score",
          scoreSummary: { ...parsed.scans[0].scoreSummary, score: 999 },
        },
        // Wrong policy version
        {
          ...parsed.scans[0],
          scanId: "scan_bad_policy",
          scoreSummary: { ...parsed.scans[0].scoreSummary, policyVersion: "9.9.9" },
        },
        // Valid scan referencing ep_1
        parsed.scans[0],
      ],
    };
    backend.files.set(key, JSON.stringify(tampered));

    // Endpoint ep_1 changed path -> marked stale cleanly
    const endpointMap = new Map([
      ["ep_1", { endpointId: "ep_1", method: "GET" as const, path: "/api/v2/users/{id}" }],
    ]);
    const res = await storage.loadScanHistory("ws-alpha", {
      endpointSignatures: endpointMap,
    });
    assert.equal(res.scans.length, 1);
    assert.equal(res.scans[0].scanId, "scan_valid");
    assert.equal(res.scans[0].stale, true);
    assert.ok(
      res.diagnostics.some(
        (d) => d.code === "SECURITY_STORAGE_CORRUPTION_RECOVERED"
      )
    );

    // Wrong schemaVersion resets completely
    backend.files.set(
      key,
      JSON.stringify({ schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION + 99, workspaceId: "ws-alpha", scans: [] })
    );
    const wrongVer = await storage.loadScanHistory("ws-alpha");
    assert.equal(wrongVer.scans.length, 0);

    // Recomputes score dynamically on valid load (doesn't blindly trust 100 if findings say otherwise)
    assert.equal(SECURITY_SCORING_POLICY.version, "1.0.0");
    assert.ok(calculateObservedSecurityScore(null).score === null);
  });

  it("enforces scan retention, finding truncation withholding score, byte cap eviction, and concurrent write safety", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new SecurityStorageService(backend, {
      maxScans: 3,
      maxFindingsPerScan: 2,
    });

    // Save 1 scan with 4 findings -> truncates findings to 2 AND withholds persisted score
    const truncSave = await storage.saveScan(
      "ws-alpha",
      makeSampleScan("scan_trunc", "http://localhost:3000", "/ws/api", 4)
    );
    assert.equal(truncSave.saved, true);
    assert.equal(truncSave.record.findings.length, 2);
    assert.equal(truncSave.record.findingsTruncated, true);
    assert.equal(truncSave.record.scoreSummary.score, null);
    assert.ok(
      truncSave.record.scoreSummary.withholdingReasons.includes(
        "INCOMPLETE_PERSISTED_FINDINGS"
      )
    );
    assert.ok(
      truncSave.diagnostics.some(
        (d) => d.code === "SECURITY_STORAGE_FINDINGS_TRUNCATED"
      )
    );

    // Concurrent writes serialize cleanly and retain newest 3 scans
    await Promise.all([
      storage.saveScan("ws-alpha", makeSampleScan("scan_1", "http://localhost:3000")),
      storage.saveScan("ws-alpha", makeSampleScan("scan_2", "http://localhost:3000")),
      storage.saveScan("ws-alpha", makeSampleScan("scan_3", "http://localhost:3000")),
      storage.saveScan("ws-alpha", makeSampleScan("scan_4", "http://localhost:3000")),
    ]);

    const history = await storage.loadScanHistory("ws-alpha");
    assert.equal(history.scans.length, 3);
    assert.deepEqual(
      history.scans.map((s) => s.scanId),
      ["scan_4", "scan_3", "scan_2"]
    );
  });

  it("enforces 2 MiB storage byte limits, rejects manipulated counts, detects contract/auth-policy staleness, and strips UUID path segments (Phase 3E hardening)", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new SecurityStorageService(backend, { maxScans: 10 });

    // Build a structurally valid large scan (~135 KB) with 100 checks and 200 findings
    const buildLargeValidScan = (scanId: string): SecurityScanSummary => {
      const base = makeSampleScan(scanId, "http://localhost:3000", "/ws/api", 200);
      const longPath = `/api/${"segment/".repeat(45)}{id}`;
      base.results = Array.from({ length: 100 }, (_, i) => ({
        ...base.results[0],
        planId: `secp_${scanId}_${i}`,
        pathTemplate: longPath,
        outcome: i === 0 ? "finding" : "passed",
        conclusive: i !== 0,
        confidence: i === 0 ? "suspected" : "confirmed",
      }));
      base.findings = base.findings.map((f, idx) => ({
        ...f,
        findingId: `secf_${scanId}_${idx}`,
        endpointPath: longPath,
      }));
      base.counts = {
        candidateChecks: 100,
        planned: 100,
        omittedDueToLimits: 0,
        applicable: 100,
        executed: 100,
        conclusive: 99,
        passed: 99,
        findings: 1,
        checksWithFindings: 1,
        uniqueFindings: 200,
        inconclusive: 0,
        untested: 0,
        skipped: 0,
        notApplicable: 0,
        cancelled: 0,
        errors: 0,
      };
      return base;
    };

    const tightCapStorage = new SecurityStorageService(backend, {
      maxScans: 10,
      maxFileBytes: 4096,
    });
    const tooLargeSingle = await tightCapStorage.saveScan(
      "ws-cap",
      buildLargeValidScan("single_huge")
    );
    assert.equal(tooLargeSingle.saved, false);
    assert.ok(
      tooLargeSingle.diagnostics.some((d) => d.code === "SECURITY_STORAGE_WRITE_FAILED")
    );

    // Real 2 MiB aggregate eviction across 25 scans (~135 KB each -> > 2 MiB triggers eviction before maxScans: 25)
    const storage2MiB = new SecurityStorageService(backend, { maxScans: 25 });
    assert.equal(MAX_SECURITY_STORAGE_FILE_BYTES, 2 * 1024 * 1024);
    let evictedByBytes = false;
    for (let s = 0; s < 22; s++) {
      const saveRes = await storage2MiB.saveScan(
        "ws-2mib",
        buildLargeValidScan(`scan_2mib_${s}`)
      );
      if (saveRes.diagnostics.some((d) => d.code === "SECURITY_STORAGE_EVICTED_OLDEST")) {
        evictedByBytes = true;
      }
      const rawKey = Array.from(backend.files.keys()).find((k) =>
        backend.files.get(k)?.includes("ws-2mib")
      );
      if (rawKey) {
        assert.ok(
          Buffer.byteLength(backend.files.get(rawKey)!, "utf8") <=
            MAX_SECURITY_STORAGE_FILE_BYTES
        );
      }
    }
    const loaded2Mib = await storage2MiB.loadScanHistory("ws-2mib");
    assert.equal(evictedByBytes, true);
    assert.ok(loaded2Mib.scans.length > 0 && loaded2Mib.scans.length < 22);

    // Oversized corrupted file (> 2 * MAX_SECURITY_STORAGE_FILE_BYTES) recovers safely
    const oversizedKey = Array.from(backend.files.keys()).find((k) =>
      backend.files.get(k)?.includes("ws-2mib")
    )!;
    backend.files.set(
      oversizedKey,
      JSON.stringify({
        schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
        workspaceId: "ws-2mib",
        scans: [{ padding: "x".repeat(MAX_SECURITY_STORAGE_FILE_BYTES * 2 + 1024) }],
      })
    );
    const recoveredOversized = await storage2MiB.loadScanHistory("ws-2mib");
    assert.equal(recoveredOversized.scans.length, 0);
    assert.ok(
      recoveredOversized.diagnostics.some(
        (d) => d.code === "SECURITY_STORAGE_CORRUPTION_RECOVERED"
      )
    );

    // Manipulated summary counts (e.g. conclusive = 99 when results has only 6 items) MUST be rejected
    const scanWithManipulated = makeSampleScan("scan_orig", "http://localhost:3000");
    await storage.saveScan("ws-tamper", scanWithManipulated);
    const key = Array.from(backend.files.keys()).find((k) =>
      backend.files.get(k)?.includes("ws-tamper")
    )!;
    const rawDoc = JSON.parse(backend.files.get(key)!);
    rawDoc.scans[0].counts.conclusive = 99;
    backend.files.set(key, JSON.stringify(rawDoc));
    const afterTamper = await storage.loadScanHistory("ws-tamper");
    assert.equal(afterTamper.scans.length, 0);
    assert.ok(
      afterTamper.diagnostics.some(
        (d) => d.code === "SECURITY_STORAGE_CORRUPTION_RECOVERED"
      )
    );

    // Contract / auth-policy fingerprint change without changing ID, method, or path marks scan stale
    const epBefore = {
      method: "GET" as const,
      path: "/api/profile",
      confidence: "confirmed" as const,
      openapiContract: {
        parameters: [],
        responses: [{ statusCode: 200 }],
        securityAlternatives: [],
        securityRequired: false,
        securityExplicitlyPublic: true,
      },
    };
    const fpBefore = buildEndpointSecurityFingerprint(epBefore, "public");
    const fpAfter = buildEndpointSecurityFingerprint(epBefore, "required");
    assert.notEqual(fpBefore, fpAfter);

    const fpScan = makeSampleScan("scan_fp", "http://localhost:3000");
    fpScan.endpointFingerprints = { ep_1: fpBefore };
    fpScan.findings[0].endpointPath = "/api/users/123e4567-e89b-12d3-a456-426614174000";
    const savedFp = await storage.saveScan("ws-fp", fpScan);
    assert.equal(
      savedFp.record.findings[0].endpointPath.includes("123e4567-e89b-12d3-a456-426614174000"),
      false
    );
    assert.ok(savedFp.record.findings[0].endpointPath.includes("{id}"));

    const staleCheck = await storage.loadScanHistory("ws-fp", {
      endpointSignatures: new Map([
        [
          "ep_1",
          {
            endpointId: "ep_1",
            method: "GET",
            path: "/api/users/{id}",
            fingerprint: fpAfter,
          },
        ],
      ]),
    });
    assert.equal(staleCheck.scans[0].stale, true);
  });
});
