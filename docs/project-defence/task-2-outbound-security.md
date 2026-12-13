# Kalvium Project Defence — Task 2: Reqly Web Application Outbound Request Security

**Branch:** `fix/reqly-outbound-request-security` (branched from clean `main` at `c3bd87d`)  
**Scope:** Deployed Next.js web application (`lib/`, `app/`, `components/`, `tests/`, `proxy.ts`). The standalone VS Code extension under `extension/` retains its intentionally separate localhost developer workflow and was not modified.

---

## 1. Summary of Implemented Protections

| Security Domain | Protection Summary | Primary Implementation File(s) |
| --- | --- | --- |
| **1. SSRF & DNS Rebinding Prevention** | Strict URL syntax, protocol, embedded-credential, cloud metadata, IPv4/IPv6 CIDR & mapped-IPv6 checks, pre-connect DNS resolution of all returned records, single-IP TCP/TLS connection pinning, and safe redirect blocking/validation | `lib/api-testing/security.ts`<br>`lib/api-testing/outbound-http.ts`<br>`lib/validations/project.ts` |
| **2. Redirect Credential & Budget Safety** | Cross-origin redirects rejected for authenticated requests (`Authorization`, `Cookie`, `X-API-Key`, URL credentials) and stripped of sensitive headers; destructive methods cannot replay across redirects; shared overall timeout deadline across hops | `lib/api-testing/outbound-http.ts`<br>`lib/api-testing/security.ts` |
| **3. Destructive Request Protection** | `DELETE`, `PUT`, and `PATCH` blocked by default across both API routes and execution engines unless explicitly authorized server-side; `POST` flagged as state-changing with UI confirmation + non-destructive security scan guards | `lib/api-testing/security.ts`<br>`lib/api-testing/executor.ts`<br>`lib/services/test-run.ts`<br>`app/api/projects/[projectId]/runs/route.ts`<br>`lib/security/security-checks.ts`<br>`components/test-runs-client.tsx` |
| **4. Target API Credential Security** | Authenticated `AES-256-GCM` encryption across headers, query parameters, and sensitive request body fields (`aes-256-gcm-v1` with 12-byte IV, 16-byte tag, and AAD context); server-only `TARGET_CREDENTIAL_ENCRYPTION_KEY`; `[REDACTED]` client masking + update preservation; fail-closed legacy migration helper; AI/export/error scrubbing | `lib/api-testing/credential-crypto.ts`<br>`lib/services/test-case.ts`<br>`lib/services/credential-migration.ts`<br>`lib/services/failure-analysis.ts`<br>`lib/ai/failure-analysis-redactor.ts`<br>`lib/services/report-export.ts`<br>`lib/services/test-run-comparison.ts` |
| **5. Request Resource Limits** | 10-second overall timeout budget (`DEFAULT_REQUEST_TIMEOUT_MS = 10000`, capped at `30000` ms) with socket teardown; 1 MB response cap (`MAX_RESPONSE_SIZE_BYTES = 1048576`) checked on `Content-Length` and chunk-by-chunk during streaming | `lib/api-testing/outbound-http.ts`<br>`lib/api-testing/executor.ts` |
| **6. JWT Session Secret & Expiry Hardening** | Removed predictable hardcoded fallback secret in `lib/auth.ts` and `proxy.ts`; fail closed when `SESSION_SECRET` is missing, `< 32` chars, or a known default in production; require `alg === "HS256"` and valid finite positive numeric `exp` claim | `lib/session-jwt.ts`<br>`lib/auth.ts`<br>`proxy.ts` |

---

## 2. Protection-to-Test Coverage Mapping

| Required Protection | Exact Implementation File & Function | Exact Automated Test Name | Test Result | Remaining Limitations |
| --- | --- | --- | --- | --- |
| **Private IP Blocking** | `lib/api-testing/security.ts`: `classifyIpv4Address`, `classifyIpv6Address`, `validateTargetUrl` | `tests/outbound-security.test.ts`: `1. SSRF blocks RFC1918 private IPv4 ranges (10/8, 172.16/12, 192.168/16), CGNAT, and reserved CIDRs`<br>`3. SSRF blocks IPv4-mapped IPv6 addresses (::ffff:127.0.0.1, hex mapped, metadata) and IPv6 ULA` | **PASS** | Relies on OS/container network routing matching standard IANA/RFC allocations. |
| **Loopback Blocking** | `lib/api-testing/security.ts`: `validateTargetUrl`, `classifyIpAddress` | `tests/outbound-security.test.ts`: `2. SSRF blocks localhost, all 127.0.0.0/8 loopbacks, internal aliases, and IPv6 loopback/unspecified` | **PASS** | Localhost development testing must use the separate VS Code extension rather than the cloud web app. |
| **Cloud Metadata Blocking** | `lib/api-testing/security.ts`: `BLOCKED_METADATA_HOSTNAMES`, `validateTargetUrl`, `classifyIpAddress` | `tests/ssrf-security.test.ts`: scenarios `2`–`5`<br>`tests/outbound-security.test.ts`: `3. SSRF blocks IPv4-mapped IPv6 addresses (::ffff:127.0.0.1, hex mapped, metadata) and IPv6 ULA` | **PASS** | Custom non-standard vendor metadata endpoints beyond AWS/GCP/Azure/Alibaba aliases must be covered by IP/CIDR or DNS blocks. |
| **DNS Resolution Validation** | `lib/api-testing/outbound-http.ts`: `resolveAndValidateHostname` | `tests/outbound-security.test.ts`: `5. DNS resolution validation rejects hostnames resolving to private, loopback, metadata, or mixed internal A records` | **PASS** | Uses system `dns.lookup(..., { all: true })` resolver integrity provided by the host runtime. |
| **Connection Pinning (Anti-DNS-Rebinding)** | `lib/api-testing/outbound-http.ts`: `performSinglePinnedHop`, `executeSafeOutboundHttp` | `tests/outbound-security.test.ts`: `6. Outbound client pins TCP connection to single validated IP (anti-DNS-rebinding) with original Host and SNI` | **PASS** | Single-hop uses primary verified record; no automatic retry across unpinned alternate A/AAAA records. |
| **Redirect Protection & Cross-Origin Credential Safety** | `lib/api-testing/security.ts`: `validateRedirectUrlSyntax`<br>`lib/api-testing/outbound-http.ts`: `executeSafeOutboundHttp` | `tests/outbound-security.test.ts`: `7. Redirect protection blocks automatic redirects and rejects unsafe internal/downgrade redirect targets`<br>`18. Cross-origin redirects reject authenticated requests, never bypass destructive policy, and share timeout budget` | **PASS** | Authenticated requests encountering cross-origin redirects are rejected rather than stripped and forwarded silently. |
| **Destructive Method Authorization** | `lib/api-testing/security.ts`: `evaluateHttpMethodPolicy`<br>`lib/services/test-run.ts`: `DestructiveAuthorizationError`, `createAndExecuteTestRun`<br>`lib/api-testing/executor.ts`: `executeSingleTestCase`<br>`lib/security/security-checks.ts`: `checkErrorDisclosure` | `tests/outbound-security.test.ts`: `8. Destructive request protection blocks DELETE, PUT, and PATCH by default at policy and executor levels`<br>`9. Destructive methods succeed only when explicit server-side user confirmation is supplied; POST is classified state-changing`<br>`13. Security scan active probes safely skip destructive DELETE/PUT/PATCH methods by default` | **PASS** | UI confirmation in `components/test-runs-client.tsx` relies on browser `confirm()`; server enforcement in `runs/route.ts` and `executor.ts` remains authoritative. |
| **Target Credential Encryption (`AES-256-GCM`) & Legacy Migration** | `lib/api-testing/credential-crypto.ts`: `encryptTargetCredential`, `decryptTargetCredential`, `encryptSensitiveHeadersForStorage`, `encryptSensitiveQueryParamsForStorage`, `encryptSensitiveJsonForStorage`, `mergeHeadersPreservingMasked`<br>`lib/services/credential-migration.ts`: `migrateTestCaseRecordCredentials`, `migrateProjectLegacyCredentials` | `tests/outbound-security.test.ts`: `10. AES-256-GCM credential encryption protects stored tokens, rejects tampering, masks browser output, supports legacy records, and scrubs errors`<br>`14. Sensitive query parameter tokens are encrypted at rest, masked for clients, and decrypted server-side`<br>`15. Updating a test case with [REDACTED] headers or queryParams preserves existing encrypted credentials`<br>`16. Fail-closed legacy credential migration encrypts plaintext records when key is set and throws when missing` | **PASS** | Live PostgreSQL rows in existing deployments were not inspected/migrated offline; operators must configure `TARGET_CREDENTIAL_ENCRYPTION_KEY` and run `migrateProjectLegacyCredentials` before removing legacy plaintext read compatibility. |
| **Browser Masking & Leak Prevention** | `lib/services/test-case.ts`: `enrichTestCase`, `enrichTestCaseForServerExecution`, `updateTestCase`<br>`lib/services/failure-analysis.ts`: `analyzeTestRunFailures`<br>`lib/ai/failure-analysis-redactor.ts`: `redactHeaders`, `sanitizeFailuresForAi`<br>`lib/services/report-export.ts`: `buildRunExportData`<br>`lib/services/test-run-comparison.ts`: `compareProjectTestRuns`<br>`lib/api-testing/security.ts`: `sanitizeErrorMessage`, `sanitizeUrlForDisplay` | `tests/outbound-security.test.ts`: `10. AES-256-GCM credential encryption protects stored tokens...`<br>`17. Browser views, exports, comparisons, and AI failure redactor never expose target credentials` | **PASS** | If a target API echoes an arbitrary secret with non-standard header names inside an unhandled non-error path, scrubbing relies on configured `secretsToScrub` + header/query pattern matching. |
| **Timeout Enforcement** | `lib/api-testing/outbound-http.ts`: `performSinglePinnedHop`, `executeSafeOutboundHttp` | `tests/outbound-security.test.ts`: `11. Request timeout aborts stalled socket and cleans up without leaking credentials`<br>`18. Cross-origin redirects... and share timeout budget` | **PASS** | Bounded concurrency waits up to `timeoutMs` per batch slice (`concurrency = 6`); total serverless route timeout still depends on Vercel function limits. |
| **Response Size Limits** | `lib/api-testing/outbound-http.ts`: `performSinglePinnedHop` (`MAX_RESPONSE_SIZE_BYTES`) | `tests/outbound-security.test.ts`: `12. Streaming response size limit aborts chunked payloads exceeding MAX_RESPONSE_SIZE_BYTES (1 MB)` | **PASS** | Enforces 1 MB cap per outbound response payload; oversized target responses return `ERROR` rather than partial parsing. |
| **JWT Signing Secret & Expiry Hardening** | `lib/session-jwt.ts`: `resolveSessionSecretKey`, `signSessionJwt`, `verifySessionJwt`<br>`lib/auth.ts`: `createSessionToken`, `verifySessionToken`<br>`proxy.ts`: `proxy` | `tests/outbound-security.test.ts`: `19. JWT signing and verification fail closed without production SESSION_SECRET and enforce valid numeric exp claims` | **PASS** | Setting/rotating `SESSION_SECRET` invalidates currently active login cookies (`reqly_session`), requiring users to sign in again, without affecting stored `TestCase` credentials. |

---

## 3. Legacy Plaintext Credential Migration Requirement (Fail-Closed)

Offline repository verification does **not** connect to production PostgreSQL and therefore does **not** assume pre-existing database rows are encrypted at rest. To handle existing records safely:

1. **Backward-compatible server execution (`decryptHeadersForServerExecution`, `decryptQueryParamsForServerExecution`, `decryptSensitiveJsonForServerExecution`):** Existing legacy plaintext rows continue functioning during test execution and are masked as `[REDACTED]` on all browser responses (`enrichTestCase`) so setting `TARGET_CREDENTIAL_ENCRYPTION_KEY` never silently breaks existing records.
2. **Safe fail-closed migration (`lib/services/credential-migration.ts`):** `migrateTestCaseRecordCredentials` and `migrateProjectLegacyCredentials` abort immediately unless `TARGET_CREDENTIAL_ENCRYPTION_KEY` is configured, encrypt unencrypted sensitive headers, query parameters, and sensitive body fields with `AES-256-GCM`, and validate round-trip decryption before persisting updates.
3. **Update preservation:** Any update via `updateTestCase` receiving `[REDACTED]` preserves the original encrypted envelope via `mergeHeadersPreservingMasked` / `mergeQueryParamsPreservingMasked` / `mergeJsonPreservingMasked` (and upgrades legacy plaintext rows to `AES-256-GCM` if preserved on update).

---

## 4. Vercel Production Environment Configuration

Configure both secrets strictly in **Vercel Dashboard -> Project Settings -> Environment Variables** (never commit them in Git or expose them via `NEXT_PUBLIC_*` prefixes):

1. **`TARGET_CREDENTIAL_ENCRYPTION_KEY`** (32-byte key used exclusively for server-side `AES-256-GCM` encryption/decryption of stored target API credentials):
   - Generate a cryptographically random 64-hex-character (256-bit) value locally:
     ```powershell
     node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
     ```
   - Add as `TARGET_CREDENTIAL_ENCRYPTION_KEY` scoped to **Production** (and Preview if preview branches create encrypted test cases).
   - **Key rotation warning:** Changing `TARGET_CREDENTIAL_ENCRYPTION_KEY` makes previously stored `aes-256-gcm-v1` ciphertexts undecryptable (`Unsupported state or unable to authenticate data`). Always keep a backup or re-encrypt existing records before rotating.
   - **Why legacy rows remain intact:** Configuring this key encrypts all newly saved/updated/migrated test cases while allowing any older unencrypted plaintext database rows to keep executing until migrated via `migrateProjectLegacyCredentials`.

2. **`SESSION_SECRET`** (at least 32 characters; HMAC-SHA256 signing/verification secret used by `lib/auth.ts` and Edge `proxy.ts`):
   - Generate an independent random 64-hex-character secret:
     ```powershell
     node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
     ```
   - Add as `SESSION_SECRET` scoped to **Production** and **Preview**. Keep it **distinct** from `TARGET_CREDENTIAL_ENCRYPTION_KEY` to enforce cryptographic key separation.
   - **Fail-closed behavior:** In production (`NODE_ENV === "production"`), missing, weak (`< 32` characters), or known fallback values fail closed (`resolveSessionSecretKey()` throws, `verifySessionToken` / `proxy` reject all tokens, and `createSessionToken` refuses to sign). Setting or rotating `SESSION_SECRET` only requires users to log in again; it does not affect `TestCase` credential ciphertexts once `TARGET_CREDENTIAL_ENCRYPTION_KEY` is set independently.

---

## 5. Alternatives, Trade-Offs, and Remaining Limitations

| Area | Chosen Design | Alternative Considered | Trade-Off & Remaining Limitation |
| --- | --- | --- | --- |
| **DNS Rebinding Mitigation** | Single `dns.lookup(..., { all: true })` + IP-pinned `http.request` with `servername` & custom socket `lookup` | Calling `undici`/`fetch` with pre-check only or running an external egress proxy sidecar | Eliminates in-app DNS TOCTOU rebinding without extra infrastructure; still relies on host OS DNS resolver integrity and Vercel's underlying serverless egress runtime. |
| **Target Credential Storage** | Encrypted `AES-256-GCM` envelopes inside `TestCase.headers` and `TestCase.body` (`queryParams`, sensitive body fields) + legacy plaintext read compatibility | Adding a separate `TargetCredential` table via Prisma migration | Zero schema-breaking database migration required for deployed PostgreSQL; assumes pre-existing plaintext rows are migrated once `TARGET_CREDENTIAL_ENCRYPTION_KEY` is configured in production. |
| **Session Secret Management** | Shared Edge-safe `lib/session-jwt.ts` failing closed in production (`>= 32` chars) + ephemeral CSPRNG key in non-production when unset | Hardcoded fallback string or external Redis session store | Eliminates predictable production token forgery; in local dev without `.env.local` `SESSION_SECRET`, Edge and Node runtimes will only match when `SESSION_SECRET` is configured in `.env.local`. |
| **Cross-Origin Redirects** | Reject cross-origin redirects on authenticated requests and strip sensitive headers on cross-origin hops | Silently forwarding headers across origins or always disabling redirects | Prevents accidental token leakage (`Authorization`, `Cookie`, `X-API-Key`); legitimate APIs redirecting auth calls cross-origin return explicit failure under `validate-and-follow`. |
