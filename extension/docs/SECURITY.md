# Security Architecture & Boundaries

This document details the enforced security controls, verified numeric boundaries, and limitations of **Reqly Studio — API Testing & Security (`rainageorge.reqly-studio`, `v0.1.1`)**.

---

## 1. Workspace Trust Enforcement

Reqly declares `"untrustedWorkspaces": { "supported": "limited" }` in [`package.json`](../package.json) and checks `vscode.workspace.isTrusted` fail-closed before active operations:

- **Blocked in Restricted Mode:** Workspace discovery (`scanWorkspace`), OpenAPI file picking (`importOpenApi`), saving secrets in `SecretStorage`, manual HTTP requests, automated test execution, security scanning, and all external Gemini model discovery, verification, or failure analysis calls.
- **Live Revalidation:** `src/extension.ts` subscribes to `vscode.workspace.onDidGrantWorkspaceTrust`, and both `src/services/http-executor.ts` and `src/services/ai-analyzer.ts` re-verify Workspace Trust immediately before network dispatch (after async user confirmations and credential lookups) and before AI retry attempts.

---

## 2. Loopback-Only HTTP/HTTPS Execution

Target API execution in `src/services/loopback-policy.ts` and `src/services/http-executor.ts` restricts network access to local loopback targets:

- **Allowed Hostnames:** Only `localhost`, `127.0.0.1`, and `[::1]` over `http:` or `https:`.
- **Authority & Parsing Hardening (`parseRawAuthority`):** Inspects raw authority strings before URL normalization to reject embedded URL credentials (`user:pass@`), backslashes (`\`), whitespace, control characters (`U+0000–U+001F`, `U+007F`), invalid ports (outside `1–65535`), and obfuscated IP forms (octal/hex/decimal integer IPv4).
- **DNS Pinning (`pinnedLoopbackLookup`):** Never delegates `localhost` or IP literals to external OS DNS resolution; resolves exclusively to `127.0.0.1` (IPv4) or `::1` (IPv6).
- **Socket Peer Verification (`isApprovedLoopbackPeerIp`):** Verifies the connected TCP socket's normalized `remoteAddress` (unwrapping IPv4-mapped `::ffff:`) belongs strictly to `APPROVED_LOOPBACK_PEER_IPS` (`127.0.0.1`, `::1`).
- **Redirects Disabled (`redirectMode: "manual"`):** HTTP `3xx` responses are returned directly without auto-following redirects and never forward `Authorization`, `Cookie`, or API keys to another origin.
- **Strict TLS Verification (`rejectUnauthorized: true`):** TLS certificate verification is never disabled globally or per-request. Untrusted/self-signed local HTTPS certificates fail strict TLS verification cleanly and are reported explicitly.

---

## 3. Resource & Concurrency Limits

Verified host-side limits protect editor stability and prevent unbounded execution:

| Subsystem | Limit | Value (from source) | Source File |
| --- | --- | --- | --- |
| Manual HTTP request | Timeout range / default | `100 ms – 30,000 ms` (default `10,000 ms`) | `src/services/request-builder.ts`, `src/types/messages.ts` |
| Manual HTTP request | Max request body | `1 MiB` (`1,048,576` bytes) | `src/services/request-builder.ts`, `src/types/messages.ts` |
| HTTP transport | Max response body / headers | `2 MiB` body / `16 KB` headers | `src/services/http-executor.ts` |
| HTTP transport | Max concurrent manual requests | `3` | `src/services/http-executor.ts` |
| Discovery | Max files / bytes / entries / endpoints | `200` candidate files, `20 MB`, `20,000` entries, `500` endpoints | `src/services/discovery-service.ts` |
| Discovery | Max OpenAPI spec / Next.js route size | `5 MB` OpenAPI / `512 KB` Next.js route | `src/services/openapi-discovery.ts`, `src/services/nextjs-discovery.ts` |
| Automated tests | Generated cap / per-run cap / concurrency / deadline | `500` generated (`16`/endpoint), `200` run cap, concurrency `2`, `60,000 ms` aggregate deadline | `src/services/test-generator.ts`, `src/services/test-runner.ts` |
| Security scan | Planned check & HTTP budget / concurrency / deadline | `100` checks & `100` requests max, concurrency `2`, `60,000 ms` deadline | `src/services/security-checks.ts`, `src/services/security-runner.ts` |
| Local storage | Test & security JSON file size caps | `2 MiB` per file | `src/services/test-storage.ts`, `src/services/security-storage.ts` |
| Gemini AI | Request / response caps & deadline | `64 KiB` request, `512 KiB` response (`64` headers max), `<= 16 KiB` combined prompt, `25,000 ms` default HTTP timeout, `45,000 ms` overall deadline, max `2` attempts | `src/services/ai-provider.ts`, `src/services/ai-prompt-builder.ts`, `src/services/ai-analyzer.ts` |

---

## 4. Mutating Request Confirmation

All state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) require explicit native VS Code modal confirmation (`confirmStateChangingRequest` via `vscode.window.showWarningMessage({ modal: true })`) before dispatch — there is no session-wide confirmation bypass:
- In **Automated Tests** and **Security Scans**, mutating methods are excluded by default (`allowMutatingMethods: false`). If you opt in explicitly, each mutating request still requires native per-request confirmation.
- Loopback policy and Workspace Trust are revalidated *after* modal confirmation returns and *before* socket creation.

---

## 5. Credential Isolation, Webview CSP & Message Validation

- **Host-Only Secrets:** Target credentials (`reqly.*`) and the Gemini BYOK key (`reqly.ai.gemini.apiKey`) never cross into webview messages, logs, or persisted history files. `saveAuthSecret` rejects payloads containing raw secret values.
- **Strict Webview Content Security Policy (`src/views/ReqlyViewProvider.ts`):** Enforces `default-src 'none'`, script execution restricted strictly to cryptographic per-load `'nonce-<random>'`, and `img-src` / `style-src` / `font-src` restricted to `webview.cspSource`.
- **Host Message Validation (`src/types/messages.ts`):** Every webview-to-host message passes runtime structural and length checks (`PROTOCOL_LIMITS`, identifier regexes `1–128` chars, selection cap `200`, header name cap `128`, param count cap `100`).
- **Single Shared Background Job Coordinator:** Automated tests, security scans, and manual execution share one host controller and executor so concurrent conflicting runs are rejected cleanly.

---

## 6. Security Scanning, Check Outcomes & Explainable Scoring

### Categories Covered (`src/services/security-checks.ts`)
1. **Authentication** (`authentication`)
2. **Input Validation** (`input-validation`)
3. **Error Disclosure** (`error-disclosure`)
4. **Headers & CORS** (`security-headers`)
5. **TLS / Transport** (`tls-transport`)
*(Active dual-identity **Authorization** probing requires explicit multi-identity configuration and remains deferred as untested in `v0.1.1`.)*

### Check Outcomes vs. Findings (`src/services/security-score.ts`)
- **`finding` (`confirmed` / `suspected` / `informational`):** Evidence-backed security issue detected.
- **`passed`:** Applicable deterministic check completed conclusively without triggering finding criteria (this proves only that the specific probe did not observe an issue, not total absence of risk).
- **`inconclusive` / `untested` / `skipped` / `cancelled` / `not-applicable`:** Check could not produce a definitive security determination (e.g., transport failure, missing credentials, budget cap, or deferred dual-identity auth) and is tracked separately in coverage rather than silently treated as passing.

### Scoring Policy `v1.0.0`
- Overall score (`0–100`) starts at `100` and deducts per unique rule deduction (`confirmed`: critical `25`, high `15`, medium `8`, low `2`, informational `0`; `suspected`: critical `12`, high `7`, medium `4`, low `1`, informational `0`).
- **Score Withholding:** Scores are **withheld (`null`)** if conclusive coverage is `< 70%`, conclusive checks `< 5`, the scan was cancelled/truncated, or coverage is unknown.
- Local HTTP and missing HSTS findings are treated as contextual informational observations (`0` score penalty) rather than falsely penalizing normal localhost development servers.

---

## 7. AI Prompt Isolation & Structured Response Validation

- Untrusted API metadata and errors pass through allowlist projection, opaque endpoint placeholders, control-character stripping, and explicit prompt boundaries (`ai-redactor.ts`, `ai-prompt-builder.ts`).
- Incoming Gemini JSON responses (`<= 64 KiB`, depth `<= 4`) are validated by `src/services/ai-response-validator.ts`: rejects `__proto__`/`constructor`/`prototype` keys, unknown properties, HTML/script injection patterns (`<script`, `javascript:`, `onerror=`), embedded credential patterns (`AIza...`, `Bearer ...`, `eyJ...`, `postgresql://...`), and cross-checks cited evidence IDs strictly against the local observed evidence catalog.

---

## 8. Responsible Usage & Reporting

- Only target local APIs running on your development machine that you own or are authorized to test.
- Local security findings and scores are non-exhaustive developer diagnostics and do not constitute CVSS grading or compliance certification.
- Report bugs or security concerns via the repository's GitHub issue tracker: [https://github.com/rainageorge14/project_reqly/issues](https://github.com/rainageorge14/project_reqly/issues) *(do not include real API keys, tokens, or sensitive trace payloads in public issues).*

---

## Related Documentation

- [README](../README.md)
- **MIT License:** `LICENSE` (`LICENSE.txt` inside packaged `.vsix`)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.txt)
- [Installation Guide](INSTALLATION.md)
- [Privacy Documentation](PRIVACY.md)
- [Troubleshooting Guide](TROUBLESHOOTING.md)
