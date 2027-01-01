# Privacy & Data Handling

This document describes exactly how **Reqly Studio — API Testing & Security (`rainageorge.reqly-studio`, `v0.1.1`)** stores, isolates, redacts, and transmits data, mapped directly to the extension host implementation.

---

## 1. Host vs. Webview Isolation

All credential handling, local filesystem scanning, loopback HTTP execution, persistent local storage, and external Gemini HTTPS communication execute strictly inside the **extension host** (`src/services/host-controller.ts`).

The React webview runs inside a sandboxed VS Code iframe (`ReqlyViewProvider.ts`) and **never receives raw target secrets, raw Gemini API keys, or filesystem credentials**. Credential messages reject any payload containing raw secret fields (`saveAuthSecret` only triggers a native host-side masked prompt via `vscode.window.showInputBox({ password: true })`).

---

## 2. Local Persistence & Storage Boundaries

### VS Code `SecretStorage` (`src/services/secret-storage.ts`)

All secrets are stored via `context.secrets` under the `reqly.` key prefix:

- **Target API Credentials (`src/services/auth-resolver.ts`):** Scoped per workspace (`getWorkspaceScopeId()`) and normalized target origin (`scheme://host:port`). A Bearer/Basic/API-key secret configured for `http://localhost:3000` is never reused for `http://localhost:4000` or another workspace.
- **Google Gemini BYOK Key (`src/services/ai-credentials.ts`):** Stored globally under key `ai.gemini.apiKey` (qualified by `SecretStorageService` as `reqly.ai.gemini.apiKey`), isolated completely from target API credentials. Replacing or deleting this key increments a monotonic non-secret host credential revision (`HostAiCredentialRevision`) that immediately invalidates prior AI consent approvals and cache entries.

### Lightweight Workspace Metadata (`context.workspaceState`)

`src/services/workspace-storage.ts` stores only non-secret workspace metadata:
- `reqly.baseUrl`: Approved loopback target URL (default `http://localhost:3000`).
- `reqly.authStatuses`: Presence booleans and scope metadata (`hasSecret: true/false`), never secret values.
- `reqly.ai.gemini.selectedModel`: Selected Gemini model ID string (default `gemini-2.5-flash`).

### Extension Storage Directory (`context.storageUri ?? context.globalStorageUri`)

Larger workspace-scoped JSON logs are stored as separate sanitized files capped at `2 MiB` each:
- **Manual Request History (`request-history-<digest>.json`, `src/services/request-history.ts`):** Max `100` entries per workspace. Retains HTTP method, trusted endpoint template or conservative `[Manual request]` label for manually entered paths, canonical numeric status + RFC reason phrase (`http.STATUS_CODES`), response latency, payload byte size, truncated (`<= 256` chars) error message scrubbed of known credentials, redaction counts (`headersRedacted`, `queryParamsRedacted`), and `bodyOmitted: true`. **Request/response bodies, Authorization headers, cookies, and query values are never persisted.**
- **Automated Test Storage (`test-storage-<digest>.json`, `src/services/test-storage.ts`):** Max `500` generated test references, `25` test runs, `200` results per run (`<= 2 MiB`). Stores structured assertion outcomes without raw request/response bodies, credentials, or arbitrary assertion failure snippets.
- **Security Scan Storage (`security-storage-<digest>.json`, `src/services/security-storage.ts`):** Max `10` scan summaries, `200` findings/scan, `100` checks/scan (`<= 2 MiB`). Strips raw query parameters, UUIDs/opaque tokens, stack paths, and bodies, reconstructing trusted endpoint templates locally.

> **Not Retained on Disk:** AI analysis results and prepared snapshots remain **strictly in memory** (`AiAnalysisCache`, `25` max entries, `256 KiB` total serialized cap, `15`-minute TTL) and are never written to disk, `workspaceState`, or storage JSON files.

---

## 3. Optional Google Gemini External Transmission & Consent

By default, **zero data is sent outside your machine**. External network calls to Google Gemini occur **only** if you configure your own Gemini API key and explicitly click **Discover Models**, **Verify Model**, or confirm an AI failure analysis.

### Destination & Authentication Header (`src/services/ai-provider.ts`)

- Fixed destination origin: `https://generativelanguage.googleapis.com` (hostname pinned, port `443`, redirects disabled, TLS verification strictly enforced).
- Your personal Gemini BYOK API key is sent **only** in the `x-goog-api-key` HTTPS request header for Google Gemini authentication (never via `Authorization`, never inside URL query parameters, never inside AI prompt text, webview state, logs, cache, or history).

### What Is Excluded vs. Sent in Diagnostic Prompts (`src/services/ai-redactor.ts`, `src/services/ai-prompt-builder.ts`)

Reqly constructs an **allowlist-first** diagnostic digest before sending anything:

- **Excluded / Never Sent:**
  - Target API keys, Bearer/Basic tokens, cookies, sensitive headers, and sensitive query parameters.
  - Raw request bodies and raw HTTP response bodies.
  - Raw query strings and dynamic resource IDs.
  - Local server addresses (`localhost`, ports) and absolute filesystem paths.
  - Workspace identifiers, test suite source code, or raw OpenAPI files.
  - **Opaque Endpoint Placeholders by Default:** Static route segments (e.g., `/api/schema-mismatch` -> `/segment-1/segment-2`) and schema property names are replaced with structural placeholders by default so confidential domain terminology is not transmitted; the original endpoint label stays strictly local in the UI.
- **Included (Strictly Bounded, `<= 8 KiB` digest inside `<= 16 KiB` total UTF-8 prompt):**
  - Target kind (`failed-test`, `security-finding`, or `manual-response`), HTTP method, opaque structural endpoint descriptor, HTTP status codes, test/check category, redacted assertion expectation/failure codes, structural JSON paths, security check codes/severity/evidence codes, and prompt-injection-neutralized metadata.

### Explicit Per-Request Consent Workflow (`src/services/ai-analyzer.ts`, `webview/components/AiDashboard.tsx`)

1. **Prepare (`prepareAiAnalysis`):** Runs 100% locally with zero network requests and renders the exact `System Instruction` and `Exact Outgoing User Prompt` JSON in the webview.
2. **Review & Confirm (`confirmAiAnalysis`):** Clicking **Confirm & Send to Gemini...** opens a native VS Code modal confirmation dialog (`vscode.window.showWarningMessage({ modal: true })`) protected by a synchronous single-flight host lock.
3. **Cryptographic Approval Binding:** Host approval binds tightly to the normalized digest SHA-256 fingerprint, prompt schema version (`1.1.0`), provider (`gemini`), selected verified model, host credential revision, analysis target ID, workspace scope, and a `5`-minute approval TTL (`MAX_AI_CONSENT_TTL_MS: 15 min`). Changing any of those parameters or revoking Workspace Trust cancels or invalidates execution before dispatch.

---

## 4. Credential & History Deletion Controls

- **Target API Credentials:** Open **Request Builder > Auth**, select the auth mode/scope, and click **Remove Credential** (`clearAuthSecret`).
- **Gemini BYOK API Key:** Open **AI Analysis > Provider Setup** and click **Remove Key** (`clearAiApiKey`).
- **In-Memory AI Cache:** Clears automatically on extension deactivation or model/key/trust changes, or immediately via **Clear Session Cache** (`clearAiCache`).
- **Local History Files:** Clear using **Clear History** (Request Builder), **Clear Test History** (Automated Tests), and **Clear Security History** (Security).

> **Identity Transition Note:** Changing extension ID from `rainageorge.reqly` (`v0.1.0`) or the earlier local testing ID (`reqly-dev.reqly`) to `rainageorge.reqly-studio` (`v0.1.1`) creates a separate extension installation. Stored `SecretStorage` keys, `workspaceState`, `globalState`, and local storage directories are isolated per extension identity (`rainageorge.reqly-studio` vs `rainageorge.reqly`) and are never read or migrated automatically.
>
> Uninstall `rainageorge.reqly` (and any local `reqly-dev.reqly` build) before installing `rainageorge.reqly-studio` to prevent internal command/view identifier collisions. When re-configuring credentials, retrieve target API secrets and Gemini API keys from their **original secure sources** rather than exporting plaintext secrets from the prior extension, and never store secrets in source code, committed environment files, logs, or screenshots.
>
> Uninstalling an extension removes code binaries, not necessarily VS Code `SecretStorage` or `workspaceState`/`storageUri` directories; remove sensitive keys using the in-UI controls above prior to uninstalling if full cleanup is desired.

---

## 5. Honest Privacy Caveats

- **External Transfer When Using AI:** If you enable Gemini BYOK and approve an analysis (or click **Discover Models** / **Verify Model**), outbound HTTPS traffic containing your API key header and/or sanitized diagnostic context leaves your computer to `generativelanguage.googleapis.com`.
- **Third-Party Provider Policies:** Google Gemini data retention, abuse monitoring, and training terms are governed solely by your Google AI API plan and Google's terms of service; Reqly cannot guarantee third-party provider retention policies.
- **Redaction Boundaries:** Allowlist-first projection and structural placeholders greatly reduce sensitive-data risk, but automated sanitization cannot mathematically guarantee zero leakage if arbitrary proprietary meanings appear inside allowed fields — always review the full **Review Outgoing Diagnostic Context & Consent** JSON preview before confirming.

---

## Related Documentation

- [README](../README.md)
- **MIT License:** `LICENSE` (`LICENSE.txt` inside packaged `.vsix`)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.txt)
- [Installation Guide](INSTALLATION.md)
- [Security Architecture](SECURITY.md)
- [Troubleshooting Guide](TROUBLESHOOTING.md)
