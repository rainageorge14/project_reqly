# Troubleshooting Guide

Solutions below match the actual checks and safeguards implemented in **Reqly Studio — API Testing & Security (`rainageorge.reqly-studio`, `v0.1.1`)**.

> Never attempt to bypass security errors by disabling Workspace Trust protections, TLS verification, or loopback checks.

---

## 1. Reqly Icon Does Not Appear in the Activity Bar

- **Cause:** Extension is not installed/running in the current VS Code window, you are in a virtual workspace (`vscode-vfs://` / `vscode.dev`), or the Activity Bar icon is hidden by user UI layout settings.
- **Resolution:**
  - Verify a local `file://` folder is open (Reqly sets `capabilities.virtualWorkspaces.supported: false`).
  - Run **Reqly Studio: Open Dashboard** (`reqly.openDashboard`) from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
  - If running from source, open `extension/` in VS Code and press **F5** (`Run Reqly Extension`), then check the **Reqly Studio** Output channel (**View > Output > Reqly Studio**) for activation logs.

---

## 2. Restricted Mode / Untrusted Workspace Banner

- **Symptom:** Sidebar/Dashboard buttons (**Scan Workspace**, **Import OpenAPI**, **Send**, **Run Workspace Suite**, **Scan Workspace APIs**, **Configure API Key**) are disabled with `"Workspace is in Restricted Mode"` or `UNTRUSTED_WORKSPACE`.
- **Resolution:** Review the repository code first. If you trust the project, open VS Code's Workspace Trust manager (**Manage > Workspace Trust** or click the **Restricted Mode** status badge in VS Code) and trust the workspace. Reqly listens to `onDidGrantWorkspaceTrust` and unlocks automatically.

---

## 3. No Workspace Folder Opened

- **Symptom:** Sidebar shows `"No workspace folder open"` and **Scan Workspace** is disabled.
- **Resolution:** Open a local folder via **File > Open Folder...** to scan Next.js routes or auto-discovered specs. Alternatively, you can still use **Import OpenAPI** (when trusted) or send manual requests in **Request Builder**.

---

## 4. No Endpoints Discovered (`Scan Workspace`)

- **Causes & Checks:**
  - OpenAPI file exceeds `5 MB` or is outside the first `200` candidate files (`20 MB` / `20,000` entry scan limits) or lives inside excluded directories (`node_modules`, `.next`, `dist`, `build`, `.git`). Use **Import OpenAPI** to target a specific spec file directly.
  - Next.js routes use Pages Router (`pages/api/...`) or unsupported file names instead of App Router (`app/**/route.{ts,tsx,js,jsx,mjs,mts}` or `src/app/**/route.*`), or route files exceed `512 KB`. Expand **Show diagnostics** in the sidebar to see exact scan codes and reasons.

---

## 5. Unsupported OpenAPI Input

- **Symptom:** Import/scan rejects the specification with an unsupported version or parse diagnostic.
- **Resolution:** Reqly supports **OpenAPI 3.x** (JSON and YAML). **Swagger 2.0** (`"swagger": "2.0"`) is intentionally rejected with a diagnostic. Convert Swagger 2.0 specs to OpenAPI 3.0.x or 3.1.x before importing.

---

## 6. Local Server Unavailable (`ECONNREFUSED` / Network Error)

- **Symptom:** Manual requests or automated tests fail to connect.
- **Resolution:**
  - Verify your local API server is running and listening on the exact protocol and port set in **Target Environment** (e.g., `http://localhost:3000` vs `http://127.0.0.1:4000`).
  - On Windows, if your server binds only to `127.0.0.1` while **Target Environment** uses `localhost` (which can prefer `::1` or IPv4 depending on server bind), switch **Target Environment** explicitly to `http://127.0.0.1:<port>`.
  - If using `https://localhost:<port>`, ensure the server presents a locally trusted certificate (`rejectUnauthorized: true` cannot be bypassed).

---

## 7. Non-Loopback Target Rejected

- **Symptom:** **Target Environment** marks input invalid (`Loopback Only`) or host rejects with `POLICY_VIOLATION`.
- **Cause:** Reqly blocks all remote hostnames, LAN IPs (`192.168.x.x`, `10.x.x.x`), cloud metadata IPs (`169.254.169.254`), embedded credentials (`http://user:pass@localhost`), and obfuscated IP notations.
- **Resolution:** Use only `http://` or `https://` with `localhost`, `127.0.0.1`, or `[::1]` and an explicit port `1–65535`. If importing an OpenAPI spec whose `servers` block uses a production domain, override **Target Environment** locally in the sidebar.

---

## 8. Mutating Request Not Authorized / Cancelled

- **Symptom:** `POST`, `PUT`, `PATCH`, or `DELETE` requests cancel immediately, or automated tests / security scans skip mutating endpoints.
- **Cause:** Every state-changing request requires native VS Code modal confirmation (`confirmStateChangingRequest`), and automated test/security runners skip mutating methods unless the **Allow mutating methods** opt-in checkbox is enabled (still prompting natively per request).
- **Resolution:** Click **Confirm** on the VS Code modal dialog only if you intend to send that mutating request against your local server, or leave mutating tests disabled for read-only verification.

---

## 9. Request Timeout (`TIMEOUT`)

- **Symptom:** Requests abort after exceeding the configured timeout (default `10,000 ms`, allowed range `100–30,000 ms`; automated suites enforce an aggregate `60,000 ms` limit).
- **Resolution:** Increase the per-request timeout up to `30,000 ms` in **Request Builder**, optimize slow local endpoints (such as blocking database calls or infinite middleware), or cancel long runs cleanly with **Cancel**.

---

## 10. Invalid or Missing Gemini API Key (`AI_KEY_MISSING` / `AI_KEY_INVALID` / `AI_ACCESS_DENIED`)

- **Resolution:**
  1. Open **AI Analysis > Provider Setup**.
  2. Click **Configure API Key** (or **Replace API Key**) and paste a valid Google Gemini API key without leading/trailing whitespace.
  3. Confirm you are connected to the internet and your Google AI Studio / Gemini key permits `generativelanguage.googleapis.com` access.
  4. Re-run **Verify Model** after replacing the key (replacing the key resets consent state cleanly).

---

## 11. Gemini Model Verification Failure (`AI_MODEL_UNSUPPORTED` / `unverified`)

- **Symptom:** **Confirm & Send to Gemini...** stays disabled with `"Model verification required"` or reports model invalid/unsupported.
- **Resolution:**
  - Click **Discover Models** under **AI Analysis > Provider Setup** to fetch models supporting `generateContent`, choose one from the dropdown (such as `gemini-2.5-flash`), and click **Verify Model**.
  - Check **Output > Reqly Studio** if network errors (`AI_NETWORK_ERROR` / TLS issues) occur behind a corporate proxy.

---

## 12. Provider Rate Limits or Quota Exhausted (`AI_RATE_LIMITED` / `AI_QUOTA_EXHAUSTED`)

- **Cause:** HTTP `429` or Google Gemini quota exhaustion is intentionally **not retried** automatically to avoid hammering rate-limited quotas.
- **Resolution:** Wait until your rate-limit window resets, check billing/quota limits for your Gemini API key, or switch to a supported lower-cost model via **Provider Setup > Discover Models** + **Verify Model**.

---

## 13. AI Analysis Validation Failure (`AI_MALFORMED_RESPONSE`)

- **Cause:** Gemini returned unstructured prose, invalid JSON (`> 64 KiB`), prohibited HTML/credential patterns, or ungrounded evidence IDs that failed `ai-response-validator.ts`.
- **Resolution:** Use **Prepare AI Analysis** / **Force Refresh** to retry with fresh consent, or switch to a more capable verified model such as `gemini-2.5-pro`. Remember you can always inspect deterministic test assertions and security findings directly without AI.

---

## 14. Extension Build or Local Launch Problems

- **Check pinned install:** Run `npm ci` (inside `extension/`) rather than modifying `package-lock.json`.
- **Stale dev artifacts:** Run `npm run package` to clean `dist/` via `cleanDistDirectorySafe` and rebuild `extension.js`, `ts-compiler.cjs`, `webview.js`, and `styles.css`.
- **Bundling/Isolation errors:** Ensure `extension/node_modules` is installed (`yaml`, `typescript`, `react`, `react-dom`); `esbuild.mjs` rejects any dependency resolved outside `extension/node_modules`.
- **Check all gates:**

  ```powershell
  Set-Location ".\extension"
  npm test
  npm run typecheck
  npm run compile
  npm run package
  ```

---

## 15. Transitioning From `rainageorge.reqly` (`v0.1.0`) to `rainageorge.reqly-studio` (`v0.1.1`)

- **Symptom:** Previously stored target credentials or Gemini API keys no longer appear after installing `rainageorge.reqly-studio`, or commands/views conflict when both extensions are present.
- **Cause:** `rainageorge.reqly-studio` is a separate extension ID (`SecretStorage`, `workspaceState`, `globalState`, and storage paths are isolated by VS Code/Antigravity per extension identity), while both extensions share internal command (`reqly.openDashboard`), view (`reqly.dashboardView`), and container (`reqly`) identifiers.
- **Resolution:**
  1. **Uninstall** the prior extension (`code --uninstall-extension rainageorge.reqly`, and `reqly-dev.reqly` if installed, or via **Extensions > Uninstall**) and reload the IDE before installing `rainageorge.reqly-studio`.
  2. Retrieve your target API credentials and Gemini BYOK API key from their **original secure sources** (never export plaintext secrets from the old extension, and never store secrets in source code, committed environment files, logs, or screenshots).
  3. Re-enter them via **Request Builder > Auth > Configure Credential...** and **AI Analysis > Provider Setup > Configure API Key**.

---

## Related Documentation

- [README](../README.md)
- **MIT License:** `LICENSE` (`LICENSE.txt` inside packaged `.vsix`)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.txt)
- [Installation Guide](INSTALLATION.md)
- [Privacy Documentation](PRIVACY.md)
- [Security Architecture](SECURITY.md)
