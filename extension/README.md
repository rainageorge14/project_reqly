# Reqly — API Testing & Security

![Reqly Logo](media/reqly-icon.png)

Reqly is a local-first API discovery, automated testing, deterministic security scanning, and optional consent-gated Gemini failure analysis extension for VS Code-compatible IDEs (`v0.1.0` release candidate, extension ID `rainageorge.reqly`).

> **Release Status (`v0.1.0`):** Release candidate (`rainageorge.reqly`) prepared under the MIT license for **GitHub Releases first**, with Visual Studio Marketplace and Open VSX publishing planned afterward. Pre-licensing runtime checks passed manually on desktop VS Code (`1.150.0`) and Google Antigravity using the shared VSIX architecture; final manual installation verification of the rebranded licensed candidate VSIX (`extension/artifacts/release-candidate/reqly-0.1.0.vsix`) is the remaining pre-release gate.

---

## Features

### Implemented in v0.1.0

- **OpenAPI 3.x Discovery & Import:** Automatically scans workspaces for OpenAPI 3.x JSON and YAML specifications (up to `5 MB` per file / `500` normalized endpoints) or lets you manually pick a spec via **Import OpenAPI**. Swagger 2.0 files are explicitly rejected with a clear diagnostic.
- **Next.js App Router AST Discovery:** Extracts route handlers (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) and path parameters directly from `app/**/route.{ts,tsx,js,jsx,mjs,mts}` files using `typescript` (`createSourceFile`).
- **Lazy TypeScript Compiler Loading:** Bundles the TypeScript compiler into an isolated `dist/ts-compiler.cjs` chunk loaded only when Next.js route AST parsing runs, keeping extension activation and OpenAPI-only workflows lightweight.
- **Local HTTP/HTTPS Execution & Request Builder:** Executes requests strictly against approved loopback origins (`localhost`, `127.0.0.1`, `[::1]`) with tabs for **Parameters**, **Headers**, **Body**, **Auth**, and **History**, plus formatted JSON/text inspection in the **Response** viewer.
- **Origin-Scoped Authentication:** Supports **No Auth**, **Bearer Token**, **Basic Auth**, and **API Key** modes. Secrets are entered exclusively through masked VS Code prompts and stored in `SecretStorage` scoped by workspace and origin.
- **Sanitized Request History:** Retains up to `100` workspace entries storing only endpoint templates (or `[Manual request]` labels), HTTP methods, canonical status codes/phrases, timings, and redaction counts — never raw request/response bodies, credentials, cookies, or query strings.
- **Deterministic Automated Testing:** Generates up to `500` deterministic test cases (`12` test categories covering contract baselines, missing/invalid parameters, body validation, boundaries, and missing/invalid auth) and validates responses with bounded JSON Schema subset checks. Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) are skipped by default unless explicitly opted in and confirmed natively per request.
- **Local Security Analysis & Explainable Scoring:** Plans up to `100` non-destructive checks across **Authentication**, **Input Validation**, **Error Disclosure**, **Headers & CORS**, and **TLS / Transport**, computing an explainable heuristic score only when coverage reaches `>= 70%` with at least `5` conclusive checks.
- **Optional Gemini BYOK Failure Analysis:** When you choose to configure a personal Google Gemini API key in `SecretStorage` and verify a model, Reqly can analyze a failed test, security finding, or manual error response. Nothing is sent until you inspect the sanitized `<= 16 KiB` diagnostic prompt preview and confirm via a native VS Code modal dialog.
- **Single-VSIX Cross-IDE Compatibility:** Uses standard VS Code Extension APIs without dual codebases; manual runtime testing confirmed compatibility across desktop VS Code (`1.150.0`, `engines.vscode: ^1.90.0`) and Google Antigravity IDE (including light, dark, and high-contrast theme refinement).
- **Theme-Native Accessibility:** Built with VS Code CSS theme tokens supporting Dark, Light, and High Contrast themes alongside semantic ARIA roles and keyboard navigation.

### Deferred / Not Included in v0.1.0

- **Dual-Identity Authorization Probing:** Cross-user/BOLA checks are intentionally deferred and reported as untested rather than guessed.
- **Arbitrary Remote API Execution:** Outbound requests to non-loopback targets are blocked by policy.
- **Public Marketplace & Cloud Sync:** Visual Studio Marketplace and Open VSX listings are not yet published (GitHub Releases is the planned initial distribution channel), and no telemetry or cloud sync with the separate Reqly web application exists.

---

## Requirements

- **Visual Studio Code:** `^1.90.0` (Node.js desktop extension host; virtual/browser workspaces are disabled).
- **Trusted Local Workspace:** Must open a local `file://` folder and grant Workspace Trust (`Restricted Mode` disables scanning, importing, credential writes, HTTP execution, tests, security scans, and AI analysis).
- **Local API Server:** A backend or fixture server running on `http://localhost:<port>`, `http://127.0.0.1:<port>`, or `http://[::1]:<port>` (or `https://` with valid trusted certificates).
- **Optional Gemini API Key:** Required only if you opt into **AI Analysis**.

> **Standalone Extension:** Reqly v0.1.0 operates completely locally inside VS Code and does **not** require the Reqly web application, PostgreSQL, Prisma, Vercel deployment, or any shared server-side API keys.

---

## Installation

> **Distribution Plan:** Version `0.1.0` (`rainageorge.reqly`) is prepared for **GitHub Releases first**, followed later by Visual Studio Marketplace and Open VSX. No public release has been published yet.

### Local VSIX Installation (VS Code & Compatible IDEs)

1. Build or obtain the release-candidate archive (`extension/artifacts/release-candidate/reqly-0.1.0.vsix`).
2. Note on prior local verification builds: `rainageorge.reqly` is a separate extension identity from the earlier local-testing ID `reqly-dev.reqly`. Existing credentials or state stored under `reqly-dev.reqly` are not migrated automatically; uninstall or disable `reqly-dev.reqly` inside your testing profile and reconfigure workspace secrets as needed.
3. In VS Code (or Antigravity IDE), open the Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`), open the `...` menu, and select **Extensions: Install from VSIX...**, or run from PowerShell:

   ```powershell
   # Desktop VS Code
   code --install-extension ".\extension\artifacts\release-candidate\reqly-0.1.0.vsix"
   ```

> **Note:** Target-ID uninstall uses `rainageorge.reqly`. See [Installation Guide](docs/INSTALLATION.md) for isolated `--profile` commands for both VS Code and Antigravity.

### Local Source / Development Setup

See [Installation Guide](docs/INSTALLATION.md) for full PowerShell instructions to install extension dependencies, compile bundles, and launch the Extension Development Host (`Run Reqly Extension`).

---

## Quick Start

1. Open a local API or Next.js project (`File > Open Folder...`) in VS Code.
2. Review VS Code's Workspace Trust prompt and trust the workspace only if you trust the repository contents.
3. Click the **Reqly** icon in the Activity Bar or run **Reqly: Open Dashboard** from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
4. In the sidebar, click **Scan Workspace** to discover OpenAPI 3.x specs and Next.js routes, or click **Import OpenAPI** to select a spec file.
5. Set your local server origin under **Target Environment** (default `http://localhost:3000`) and click **Save**.
6. Select any discovered endpoint from the sidebar list to open the **Request Builder** tab.
7. Adjust **Parameters**, **Headers**, **Body**, or **Auth**, then click **Send** (confirming state-changing requests if prompted) and inspect the **Response**.
8. Open the **Automated Tests** tab, click **Generate Workspace Suite**, provide any required path/query test inputs, and click **Run Workspace Suite** (or **Run Endpoint Suite**).
9. Open the **Security** tab and click **Scan Workspace APIs** (or **Scan Selected Endpoint**) to review deterministic findings, check coverage, and view score deductions.
10. Optionally open the **AI Analysis** tab, expand **Provider Setup**, click **Configure API Key**, **Verify Model**, and trigger failure analysis on a specific failed item (`Prepare` -> preview diagnostic context -> **Confirm & Send to Gemini...**).

---

## Security & Privacy

- **Loopback-Only Execution:** API requests are pinned at lookup and socket connection time to `127.0.0.1` or `::1` with manual redirects (`3xx` responses are never auto-followed) and strict TLS verification (`rejectUnauthorized: true`).
- **Separate Optional AI Channel:** When explicitly initiated and confirmed by the user, only sanitized structural diagnostic digests (excluding raw bodies, target API keys, cookies, query values, and absolute paths) are sent over HTTPS to `https://generativelanguage.googleapis.com` authenticated with the user's Gemini BYOK key in `x-goog-api-key`.
- Read full boundaries and data-handling guarantees in [Security Model](docs/SECURITY.md) and [Privacy Policy](docs/PRIVACY.md).

---

## Known Limitations

- Requests to external/public domains and cloud metadata endpoints are rejected (`Loopback Only`).
- Virtual workspaces (`virtualWorkspaces: false`) and browser VS Code (`vscode.dev`) are unsupported.
- Untrusted workspaces enter `Restricted Mode` (`untrustedWorkspaces: "limited"`).
- Local security findings and scores are deterministic heuristic checks, **not** comprehensive penetration testing or CVSS security certification.
- AI failure explanations may contain inaccuracies and should be treated strictly as advisory triage.
- Pre-licensing runtime verification covered desktop VS Code (`1.150.0`) and Google Antigravity; this does not imply official vendor endorsement or universal compatibility across every IDE fork, and final manual installation verification of the `rainageorge.reqly` licensed VSIX remains required before public release.
- Installing `rainageorge.reqly` alongside or after an earlier `reqly-dev.reqly` test build does not automatically migrate `SecretStorage` or `workspaceState` entries.
- GitHub Releases is the initial planned distribution channel; public Visual Studio Marketplace and Open VSX listings are not yet published (`rainageorge` marketplace publisher registration/listing pending public distribution).

---

## Development

Run all commands inside the `extension/` directory:

```powershell
# Install pinned dependencies from package-lock.json
npm ci

# Run the automated extension test suite
npm test

# Type-check host, webview, and test TypeScript configs
npm run typecheck

# Build development bundles with source maps
npm run compile

# Watch mode for active development
npm run watch

# Build minified production bundles (dist/extension.js, dist/ts-compiler.cjs, dist/webview.js, dist/styles.css)
npm run package
```

> **Note:** `npm run package` produces production-ready bundles under `dist/` with source maps stripped; use `npm run vsix:pack -- --out artifacts/release-candidate/reqly-0.1.0.vsix` and `npm run vsix:validate -- artifacts/release-candidate/reqly-0.1.0.vsix` to package and verify a `.vsix` archive without overwriting prior artifacts. To launch the Extension Development Host during development, open `extension/` in VS Code and press **F5** (`Run Reqly Extension` in `.vscode/launch.json`).

---

## License

This extension (`extension/`) and the six explicitly authorized shared OpenAPI files (`lib/openapi/index.ts`, `lib/openapi/normalizer.ts`, `lib/openapi/parser.ts`, `lib/openapi/resolver.ts`, `lib/openapi/validator.ts`, and `lib/openapi/types.ts`) are licensed under the [MIT License](LICENSE). The rest of the repository outside that scope is not covered by this MIT grant. Bundled third-party runtime components retain their original licenses and copyright notices in [Third-Party Notices](THIRD_PARTY_NOTICES.txt).

---

## Links

- **GitHub Repository:** [https://github.com/rainageorge14/project_reqly.git](https://github.com/rainageorge14/project_reqly.git)
- **Issue Tracker:** [https://github.com/rainageorge14/project_reqly/issues](https://github.com/rainageorge14/project_reqly/issues)
- **Extension Documentation:**
  - [Installation Guide](docs/INSTALLATION.md)
  - [Privacy Documentation](docs/PRIVACY.md)
  - [Security Architecture](docs/SECURITY.md)
  - [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
  - [Changelog](CHANGELOG.md)
- **Web Application Note:** The repository also hosts the separate Next.js Reqly web application. The VS Code extension operates independently and does not require or automatically sync with that web application.
