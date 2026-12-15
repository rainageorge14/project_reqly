# Installation & Setup Guide

> **Distribution Notice:** **Reqly — API Testing & Security** (`v0.1.0`, extension ID `rainageorge.reqly`, MIT-licensed for extension scope) is prepared for initial distribution via **GitHub Releases**, with Visual Studio Marketplace and Open VSX planned afterward. No public release is published yet, and final manual installation verification of the licensed candidate `.vsix` remains required.

---

## 1. Prerequisites

- **Visual Studio Code:** Version `1.90.0` or newer (`engines.vscode: "^1.90.0"`).
- **Local Node.js Extension Host:** Standard desktop VS Code installation (`virtualWorkspaces: false`; browser environments such as `vscode.dev` are not supported).
- **Node.js & npm (for local source development):** Node.js 20+ recommended (`target: "node20"` in `esbuild.mjs`).
- **Trusted Local Workspace:** A local directory (`file://` scheme) granted Workspace Trust when working with project files or running requests.

> **Single-VSIX Cross-IDE Compatibility:** Prior pre-licensing local VSIX builds passed manual runtime checks in both desktop VS Code (`1.150.0`) and Google Antigravity IDE using the same single VSIX architecture. Final manual verification of `rainageorge.reqly` in isolated profiles is documented below.

---

## 2. Installing the Local Candidate VSIX

### Pre-Install Note on `reqly-dev.reqly`

Switching `"publisher"` from `reqly-dev` to `rainageorge` creates a distinct extension ID (`rainageorge.reqly`). VS Code and Antigravity do **not** migrate workspace state or `SecretStorage` credentials automatically between publisher IDs. Remove or disable `reqly-dev.reqly` inside your isolated test profile before installing `rainageorge.reqly`, and reconfigure target API or Gemini BYOK secrets as needed.

### Via IDE UI

1. Open the Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`).
2. Select the `...` (**Views and More Actions**) menu in the top-right corner of the Extensions panel.
3. Click **Extensions: Install from VSIX...**.
4. Choose `extension\artifacts\release-candidate\reqly-0.1.0.vsix` and reload the window if prompted.

### Via PowerShell CLI (VS Code & Antigravity)

```powershell
# Desktop VS Code (isolated testing profile example)
code --profile "reqly-verify" --uninstall-extension reqly-dev.reqly
code --profile "reqly-verify" --install-extension ".\extension\artifacts\release-candidate\reqly-0.1.0.vsix"

# Google Antigravity (use `antigravity` CLI if available on PATH, or UI Install from VSIX...)
antigravity --profile "reqly-verify" --uninstall-extension reqly-dev.reqly
antigravity --profile "reqly-verify" --install-extension ".\extension\artifacts\release-candidate\reqly-0.1.0.vsix"
```

---

## 3. Local Development Installation (From Source)

Run the following PowerShell commands inside the repository's `extension` directory:

```powershell
Set-Location ".\extension"

# 1. Install pinned dependencies from package-lock.json
npm ci

# 2. Verify TypeScript types across host, webview, and tests
npm run typecheck

# 3. Build development bundles (or run npm run package for production minified bundles)
npm run compile
```

To run the extension in an isolated Extension Development Host:

1. Open the `extension/` folder directly in VS Code (`code .`).
2. Press **F5** (or run **Run Reqly Extension** from the **Run and Debug** panel, which runs `.vscode/tasks.json` `"npm: compile"` automatically).
3. In the newly launched Extension Development Host window, open a local project folder containing your API or Next.js routes.

---

## 4. Opening the Sidebar & Dashboard

- Click the **Reqly** Activity Bar icon on the left side of VS Code to open the **Reqly 2.0** sidebar view (`reqly.dashboardView`).
- Click **Dashboard** in the sidebar header, select any endpoint from the list, or execute **Reqly: Open Dashboard** (`reqly.openDashboard`) from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) to open the **Reqly 2.0** editor tab (`reqly.dashboardPanel`).

---

## 5. Starting & Targeting a Local API

Reqly only sends HTTP/HTTPS requests to loopback addresses (`localhost`, `127.0.0.1`, `[::1]`). Start your local service (for example, `npm run dev` on port `3000` or a local fixture on port `4000`), then set the origin in **Target Environment** in the Reqly sidebar (default `http://localhost:3000`) and click **Save**.

---

## 6. Importing OpenAPI Specs & Discovering Next.js Routes

- **Automatic Discovery:** Click **Scan Workspace** in the sidebar (`Discovery` section). Reqly scans up to `200` candidate files (`<= 20 MB` total, `<= 20,000` traversed entries) for OpenAPI 3.x JSON/YAML specs (`<= 5 MB`) and Next.js App Router `app/**/route.{ts,tsx,js,jsx,mjs,mts}` files (`<= 512 KB`).
- **Manual OpenAPI Import:** Click **Import OpenAPI** in the sidebar to select a local `.json`, `.yaml`, or `.yml` OpenAPI 3.x file via VS Code's file picker.

---

## 7. Configuring Target API Authentication

1. Open the **Request Builder** tab and select **Auth**.
2. Choose **Bearer Token**, **Basic Auth** (enter `Username` first), or **API Key** (enter header/query key `Name` and `Send In` placement).
3. Click **Configure Credential...** (or **Replace Credential...**) and enter the secret in VS Code's native masked input prompt (`password: true`).
4. Target credentials are stored in VS Code `SecretStorage` scoped to the current workspace and target origin (`http://localhost:<port>`).

---

## 8. Optional Gemini BYOK Setup

Gemini failure analysis is completely optional; all discovery, manual execution, automated testing, and security checks work without it.

1. Open the **AI Analysis** tab and expand **Provider Setup**.
2. Click **Configure API Key** and paste your personal Google Gemini API key into VS Code's masked prompt.
3. Click **Discover Models** or select/enter a model ID (default `gemini-2.5-flash`) and click **Verify Model**.
4. Production AI analysis requires both a stored key and **Model: verified** status.

---

## 9. Updating & Uninstalling

### Updating

- From a newer `.vsix` build: install the newer `.vsix` file via **Extensions: Install from VSIX...** or `code --install-extension <path-to-new.vsix>`.
- Upgrading from `reqly-dev.reqly` to `rainageorge.reqly` installs a separate extension ID; uninstall `reqly-dev.reqly` cleanly if no longer needed and re-enter any credentials under `rainageorge.reqly`.
- From source: pull updates, run `npm ci`, and re-run `npm run compile` (or `npm run package`).

### Uninstalling & Cleaning Up Data

- Uninstall via VS Code Extensions UI or PowerShell:

  ```powershell
  code --uninstall-extension rainageorge.reqly
  ```

> **Important Retention Note:** Uninstalling a VS Code extension does **not** automatically erase all stored entries from VS Code `SecretStorage`, `workspaceState`, or the extension storage directory (`request-history-*.json`, `test-storage-*.json`, `security-storage-*.json`).
>
> To delete secrets using verified in-product controls **before** uninstalling:
> - Under **Request Builder > Auth**, click **Remove Credential** for configured target credentials on each origin.
> - Under **AI Analysis > Provider Setup**, click **Remove Key** to delete your Gemini BYOK key (`reqly.ai.gemini.apiKey`).
> - Click **Clear History** in **Request Builder > History**, and use the corresponding **Clear Test History** / **Clear Security History** controls in **Automated Tests** and **Security** to wipe local JSON history files for that workspace.

---

## Related Documentation

- [README](../README.md)
- **MIT License:** `LICENSE` (`LICENSE.txt` inside packaged `.vsix`)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.txt)
- [Privacy Documentation](PRIVACY.md)
- [Security Architecture](SECURITY.md)
- [Troubleshooting Guide](TROUBLESHOOTING.md)
