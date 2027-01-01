# Installation & Setup Guide

> **Distribution Notice:** **Reqly Studio — API Testing & Security** (`v0.1.1`, extension ID `rainageorge.reqly-studio`, MIT-licensed for extension scope) is prepared for public distribution via **Visual Studio Marketplace**, **Open VSX**, and **GitHub Releases** following the `extension-v0.1.0` GitHub release of `rainageorge.reqly`. Listings and release downloads become available once each publication completes.

---

## 1. Prerequisites

- **Visual Studio Code:** Version `1.90.0` or newer (`engines.vscode: "^1.90.0"`).
- **Local Node.js Extension Host:** Standard desktop VS Code installation (`virtualWorkspaces: false`; browser environments such as `vscode.dev` are not supported).
- **Node.js & npm (for local source development):** Node.js 20+ recommended (`target: "node20"` in `esbuild.mjs`).
- **Trusted Local Workspace:** A local directory (`file://` scheme) granted Workspace Trust when working with project files or running requests.

> **Single-VSIX Cross-IDE Compatibility:** Manual verification passed in desktop VS Code (`1.150.0`) and Google Antigravity IDE using the single-VSIX package (`engines.vscode: "^1.90.0"`).

---

## 2. Installing `rainageorge.reqly-studio`

### Migrating From `rainageorge.reqly` (`v0.1.0`) or `reqly-dev.reqly` (Required First Step)

`rainageorge.reqly-studio` uses a new extension ID while preserving internal command (`reqly.openDashboard`), view (`reqly.dashboardView`), and container (`reqly`) identifiers. Simultaneous installation of both extension IDs causes command/view collisions, and VS Code / Antigravity isolate `SecretStorage`, `workspaceState`, `globalState`, and local storage per extension ID.

Required migration procedure:
1. **Uninstall** the previous extension build before installing `rainageorge.reqly-studio`:
   - **Extensions View UI:** Open Extensions (`Ctrl+Shift+X` / `Cmd+Shift+X`), locate `rainageorge.reqly` (or `reqly-dev.reqly`), click **Uninstall**, and reload the IDE window.
   - **PowerShell CLI:**
     ```powershell
     code --uninstall-extension rainageorge.reqly
     # If an earlier local build was installed:
     code --uninstall-extension reqly-dev.reqly
     ```
     *(Or use `antigravity --uninstall-extension rainageorge.reqly` in Antigravity IDE.)*
2. **Install `rainageorge.reqly-studio`** using one of the distribution options below, then reload the IDE window.
3. **Retrieve credentials from their original secure sources:** Do **not** attempt to export plaintext secrets from the previous extension, and **never** store secrets in source code, committed `.env` files, logs, or screenshots. Instead, retrieve your target API credentials and Google Gemini BYOK key from their original secure source (such as a password manager, local environment manager, or Google AI Studio) and enter them via Reqly Studio's native masked prompts.

### Option A — Visual Studio Marketplace or Open VSX (Once Published)

Once the extension listing is live on the target registry:
- **Visual Studio Marketplace (VS Code):** Open Extensions (`Ctrl+Shift+X` / `Cmd+Shift+X`), search `rainageorge.reqly-studio`, and click **Install**, or run:
  ```powershell
  code --install-extension rainageorge.reqly-studio
  ```
- **Open VSX (Compatible IDEs):** Search `rainageorge.reqly-studio` in your IDE's Open VSX Extensions view once published.

### Option B — Manual `.vsix` Installation (GitHub Releases Alternative)

1. Once published, download `reqly-studio-0.1.1.vsix` (and verify its `reqly-studio-0.1.1.vsix.sha256` checksum) from the repository's [GitHub Releases](https://github.com/rainageorge14/project_reqly/releases) — or package a local `.vsix` from `extension/` via `npm run vsix:pack`.
2. In VS Code or Antigravity IDE, open the Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`), open the `...` (**Views and More Actions**) menu, select **Extensions: Install from VSIX...**, and choose your downloaded `reqly-studio-0.1.1.vsix`.
3. Or install via PowerShell CLI (including isolated verification profiles if desired):

```powershell
# Desktop VS Code
code --install-extension "<path-to>\reqly-studio-0.1.1.vsix"

# Isolated profile example
code --profile "reqly-studio-verify" --install-extension "<path-to>\reqly-studio-0.1.1.vsix"

# Google Antigravity (use `antigravity` CLI if on PATH, or Extensions > Install from VSIX...)
antigravity --install-extension "<path-to>\reqly-studio-0.1.1.vsix"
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

- Click the **Reqly Studio** Activity Bar icon on the left side of VS Code to open the **Reqly Studio** sidebar view (`reqly.dashboardView`).
- Click **Dashboard** in the sidebar header, select any endpoint from the list, or execute **Reqly Studio: Open Dashboard** (`reqly.openDashboard`) from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) to open the **Reqly Studio** editor tab (`reqly.dashboardPanel`).

---

## 5. Starting & Targeting a Local API

Reqly Studio only sends HTTP/HTTPS requests to loopback addresses (`localhost`, `127.0.0.1`, `[::1]`). Start your local service (for example, `npm run dev` on port `3000` or a local fixture on port `4000`), then set the origin in **Target Environment** in the Reqly Studio sidebar (default `http://localhost:3000`) and click **Save**.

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

- From a newer registry version or `.vsix` build: update via Visual Studio Marketplace / Open VSX once published, or install the newer `.vsix` file via **Extensions: Install from VSIX...** or `code --install-extension <path-to-new.vsix>`.
- Upgrading from `rainageorge.reqly` (`v0.1.0`) or `reqly-dev.reqly` to `rainageorge.reqly-studio` installs a separate extension ID: you must **uninstall** the previous extension ID first to avoid command/view collisions (`reqly.openDashboard`, `reqly.dashboardView`), then retrieve credentials from their **original secure sources** rather than attempting to export plaintext secrets (and never store secrets in source code, committed environment files, logs, or screenshots).
- From source: pull updates, run `npm ci`, and re-run `npm run compile` (or `npm run package`).

### Uninstalling & Cleaning Up Data

- Uninstall via VS Code Extensions UI or PowerShell:

  ```powershell
  code --uninstall-extension rainageorge.reqly-studio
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
