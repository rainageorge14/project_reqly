# Reqly 2.0 — VS Code Extension

API testing, security analysis, and intelligent debugging directly inside your code editor.

> **Development Status (Day 1 Foundation):** This package currently implements the isolated VS Code extension scaffold, Activity Bar container, command registration, local storage/SecretStorage service boundaries, and React webview shell. API discovery, HTTP execution, test generation, security scanning, and AI analysis will be added in subsequent phases.

## Temporary Publisher Notice

`package.json` currently uses a temporary local development publisher identifier (`"publisher": "reqly-dev"`). Replace this with your verified Visual Studio Marketplace publisher ID before publishing publicly.

## Scripts

Run from `reqly/extension/`:

- `npm run typecheck` — Type-checks extension host (`tsconfig.json`) and React webview (`tsconfig.webview.json`).
- `npm run compile` — Bundles both the Node.js extension host (`dist/extension.js`) and React webview (`dist/webview.js`, `dist/styles.css`).
- `npm run watch` — Runs esbuild in watch mode for local development.
- `npm run package` — Runs type checking followed by minified production builds.

## Launching Locally

1. Open `reqly/extension/` in VS Code.
2. Press **F5** (or run **Run Reqly Extension** from the Run and Debug panel).
3. In the Extension Development Host window, open the **Reqly** Activity Bar icon or run **Reqly: Open Dashboard** from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
