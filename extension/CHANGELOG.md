# Changelog

All notable changes to the **Reqly Studio — API Testing & Security** VS Code extension (formerly packaged under `rainageorge.reqly` in `v0.1.0`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/).

> **Release Note:** Version `0.1.1` (`rainageorge.reqly-studio`) updates the extension identity for Visual Studio Marketplace, Open VSX, and GitHub Releases distribution while preserving all `v0.1.0` capabilities, MIT licensing scope, and security controls. Version `0.1.0` (`rainageorge.reqly`) remains published at tag [`extension-v0.1.0`](https://github.com/rainageorge14/project_reqly/releases/tag/extension-v0.1.0). Registry and release asset availability for `v0.1.1` applies once public distribution finishes.

---

## [0.1.1] - Unreleased

### Changed

- **Marketplace Extension Identity Update (`Reqly Studio`):**
  - Updated package `name` from `reqly` to `reqly-studio` (`extension` ID `rainageorge.reqly-studio`), `displayName` to `Reqly Studio — API Testing & Security`, `version` to `0.1.1`, and user-facing headings/labels in Sidebar, Dashboard, Webview panel, and Output channel (`Reqly Studio`).
  - Resolves Visual Studio Marketplace extension name collision with existing third-party identifier `'reqly'` while preserving `publisher: "rainageorge"`, `license: "MIT"` scope, author metadata (`Raina George`), and website link (`https://project-reqly-tsdj.vercel.app/`).
  - Preserves all core features, security guarantees, and internal identifiers (`reqly.openDashboard`, `reqly.dashboardView`, storage schemas).
  - Added migration guidance for existing `rainageorge.reqly` (`v0.1.0`) and `reqly-dev.reqly` users: uninstall the old extension before installing `rainageorge.reqly-studio` (to avoid internal `reqly.openDashboard` and `reqly.dashboardView` identifier collisions), reload the IDE, and retrieve target credentials and Gemini API keys from their original secure sources rather than exporting plaintext secrets (`SecretStorage`, `workspaceState`, `globalState`, and local storage paths are isolated per extension ID).

---

## [0.1.0] - 2026-12-15 (`extension-v0.1.0`, `rainageorge.reqly`)

### Added

- **Extension Foundation & Dashboard (`Reqly 2.0`):**
  - Activity Bar view container (`reqly`), sidebar view (`reqly.dashboardView`), dashboard tab (`Reqly: Open Dashboard`), output logging channel, `WorkspaceStorageService`, and `SecretStorageService`.
  - React webview interface bundled cleanly with `esbuild` alongside an isolated Next.js/Vercel build configuration.
- **API Discovery Engine:**
  - OpenAPI 3.x JSON and YAML discovery and manual file import (**Import OpenAPI**), with explicit rejection diagnostics for Swagger 2.0 and oversized specs (`> 5 MB`).
  - Next.js App Router AST route parser (`app/**/route.{ts,tsx,js,jsx,mjs,mts}`) preserving deterministic endpoint identifiers and scan bounds.
- **Secure Local HTTP/HTTPS Execution & Request Builder:**
  - Strict loopback-only policy (`localhost`, `127.0.0.1`, `[::1]`), socket peer IP pinning, manual redirect handling (`3xx` never auto-followed), strict TLS verification (`rejectUnauthorized: true`), timeouts (`100 ms–30,000 ms`), and response size guards (`2 MiB` body / `16 KB` headers).
  - Request Builder (`Parameters`, `Headers`, `Body`, `Auth`, `History` tabs), Response Viewer, masked VS Code prompts for `SecretStorage` credentials scoped to workspace and origin, native per-request modal confirmation for mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`), and sanitized request history (`100` entries max).
- **Deterministic Automated Testing Engine:**
  - Contract-driven test generator covering `12` categories (baseline valid requests, missing/invalid parameters and body fields, numeric/string boundaries, enum violations, and missing/invalid auth) plus bounded JSON Schema subset response assertions.
  - Background test runner (`2` concurrent read-only workers, `200` executable case cap, `60,000 ms` aggregate deadline), cancellation support, and sanitized local `test-storage` history.
- **Deterministic Local Security Engine & Explainable Scoring:**
  - Non-destructive local security scanner across Authentication, Input Validation, Error Disclosure, Headers & CORS, and TLS / Transport checks (`100`-request scan cap).
  - Explainable scoring policy (`v1.0.0`) with minimum `70%` conclusive coverage and `5` conclusive check gating, explicit withholding reasons, and sanitized `security-storage` history.
- **Optional Gemini BYOK Failure Analysis:**
  - Opt-in Gemini provider integration (`generativelanguage.googleapis.com` via `x-goog-api-key`) with global `SecretStorage` key management, explicit model discovery/verification, allowlist-first redactor replacing static endpoint segments and field names with opaque placeholders, `<= 16 KiB` prompt cap, interactive sanitized JSON preview, native confirmation consent binding, strict structured response validator, and bounded in-memory analysis cache (`25` entries / `256 KiB` / `15 min` TTL).
- **Accessibility, Theme Compatibility & Polish:**
  - VS Code Dark, Light, and High Contrast CSS design tokens (`--reqly-logo-bg`, AA contrast light palette, high-contrast borders), ARIA roles/live regions, history item tooltips, and crisp `512x512` RGBA logo / `currentColor` Activity Bar SVG.
- **Documentation, Licensing & Attribution Suite:**
  - Added full release `README.md`, `CHANGELOG.md`, `docs/INSTALLATION.md`, `docs/PRIVACY.md`, `docs/SECURITY.md`, and `docs/TROUBLESHOOTING.md`.
  - Added `LICENSE` (MIT License `Copyright (c) 2026 Raina George`, explicitly scoped to `extension/` and the six shared `lib/openapi/` files) and `THIRD_PARTY_NOTICES.txt` covering all five bundled runtime dependencies (`react@19.2.8`, `react-dom@19.2.8`, `scheduler@0.27.0`, `yaml@2.9.1`, and `typescript@5.9.3`).
- **Single-VSIX Cross-IDE Verification & Theme Refinement:**
  - Verified pre-licensing local VSIX packaging, standalone archive validation (`validate-vsix.mjs`), desktop VS Code (`1.150.0`) execution, and Google Antigravity IDE compatibility using a single `.vsix` artifact.
  - Refined Light, Dark, and High Contrast theme contrast (`phase5g1-theme.test.ts` and WCAG AA semantic palettes) and preserved artifact overwrite protection in `scripts/package-vsix.mjs`.

### Changed

- **Lazy TypeScript Compiler Loading & Production Build Hygiene:**
  - Extracted TypeScript compiler dependency into a deferred `dist/ts-compiler.cjs` chunk (`ts-compiler.ts` / `nextjs-discovery.ts`), reducing `dist/extension.js` production entry bundle size while loading compiler AST tables only when scanning Next.js routes.
  - Added guarded `dist/` directory cleanup on production builds (`cleanDistDirectorySafe`) to strip stale `.map` files and tightened `.vscodeignore` exclusions.
- **Release Metadata, Publisher Identity & Licensing (`package.json`):**
  - Updated `publisher` from the temporary local verification ID `reqly-dev` to `rainageorge` (extension ID `rainageorge.reqly`, preparing for GitHub Releases first), added `"license": "MIT"`, set `displayName` (`Reqly — API Testing & Security`), categories (`["Testing", "AI"]`), keywords, repository metadata, and capabilities (`untrustedWorkspaces: "limited"`, `virtualWorkspaces: false`).
  - Note: Changing publisher identity creates a separate extension installation; credentials or workspace metadata stored under `reqly-dev.reqly` are not migrated automatically.
