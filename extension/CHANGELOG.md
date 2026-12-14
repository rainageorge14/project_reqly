# Changelog

All notable changes to the **Reqly — API Testing & Security** VS Code extension are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/).

> **Release Note:** Version `0.1.0` is currently unreleased for public Marketplace distribution and has not yet been packaged into a distributed `.vsix` archive (`publisher: "reqly-dev"`).

---

## [0.1.0] - Unreleased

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
- **Documentation Suite:**
  - Added full release `README.md`, `CHANGELOG.md`, `docs/INSTALLATION.md`, `docs/PRIVACY.md`, `docs/SECURITY.md`, and `docs/TROUBLESHOOTING.md`.

### Changed

- **Lazy TypeScript Compiler Loading & Production Build Hygiene:**
  - Extracted TypeScript compiler dependency into a deferred `dist/ts-compiler.cjs` chunk (`ts-compiler.ts` / `nextjs-discovery.ts`), reducing `dist/extension.js` production entry bundle size to `532,148` bytes while loading compiler AST tables only when scanning Next.js routes.
  - Added guarded `dist/` directory cleanup on production builds (`cleanDistDirectorySafe`) to strip stale `.map` files and tightened `.vscodeignore` exclusions.
- **Release Metadata & Workspace Capabilities (`package.json`):**
  - Updated `displayName` (`Reqly — API Testing & Security`), factual description, Marketplace categories (`["Testing", "AI"]`), keywords, `repository.directory`, `homepage`, `bugs`, and `capabilities` (`untrustedWorkspaces: "limited"`, `virtualWorkspaces: false`).
