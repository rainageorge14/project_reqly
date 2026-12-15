# Product Requirements Document (PRD) — Reqly

## 1. Product Vision & Problem Statement

Modern engineering teams rapidly ship REST APIs, yet functional validation, negative input verification, security hygiene checks, and cross-release regression tracking often break down across disconnected tools:

- Manual API clients test one endpoint at a time without contract-wide regression tracking.
- AI test generators frequently choke on large OpenAPI specs (1,000+ endpoints), leak target credentials in prompts, or hallucinate invalid endpoints/HTTP methods.
- Cloud-hosted API runners pose SSRF and DNS-rebinding risks if allowed to probe internal/metadata endpoints or silently execute destructive (`DELETE`, `PUT`, `PATCH`) mutations.
- Developers running services locally on `localhost` need immediate IDE-native verification without exposing local APIs or secrets to external cloud infrastructure.

**Reqly** solves both halves of this workflow cleanly: a collaborative full-stack **Web Platform** for team project management, large-spec test generation, server-side execution, and differential run comparison, paired with **Reqly 2.0**, a **local-first VS Code / Antigravity extension** (`rainageorge.reqly`) for private `localhost` discovery, automated testing, security inspection, and consent-gated BYOK AI triage.

---

## 2. Target Users & Personas

| Persona | Core Needs | Primary Interface |
| --- | --- | --- |
| **Backend / Full-Stack Developer** | Quickly test newly added OpenAPI or Next.js endpoints locally on `localhost`, inspect schema mismatches even on HTTP `200`, diagnose errors without leaving IDE | Reqly 2.0 VS Code / Antigravity Extension |
| **QA / Test Automation Engineer** | Import OpenAPI specs (including large 2,000-endpoint specs), generate baseline functional & negative cases, run suites safely, compare runs, export CSV/JSON reports | Reqly Web Application |
| **Security / Platform Reviewer** | Verify non-destructive auth, header, error disclosure, and input validation posture; enforce SSRF/loopback guardrails and encrypted token storage | Reqly Web App + Extension Security Dashboard |

---

## 3. Product Scope

1. **Reqly Web Platform (`reqly` Next.js 16 App Router + Neon PostgreSQL):** Authenticated multi-tenant workspace, OpenAPI 3.x import, synchronous & queued batched Gemini test synthesis, AES-256-GCM encrypted credentials, SSRF-protected server runner, deterministic security checks with finding lifecycle management, scrubbed AI failure diagnosis, run comparison, and report export.
2. **Reqly 2.0 IDE Extension (`rainageorge.reqly v0.1.0`):** Installable cross-IDE `.vsix` package with workspace OpenAPI 3.x + Next.js App Router discovery, Request Builder (`Parameters`, `Headers`, `Body`, `Auth`, `History`), deterministic test generator & runner, explainable local security scoring, optional consent-gated Gemini BYOK analysis, Dark/Light/High Contrast theme support, and Workspace Trust controls.

---

## 4. Functional Requirements

| ID | Feature Area | Detailed Requirement | Acceptance Criteria |
| --- | --- | --- | --- |
| **FR-1** | **Authentication & Tenant Isolation (Web)** | Support account signup, login, logout, and project isolation backed by `bcryptjs` password hashes and HTTP-only HMAC-SHA256 JWT cookies. | Unauthenticated requests to `/api/projects/**` fail cleanly; users cannot read/modify/delete or execute runs/jobs belonging to another `userId`. |
| **FR-2** | **OpenAPI 3.x & Next.js Discovery** | Parse OpenAPI 3.0/3.1 JSON & YAML with bounded local `$ref` expansion; reject Swagger 2.0 with explicit diagnostics. Inside IDE, discover Next.js App Router `app/**/route.*` handlers via AST without executing project code. | OpenAPI verification suite (`13/13` scenarios) passes; IDE discovers static/dynamic routes cleanly while rejecting remote `$ref` fetches and symlink escapes. |
| **FR-3** | **Automated Test Synthesis & 2,000-Endpoint Scale** | Generate deterministic baseline cases and AI-augmented functional, validation, edge-case, and auth tests; support queued partitioned execution (`GenerationJob`, `GenerationBatch`) for specs up to 2,000 endpoints. | Compromised/invalid AI URLs or unauthorized methods are rejected before persistence; simulated 2,000-endpoint queue drains cleanly across batches with retry backoff and zero duplicate records (`gemini-and-scale.test.ts`). |
| **FR-4** | **Safe Request Execution & Destructive Guards** | Execute HTTP/HTTPS tests with bounded concurrency, timeouts, response size limits, redirect safety, and explicit server/modal authorization before state-changing or destructive methods (`DELETE`, `PUT`, `PATCH`; plus `POST` in IDE). | Production SSRF suite (`9/9`) and outbound security suite (`19/19`) block metadata/RFC1918 targets, block unconfirmed destructive methods, pin DNS resolutions, and enforce 1 MB streaming caps. |
| **FR-5** | **Deterministic Security Inspection & Scoring** | Probe endpoints non-destructively for authentication gaps, stack/SQL error disclosures, malformed input 500 crashes, and header/CORS issues. Maintain unscanned baseline (`0/100` / withheld score) until scanned. | Web findings track `OPEN`/`RESOLVED`/`MUTED`; IDE withholds numeric scores if conclusive coverage `< 70%` or `< 5` checks and clearly flags dual-identity BOLA checks as deferred. |
| **FR-6** | **Redacted AI Failure Diagnostics** | Analyze failed test runs using Gemini (`gemini-2.5-flash` default on web; verified user model in IDE BYOK) only after recursive redaction removes Bearer tokens, cookies, API keys, passwords, and sensitive paths. | Sensitive values injected into test failures are stripped from outgoing AI prompts (`ai-redactor` tests & `outbound-security.test.ts`); IDE requires inspecting `<= 16 KiB` JSON preview and clicking native VS Code modal confirmation. |
| **FR-7** | **Regression Comparison & Exports (Web)** | Compare baseline and target `TestRun` records by deterministic composite key to report regressions, recoveries, status code mutations, latency deltas, and exportable JSON/CSV reports. | `test-run-comparison.test.ts` (`9/9`) and `report-export.test.ts` (`3/3`) accurately surface changes, flag duplicate test identities as ambiguous, and include disclaimers. |
| **FR-8** | **Local-First IDE Security & UX** | Provide Sidebar Discovery, Target Environment override, Request Builder, Response Viewer, Automated Tests, Security, and AI Analysis dashboards supporting Dark, Light, and High Contrast VS Code/Antigravity themes. | Zero raw secrets enter webview state or JSON history files; Restricted Mode (`untrustedWorkspaces: "limited"`) locks scanning, secret writes, execution, and AI calls; AA contrast verified (`phase5g1-theme.test.ts`). |

---

## 5. Non-Functional Requirements

- **Security:** Fail-closed JWT verification in production (`SESSION_SECRET` required); AES-256-GCM encryption at rest for web credentials; host-side `SecretStorage` scoped per workspace + target origin in IDE; strict webview CSP (`default-src 'none'`, per-load script nonce); anti-DNS-rebinding IP pinning; manual redirect handling.
- **Privacy & Compliance:** MIT license explicitly scoped in `extension/LICENSE` to `extension/` + the six incorporated `lib/openapi/*.ts` files, paired with complete `extension/THIRD_PARTY_NOTICES.txt` (`react`, `react-dom`, `scheduler`, `yaml`, `typescript`).
- **Performance & Reliability:** IDE defers loading `3.4 MB` TypeScript compiler (`dist/ts-compiler.cjs`) until Next.js route discovery is requested (`dist/extension.js` kept at `519.7 KB` minified / `532,148` B uncompressed); web queue recovers interrupted `RUNNING` leases cleanly.
- **Portability & Compatibility:** Web app targets Node.js 20+ / Vercel / PostgreSQL 15+; IDE extension targets `vscode` `^1.90.0` (desktop `file://` workspaces; verified manually on VS Code `1.150.0` and Google Antigravity IDE via single `.vsix` artifact).
- **Maintainability:** Automated regression gates covering `60` web application scenarios and `242` extension tests across `40` suites with zero runtime npm advisories in extension production dependencies.

---

## 6. Success Metrics & Verification Baseline

| Metric | Verified Current Baseline |
| --- | --- |
| Web Application Automated Suite (`npm test`) | `60 / 60` scenarios passing across 6 suites (`npm run lint`, `tsc --noEmit`, `next build` all exit `0`) |
| IDE Extension Automated Suite (`npm test`) | `242 / 242` tests passing across 40 suites (`typecheck`, `package`, `vsix:validate` all exit `0`) |
| Large-Spec Batch Benchmark (Mocked Gemini) | `2,000` synthetic endpoints (`4,100` total persisted baseline + AI cases across `100` batches) verified end-to-end |
| Public VSIX Artifact (`v0.1.0`) | `1,416,312` bytes (`17` archive entries), zero source maps/secrets/`node_modules`, immutable commit-pinned README links returning HTTP `200` |

---

## 7. Constraints, Assumptions & Future Roadmap

- **Explicit Limitations / Assumptions:**
  - Security checks are deterministic non-exhaustive heuristics, not formal CVSS scoring or penetration testing.
  - Cross-user authorization (BOLA / IDOR) testing requires multi-identity configuration and remains deferred in `v0.1.0`.
  - Gemini features are strictly optional; core discovery, manual requests, automated contract tests, security checks, and regression comparisons operate deterministically without an AI key.
- **Release & Distribution Roadmap:**
  1. **Phase 1 (Current Target):** Final manual verification and GitHub Releases distribution of `rainageorge.reqly v0.1.0` (`extension-v0.1.0`).
  2. **Phase 2 (Post-Release):** Register verified `rainageorge` marketplace publisher and publish to Visual Studio Marketplace and Open VSX.
  3. **Phase 3 (Planned):** Dual-identity RBAC/BOLA probing workflows, CI CLI headless runner export, and unified project sync opt-in.
