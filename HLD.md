# High-Level Design (HLD) — Reqly Platform & IDE Extension

## 1. System Overview

**Reqly** is an API testing, deterministic security inspection, and regression intelligence platform composed of two decoupled deployment surfaces sharing deterministic OpenAPI parsing logic (`lib/openapi/`):

1. **Reqly Web Application (`app/`, `components/`, `lib/`, `prisma/`):**
   A multi-tenant full-stack Next.js 16.3 (App Router) and PostgreSQL/Prisma 7 platform where engineering teams import OpenAPI 3.x specifications, synthesize test suites with Google Gemini AI (`@google/generative-ai`), execute outbound API verification with strict SSRF and destructive-method controls, run deterministic security checks, diagnose failures with scrubbed diagnostic prompts, and compare regression deltas across runs.
2. **Reqly 2.0 IDE Extension (`extension/`):**
   A standalone, local-first VS Code extension (`rainageorge.reqly`, `v0.1.0`, compatible with VS Code `^1.90.0` and Google Antigravity IDE) packaged as a self-contained VSIX archive without requiring the Next.js server or PostgreSQL database. It performs workspace OpenAPI 3.x & Next.js App Router AST discovery, loopback-only API execution, deterministic test and security checks, and optional consent-gated BYOK Gemini failure triage.

---

## 2. Architectural Goals & Design Principles

| Principle | Web Application Implementation | IDE Extension Implementation |
| --- | --- | --- |
| **Fail-Closed Target Safety** | Blocks private RFC1918, loopback, link-local, CGNAT, cloud metadata (`169.254.169.254`, `fd00:ec2::254`, etc.), pins single DNS resolution, manual redirect policy | Restricts HTTP/HTTPS strictly to loopback (`localhost`, `127.0.0.1`, `[::1]`), verifies TCP socket peer IP before bytes leave, manual redirects, strict TLS (`rejectUnauthorized: true`) |
| **Explicit State-Change Guard** | Blocks `DELETE`, `PUT`, `PATCH` by default unless explicit server-side authorization flag is supplied | Blocks `POST`, `PUT`, `PATCH`, `DELETE` dispatch without per-request native VS Code modal confirmation; mutating automated suites disabled by default |
| **Credential & PII Hygiene** | AES-256-GCM encryption at rest (`credential-crypto.ts`), masked `[REDACTED]` client responses, bcryptjs passwords, HMAC-SHA256 HTTP-only JWT cookies | Native masked `showInputBox({ password: true })`, VS Code `SecretStorage` scoped by workspace & origin, sanitized disk history omitting raw bodies/cookies/queries |
| **Bounded Resource Usage** | 10s default / 30s max timeout, 1 MB streaming body cap, 3 redirect hops max, queued batches of 20 endpoints (`concurrency: 3`) | File/entry/byte discovery limits (`200` files, `20 MB`, `20,000` entries), `500` generated test cap, `200` run cap, `100` security HTTP request budget, `16 KiB` AI prompt budget |
| **AI As Grounded Advisory Layer** | Untrusted OpenAPI text separation + Zod schema validation + recursive secret redaction before Gemini (`gemini-2.5-flash` default) | Allowlist-first digest projection with opaque route/field placeholders, interactive prompt JSON preview, HMAC-sealed single-flight native modal consent, evidence ID cross-check |
| **Build & Package Isolation** | Standard Next.js + Prisma Serverless build on Vercel | Standalone `extension/package.json` + `esbuild.mjs` verifying zero root `node_modules` leakage + lazy `dist/ts-compiler.cjs` chunk |

---

## 3. High-Level System Architecture

```mermaid
flowchart TD
    subgraph Client_Surfaces["Client Surfaces"]
        WebUI["Browser Client (Next.js App Router + React 19 UI)"]
        IdeWebview["IDE React Webview (Sandboxed CSP Iframe)"]
    end

    subgraph Web_Platform["Reqly Cloud Web Platform (Vercel / Node.js Serverless)"]
        ProxyAuth["Session Guard & Auth (proxy.ts, lib/auth.ts, lib/session-jwt.ts)"]
        WebApi["REST Route Handlers (app/api/**)"]
        QueueWorker["Large-Spec Generation Queue (lib/services/generation-queue.ts)"]
        WebExecutor["Outbound HTTP Engine (lib/api-testing/*)"]
        WebSecurity["Security Scanner & Scorer (lib/security/*)"]
        WebAI["AI Generator & Redactor (lib/ai/*, lib/services/failure-analysis.ts)"]
        Regression["Run Comparison & CSV/JSON Export (lib/services/*)"]
        Postgres[("PostgreSQL / Neon via Prisma 7")]
    end

    subgraph Shared_Core["Shared Pure Core"]
        OpenApiCore["OpenAPI 3.x Parser, Validator, Ref Resolver & Normalizer (lib/openapi/*)"]
    end

    subgraph IDE_Extension["Reqly 2.0 VS Code Extension Host (extension/)"]
        ExtHost["Host Controller & Storage (host-controller.ts, SecretStorage, workspaceState)"]
        Discovery["Workspace Discovery (openapi-discovery.ts, lazy ts-compiler.cjs -> nextjs-discovery.ts)"]
        LoopbackExec["Loopback HTTP/TLS Engine (loopback-policy.ts, http-executor.ts)"]
        LocalTesting["Deterministic Test & Security Engines (test-runner.ts, security-runner.ts)"]
        ExtAI["Privacy Redactor, Consent Authority & Response Validator (ai-*.ts)"]
    end

    subgraph External_Services["External Systems"]
        TargetPublic["Target Public Staging / Production API"]
        TargetLocal["Local Dev API Server (localhost / 127.0.0.1 / ::1)"]
        GeminiAPI["Google Gemini API (generativelanguage.googleapis.com)"]
    end

    WebUI -->|"HTTPS + HTTP-only JWT Cookie"| ProxyAuth
    ProxyAuth --> WebApi
    WebApi --> OpenApiCore
    WebApi --> QueueWorker
    WebApi --> WebExecutor
    WebApi --> WebSecurity
    WebApi --> WebAI
    WebApi --> Regression
    WebApi --> Postgres
    QueueWorker --> Postgres
    QueueWorker -->|"Untrusted Spec Isolation"| GeminiAPI
    WebAI -->|"Redacted Diagnostic Digest"| GeminiAPI
    WebExecutor -->|"DNS Pinning + SSRF Guard"| TargetPublic
    WebSecurity -->|"DNS Pinning + Non-Destructive Probes"| TargetPublic

    IdeWebview <-->|"Validated Typed Messages"| ExtHost
    ExtHost --> Discovery
    Discovery --> OpenApiCore
    ExtHost --> LoopbackExec
    ExtHost --> LocalTesting
    ExtHost --> ExtAI
    LoopbackExec -->|"Socket Peer Pinning + Strict TLS"| TargetLocal
    LocalTesting --> LoopbackExec
    ExtAI -->|"x-goog-api-key (BYOK) + Explicit Modal Consent"| GeminiAPI
```

---

## 4. Major Subsystems

### 4.1 Identity, Tenancy & Session Layer (Web App)
- User signup/login validates inputs with Zod (`lib/validations/auth.ts`), hashes passwords via `bcryptjs` (`salt = 10`), and issues HMAC-SHA256 JWT tokens signed with server-only `SESSION_SECRET` (failing closed in production when unset).
- Every project-scoped route handler under `app/api/projects/[projectId]/` authenticates the session cookie and scopes queries by `userId`. Sensitive operational actions are written to `AuditLog`.

### 4.2 OpenAPI 3.x Shared Engine (`lib/openapi/`)
- Shared cleanly by both the web server and the VS Code extension bundle (`esbuild` resolves `yaml` strictly from each runtime's `node_modules`).
- Supports OpenAPI 3.0 / 3.1 JSON and YAML (`parser.ts`), structural validation rejecting Swagger 2.0 (`validator.ts`), bounded local `$ref` resolution (`resolver.ts`), and operation/parameter/schema normalization (`normalizer.ts`).

### 4.3 Outbound Execution & SSRF Defense Layer (`lib/api-testing/`)
- **SSRF & DNS Rebinding:** `validateTargetUrl` and `outbound-http.ts` reject private/loopback/link-local/metadata CIDRs and hostnames, perform controlled DNS resolution, verify every returned IP, and pin TCP sockets directly to the single verified IP while preserving `Host` and SNI.
- **Credential Protection:** `credential-crypto.ts` encrypts stored authorization headers, JSON body secrets, and sensitive query parameters using AES-256-GCM before PostgreSQL persistence and returns masked `[REDACTED]` placeholders to UI views and exports.
- **HTTP Guardrails:** Manual redirect inspection (`MAX_REDIRECT_HOPS = 3`), cross-origin credential stripping/rejection on redirects, 10-second default timeout budget shared across hops, and 1 MB response streaming cap.

### 4.4 Deterministic Security Inspection & Scoring (`lib/security/`)
- Executes non-destructive probes covering missing/invalid authentication, error & stack/DBMS leak indicators, input handling, transport/security headers (`HSTS`, `X-Content-Type-Options`, CORS wildcards), and delimiter crashes.
- Scoring (`security-score.ts`): Prior to running checks, projects report an unscanned baseline (`0/100`, grade `—`). Once executed, confirmed/suspected findings deduct severity-weighted points (`CRITICAL: 30/15`, `HIGH: 20/10`, `MEDIUM: 10/5`, `LOW: 5/2`). Findings progress through `OPEN`, `RESOLVED`, and `MUTED` states.

### 4.5 AI Test Synthesis & Large-Spec Batch Queue (`lib/ai/`, `lib/services/generation-queue.ts`)
- For specifications up to enterprise scale (verified with 2,000-endpoint synthetic OpenAPI benchmarks), `GenerationJob` and `GenerationBatch` decompose endpoints into deterministic baselines plus queued Gemini batches (`batchSize = 20`, `concurrency = 3`, lease expiration recovery, stale-worker fencing tokens, and persisted retry backoff).
- Untrusted OpenAPI descriptions/examples are boundary-isolated (`prompt-security.ts`), AI outputs undergo strict schema/URL/method sanitization before persistence, and failure analysis passes all traces through `failure-analysis-redactor.ts` first.

### 4.6 Regression Comparison & Exports (`lib/services/test-run-comparison.ts`, `report-export.ts`)
- Matches historical `TestRun` results via deterministic composite keys (`method::endpoint::testName::expectedStatus`), classifying `Regressions`, `Recoveries`, `Status Code Mutations`, `Stable Outcomes`, and flagging ambiguous duplicate identities transparently without fabricating metrics.
- Exports run reports and comparison data as JSON and escaped CSV (`report-export.ts`) with clear heuristic/observational disclaimers.

### 4.7 Reqly 2.0 IDE Extension (`extension/`)
- **Architecture:** Strict separation between Node.js Extension Host (`src/`) and sandboxed React webview (`webview/`). Webview never holds secrets or opens sockets.
- **Deferred Compiler Loading:** `nextjs-discovery.ts` loads `dist/ts-compiler.cjs` (`~3.4 MB` minified) lazily only when Next.js `app/**/route.*` AST discovery triggers, leaving activation and OpenAPI-only workflows fast.
- **Standalone Local Storage:** Keeps manual request history (`request-history`), automated test storage (`test-storage`), and security history (`security-storage`) capped at `2 MiB` each inside extension storage; keeps AI analysis results strictly in memory (`AiAnalysisCache`, `25` entries / `256 KiB` / `15 min` TTL).

---

## 5. Deployment Topology

```mermaid
flowchart LR
    Dev["Developer IDE (VS Code / Antigravity)"] -->|"VSIX Package (GitHub Releases / Marketplace)"| LocalHost["Developer Machine (Local Filesystem + localhost Target)"]
    Browser["Engineering Team Browser"] -->|"HTTPS"| Vercel["Vercel Serverless (Next.js App Router)"]
    Vercel -->|"TLS + @prisma/adapter-pg"| Neon[("Neon Serverless PostgreSQL")]
    Vercel -->|"HTTPS + Server AI_API_KEY"| Gemini["Google Gemini API"]
    LocalHost -->|"Optional HTTPS + User BYOK x-goog-api-key"| Gemini
```

---

## 6. Key Non-Goals & Architectural Boundaries

- **Web App vs. IDE Extension Separation:** The VS Code extension does not require PostgreSQL, Vercel deployment, or cloud sync; both environments operate independently on shared OpenAPI specification logic.
- **Security Certification Disclaimer:** Security findings and scores are deterministic heuristic checks for developer triage — not comprehensive penetration testing, dual-identity business-logic authorization proof (explicitly deferred in the IDE extension), or compliance certification.
- **Public Marketplace Publication:** Web app deploys continuously on Next.js/Vercel; extension `v0.1.0` targets GitHub Releases distribution first (`rainageorge.reqly`) with Marketplace and Open VSX publishing planned afterward.
