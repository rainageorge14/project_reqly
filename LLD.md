# Low-Level Design (LLD) — Reqly Platform & IDE Extension

## 1. Repository & Module Structure

```text
reqly/
├── app/
│   ├── api/                        # Next.js App Router REST endpoints
│   │   ├── auth/{login,logout,me,signup}/route.ts
│   │   └── projects/[projectId]/   # Spec, tests, generate queue, runs, compare, security, analyze, export
│   ├── dashboard/, login/, signup/, projects/[projectId]/*
├── components/                     # React 19 UI components & client workspace panels
├── lib/
│   ├── openapi/                    # Shared OpenAPI 3.x parser/validator/resolver/normalizer
│   ├── api-testing/                # SSRF policy, DNS-pinned HTTP, AES-256-GCM crypto, executor, assertions
│   ├── security/                   # Deterministic security checks, scan runner & scorer
│   ├── ai/                         # Gemini client, prompt injection guards, batch queue, redactor
│   ├── services/                   # DB-backed application services (projects, runs, comparison, queue, export)
│   ├── validations/                # Zod schemas for auth & project inputs
│   ├── auth.ts, session-jwt.ts, db.ts, utils.ts
├── prisma/
│   ├── schema.prisma               # PostgreSQL schema & migrations
│   └── test-data/
├── tests/                          # Automated regression runner (tsx tests/run-all-tests.ts)
└── extension/                      # Independent VS Code / Antigravity extension workspace
    ├── package.json, esbuild.mjs
    ├── src/                        # Extension host services, runners, storage, CSP view provider
    ├── webview/                    # React 19 webview components & VS Code theme CSS tokens
    ├── scripts/                    # VSIX packaging (package-vsix.mjs) & archive validator (validate-vsix.mjs)
    └── tests/                      # 40-suite test harness (node tests/run-tests.mjs)
```

---

## 2. Database Schema Design (`prisma/schema.prisma`)

```mermaid
erDiagram
    User ||--o{ Project : "owns"
    User ||--o{ AuditLog : "triggers"
    Project ||--o{ ApiSpec : "stores"
    Project ||--o{ TestCase : "defines"
    Project ||--o{ TestRun : "executes"
    Project ||--o{ SecurityFinding : "records"
    Project ||--o{ GenerationJob : "schedules"
    TestRun ||--o{ TestResult : "contains"
    TestCase ||--o{ TestResult : "evaluated_in"
    GenerationJob ||--o{ GenerationBatch : "partitions"

    User {
        string id PK
        string email UK
        string name
        string passwordHash
        datetime createdAt
        datetime updatedAt
    }
    Project {
        string id PK
        string userId FK
        string name
        string description
        string baseUrl
        datetime createdAt
    }
    ApiSpec {
        string id PK
        string projectId FK
        string name
        text content
        string version
        string openapiVersion
    }
    TestCase {
        string id PK
        string projectId FK
        string name
        enum method
        string endpoint
        json headers
        json body
        int expectedStatus
        string category
        enum source
        string batchItemKey UK
    }
    TestRun {
        string id PK
        string projectId FK
        enum status
        int totalTests
        int passed
        int failed
        int warnings
        json aiAnalysis
    }
    TestResult {
        string id PK
        string runId FK
        string testCaseId FK
        enum status
        int actualStatus
        int responseTime
        text error
    }
    SecurityFinding {
        string id PK
        string projectId FK
        string endpoint
        enum severity
        string title
        text description
        text recommendation
        enum status
    }
    AuditLog {
        string id PK
        string userId FK
        string action
        json metadata
    }
    GenerationJob {
        string id PK
        string projectId FK
        string userId
        string status
        int totalEndpoints
        int batchSize
        int concurrency
        int deterministicBaselineCount
        int generatedTestCount
        int retryCountTotal
        json warnings
    }
    GenerationBatch {
        string id PK
        string jobId FK
        int batchIndex
        string idempotencyKey UK
        string status
        int attemptCount
        int maxAttempts
        datetime nextAttemptAt
        datetime leaseExpiresAt
        string workerToken
        json endpoints
        int generatedCount
    }
```

### Prisma Enums & Constraints
- **Enums:** `HttpMethod` (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `HEAD`), `TestSource` (`MANUAL`, `AI_GENERATED`), `TestRunStatus` (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`), `TestResultStatus` (`PASSED`, `FAILED`, `WARNING`, `ERROR`), `SecuritySeverity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `SecurityStatus` (`OPEN`, `RESOLVED`, `MUTED`).
- **Idempotency & Concurrency Indexes:** `TestCase.batchItemKey` (`@unique`), `GenerationBatch.idempotencyKey` (`@unique`), `@@unique([jobId, batchIndex])`, `@@index([status, nextAttemptAt])` support transactional batch leasing and deduplication across serverless invocations.

---

## 3. REST API Interface Contract (`app/api/`)

| Endpoint | Methods | Responsibility | Auth / Ownership |
| --- | --- | --- | --- |
| `/api/auth/signup` | `POST` | Register user (`bcryptjs` hash + HTTP-only JWT session cookie) | Public + Zod validation |
| `/api/auth/login` | `POST` | Authenticate credentials + issue signed session JWT | Public + Zod validation |
| `/api/auth/logout` | `POST` | Clear HTTP-only session cookie | Session |
| `/api/auth/me` | `GET` | Return current authenticated user profile | `SessionUser` required |
| `/api/projects` | `GET`, `POST` | List owned projects / create project workspace with validated `baseUrl` | Authenticated `userId` |
| `/api/projects/[projectId]` | `GET`, `PATCH`, `DELETE` | Fetch, update, or cascade-delete single project | Owner `project.userId` |
| `/api/projects/[projectId]/spec` | `GET`, `POST` | Retrieve latest OpenAPI spec / parse, validate & store OpenAPI 3.x spec | Owner `project.userId` |
| `/api/projects/[projectId]/tests` | `GET`, `POST`, `PATCH`, `DELETE` | CRUD test cases with AES-256-GCM encryption & `[REDACTED]` preservation on update | Owner `project.userId` |
| `/api/projects/[projectId]/tests/generate` | `GET`, `POST` | Enqueue synchronous or batched AI test generation (`GenerationJob`) | Owner `project.userId` |
| `/api/projects/[projectId]/tests/generate/[jobId]` | `GET`, `POST` | Poll progress or execute next queued batch step (`processGenerationQueueStep`) | Owner `userId` + `job.userId` |
| `/api/projects/[projectId]/runs` | `GET`, `POST` | List run history / execute test suite server-side (`executor.ts`) | Owner + destructive policy |
| `/api/projects/[projectId]/runs/compare` | `GET` | Compare two `TestRun` records via deterministic composite keys | Owner `project.userId` |
| `/api/projects/[projectId]/runs/[runId]/analyze` | `POST` | Scrub failing tests via `failure-analysis-redactor.ts` & diagnose via Gemini | Owner `project.userId` |
| `/api/projects/[projectId]/runs/[runId]/export` | `GET` | Export JSON or CSV audit report (`report-export.ts`) | Owner `project.userId` |
| `/api/projects/[projectId]/security/scan` | `GET`, `POST` | Retrieve security findings & score / trigger non-destructive security scan | Owner `project.userId` |
| `/api/projects/[projectId]/security/findings/[findingId]` | `PATCH` | Transition `SecurityFinding.status` (`OPEN`, `RESOLVED`, `MUTED`) | Owner `project.userId` |

---

## 4. Core Execution & Security Pipelines (Web App)

### 4.1 Outbound Execution & Anti-SSRF Module (`lib/api-testing/`)
- **URL & DNS Validation (`security.ts`, `outbound-http.ts`):**
  - Blocks non-HTTP/HTTPS schemes, embedded URL credentials (`user:pass@`), metadata hosts (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, `metadata.azure.internal`), internal suffixes (`.localhost`, `.local`, `.internal`, `.localdomain`, `.home.arpa`), private/RFC1918, CGNAT, and IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`).
  - Resolves DNS once and pins the outgoing TCP socket directly to that validated IP with preserved `Host` and TLS SNI to defeat DNS rebinding.
  - Enforces manual redirects (`MAX_REDIRECT_HOPS = 3`), rejects cross-origin authenticated redirects, applies `DEFAULT_REQUEST_TIMEOUT_MS = 10_000` (`MAX_REQUEST_TIMEOUT_MS = 30_000`) shared across redirect hops, and aborts response streams exceeding `MAX_RESPONSE_SIZE_BYTES = 1_048_576` (1 MB).
- **Method Policy:** `DELETE`, `PUT`, and `PATCH` are rejected server-side unless explicit user authorization is present (`allowDestructiveMethods: true`). `POST` is classified state-changing.
- **Credential Encryption (`credential-crypto.ts`):** Encrypts sensitive headers, query params, and secret JSON fields using AES-256-GCM keyed by server environment configuration; browser responses mask secrets as `[REDACTED]`, and `PATCH` updates preserve existing encrypted tokens when receiving `[REDACTED]`.

### 4.2 End-to-End Request Execution & AI Analysis Flow

```mermaid
sequenceDiagram
    autonumber
    participant UI as Browser Client
    participant API as Next.js Route Handler
    participant DB as PostgreSQL (Prisma)
    participant Exec as outbound-http.ts / executor.ts
    participant Target as External Target API
    participant Redact as failure-analysis-redactor.ts
    participant Gemini as Google Gemini API

    UI->>API: POST /api/projects/[id]/runs (with optional destructive consent)
    API->>DB: Verify ownership & load encrypted TestCases
    DB-->>API: Encrypted TestCase records
    API->>Exec: Decrypt credentials in memory + verify method policy
    Exec->>Exec: Validate URL + pin single public DNS IP
    Exec->>Target: HTTP/HTTPS request (10s timeout, 1 MB cap, manual redirects)
    Target-->>Exec: HTTP status + latency + bounded response
    Exec-->>API: Redacted SingleTestExecutionResult (credentials stripped)
    API->>DB: Persist TestRun + TestResult + AuditLog
    API-->>UI: Return run summary

    UI->>API: POST /api/projects/[id]/runs/[runId]/analyze
    API->>DB: Load failed TestResult metadata
    API->>Redact: Strip tokens, cookies, API keys & sensitive paths
    Redact-->>API: Structured failure digest + prompt boundary wrapper
    API->>Gemini: generateContent (gemini-2.5-flash)
    Gemini-->>API: Structured JSON diagnostic (validated)
    API->>DB: Persist aiAnalysis summary
    API-->>UI: Render diagnostic report
```

### 4.3 Security Scoring Engine (`lib/security/security-score.ts`)
- Baseline unscanned projects return `score: 0`, `grade: "—"`.
- If all executed checks are inconclusive (`inconclusiveCount >= totalChecks`), score resets to `0` (`grade: "—"`).
- Otherwise starts at `100` and deducts per finding:
  - `CRITICAL`: `-30` (confirmed) / `-15` (suspected)
  - `HIGH`: `-20` (confirmed) / `-10` (suspected)
  - `MEDIUM`: `-10` (confirmed) / `-5` (suspected)
  - `LOW`: `-5` (confirmed) / `-2` (suspected)
- Always attaches static `SECURITY_LIMITATIONS` noting non-destructive scope.

### 4.4 Large-Spec Queued Generation (`lib/ai/`, `lib/services/generation-queue.ts`)
- Parses specs (`lib/openapi/`), deduplicates endpoints, generates deterministic baseline test cases synchronously (`generateDeterministicBaselineTestCases`), and creates `GenerationBatch` chunks (`batchSize: 20`, `maxAttempts: 3`).
- Queue worker steps atomically claim pending batches via lease timestamps (`leaseExpiresAt`) and fencing tokens (`workerToken`), handle `429`/`Retry-After` backoff via persisted `nextAttemptAt`, recover expired `RUNNING` batches, and reject any out-of-scope target URL or unauthorized method returned by Gemini.

---

## 5. Reqly 2.0 IDE Extension Internals (`extension/`)

### 5.1 Host vs. Webview Message Contract
- `ReqlyViewProvider.ts` enforces strict Content Security Policy (`default-src 'none'`, per-load random `'nonce-...'` script tag, `webview.cspSource` assets).
- `src/types/messages.ts` validates every incoming webview message against `PROTOCOL_LIMITS` (`1–128` safe identifiers, max body `1 MiB`, max timeout `100–30,000 ms`) and rejects payloads containing raw secrets (`saveAuthSecret` only triggers host `vscode.window.showInputBox({ password: true })`).
- `host-controller.ts` gates discovery, import, SecretStorage writes, HTTP execution, tests, security scans, and AI calls behind `vscode.workspace.isTrusted` checks.

### 5.2 Loopback Execution & Local Storage (`extension/src/services/`)
- `loopback-policy.ts` + `http-executor.ts`: Allows only `localhost`, `127.0.0.1`, `[::1]`; binds custom HTTP/HTTPS agents (`keepAlive: false`, `maxSockets: 1`); verifies `tcpSocket.remoteAddress` against `APPROVED_LOOPBACK_PEER_IPS` before sending TLS/HTTP traffic; pins `Content-Encoding: identity`; re-verifies Workspace Trust and destination policy *after* async modal confirmations and SecretStorage lookups.
- Sanitized persistent stores (`request-history.ts`, `test-storage.ts`, `security-storage.ts`) use `[Manual request]` labels for uncataloged manual paths, map status text through `http.STATUS_CODES`, and cap JSON files at `2 MiB`.

### 5.3 Privacy-First AI Analysis (`extension/src/services/ai-*.ts`)
- **Credentials (`ai-credentials.ts`):** Global `SecretStorage` (`reqly.ai.gemini.apiKey`) with monotonic `HostAiCredentialRevision` invalidating cached approvals whenever keys change or are deleted.
- **Redactor & Prompt Builder (`ai-redactor.ts`, `ai-prompt-builder.ts`):** Allowlist-first projection substituting static endpoint segments & property names with opaque placeholders and enforcing a combined `16 KiB` UTF-8 prompt limit.
- **Consent Authority & Cache (`ai-analyzer.ts`, `ai-cache.ts`):** Native single-flight modal confirmation (`aiConsentInFlight` guard) issues HMAC-sealed single-use approvals bound to digest fingerprint, prompt schema version (`1.1.0`), verified model, credential revision, workspace scope, and `5`-minute TTL. In-memory cache holds up to `25` entries / `256 KiB` (`15`-minute TTL).
- **Provider & Validator (`ai-provider.ts`, `ai-response-validator.ts`):** Fixed `https://generativelanguage.googleapis.com:443` with `x-goog-api-key` header, `25s` HTTP timeout, `45s` overall deadline, max `2` attempts (no retry on 429/auth/timeout), rejects `__proto__`/HTML/script/credential patterns, and verifies cited evidence IDs against local diagnostic evidence.

### 5.4 Packaging & Build Isolation (`extension/scripts/`)
- `esbuild.mjs` compiles `dist/extension.js`, lazy `dist/ts-compiler.cjs`, `dist/webview.js`, and `dist/styles.css`, asserting zero root `node_modules` imports (`assertNoRootNodeModulesLeak`).
- `package-vsix.mjs` enforces `extension/LICENSE` (scoped MIT + six shared `lib/openapi/*.ts` files) and `extension/THIRD_PARTY_NOTICES.txt` (`react`, `react-dom`, `scheduler`, `yaml`, `typescript`), symlink/junction/UNC/drive-relative path containment under `extension/artifacts/`, artifact overwrite guards, and commit-pinned `--baseContentUrl` / `--baseImagesUrl` validation.
