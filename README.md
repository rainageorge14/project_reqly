# Reqly — API Testing, Security Inspection & Regression Intelligence Platform

Reqly is a full-stack automated API testing and vulnerability analysis platform. It enables engineering teams to import OpenAPI specifications, synthesize structured test cases with Google Gemini AI, execute isolated server-side verification suites with strict SSRF defenses, evaluate deterministic API security heuristics, and track differential regression insights between test executions.

---

## Core Capabilities

1. **Project & Specification Management:**
   - Multi-tenant project workspace organization with server-enforced data boundaries.
   - OpenAPI 3.x document import (JSON / YAML) with schema validation, path parameter parsing, and local `$ref` resolution.
   - Interactive API Explorer displaying categorized endpoints, operations, and response contracts.

2. **AI-Powered Test Synthesis:**
   - Automated test case generation from normalized OpenAPI operations using Google Gemini AI (`@google/generative-ai`).
   - Structured JSON validation with Zod enforcing parameterized HTTP methods, endpoints, request bodies, and expected status codes.
   - Test category segregation: Functional, Validation (4xx), Edge Cases, and Authentication.

3. **Secure Server-Side Test Execution:**
   - Isolated HTTP request execution with bounded concurrency (default 3 concurrent requests).
   - SSRF protection layer: blocks AWS, GCP, Azure, Alibaba cloud instance metadata, IPv4 link-local (`169.254.0.0/16`), IPv6 link-local (`fe80::/10`), and loopback/private ranges in production.
   - Manual redirect policy (`redirect: "manual"`) preventing open-redirect SSRF escalation.
   - Resource exhaustion defenses: 10-second request timeout and 1 MB response body drain limits.
   - Sensitive credential redaction (`Authorization`, `Cookie`, `X-API-Key`, JWTs) before persistence and display.

4. **Deterministic API Security Checks:**
   - Automated non-destructive security heuristics across all endpoints:
     - Authentication enforcement checks on secured paths.
     - Excessive error and information disclosure detection (stack traces, SQL engine errors, internal server paths).
     - Input validation and exception handling checks (400/422 handling on malformed mutations).
     - Security headers posture evaluation (`Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`).
     - SQL/delimiter injection handling verification.
   - Weighted security scoring algorithm and finding remediation lifecycle (`OPEN`, `RESOLVED`, `MUTED`).

5. **AI Failure Diagnostics & Sensitive Data Redaction:**
   - Root cause analysis powered by Google Gemini AI when tests fail.
   - Deep recursive redaction (`sanitizeFailuresForAi`) of bearer tokens, session tokens, passwords, and sensitive keys prior to prompt generation.
   - Structured diagnostic output with failure classification, confidence scoring (`LOW`, `MEDIUM`, `HIGH`), observed evidence, and developer fixes.

6. **Regression Intelligence & Differential Run Comparison:**
   - Deterministic composite identity matching (`method::endpoint::testName::expectedStatus`) across historical runs.
   - Automated categorization of test outcome changes:
     - **Regressions:** Tests that were passing/warning in baseline but failed in target.
     - **Recoveries:** Tests that failed in baseline but recovered to passed in target.
     - **Status Code Mutations:** Tests where HTTP response codes changed between runs.
     - **Stable Outcomes:** Tests maintaining identical pass/fail status.
   - Response-time observations with millisecond delta and percentage changes (with clear empirical latency observation disclaimers).
   - Ambiguous identity detection: safely isolates tests with duplicate names/endpoints without falsifying metrics.
   - Downloadable comparison JSON and test run reports in JSON and CSV formats.

---

## Technology Stack

- **Framework:** Next.js 16.3 (App Router, Turbopack)
- **Language:** TypeScript 5 (Strict mode)
- **Frontend / UI:** React 19, Tailwind CSS 4, Base UI / Lucide React, Recharts
- **Database & ORM:** PostgreSQL on Neon, Prisma ORM 7 (`@prisma/adapter-pg`)
- **Authentication:** Web Crypto HMAC-SHA256 JWT in HTTP-only cookies, bcryptjs password hashing
- **AI Integration:** Google Generative AI SDK (`@google/generative-ai`, Gemini 1.5 Pro / Flash)
- **Validation & Parsing:** Zod, YAML parser (`yaml`)
- **Testing Tooling:** `tsx` running automated suites with Node.js built-in assertion module (`node:assert`)

---

## High-Level Architecture & Data Flow

```mermaid
graph TD
    User([Browser / Client]) --> |HTTP Session / Cookie| Middleware[Next.js Middleware / Auth Guard]
    Middleware --> AppRouter[Next.js App Router]
    
    subgraph "API & Service Layer"
        AppRouter --> AuthAPI[Auth Services / lib/auth.ts]
        AppRouter --> ProjectAPI[Project Services / lib/services/project.ts]
        AppRouter --> OpenApiParser[OpenAPI Parser & Resolver / lib/openapi]
        AppRouter --> TestGen[AI Test Generator / lib/ai]
        AppRouter --> TestRunner[Test Executor / lib/api-testing]
        AppRouter --> SecScan[Security Inspection / lib/security]
        AppRouter --> CompareEngine[Regression Comparison / lib/services/test-run-comparison.ts]
        AppRouter --> ReportExport[Report Export / lib/services/report-export.ts]
    end

    subgraph "SSRF & Security Boundary"
        TestRunner --> SSRFGuard[validateTargetUrl / SSRF Defense]
        SecScan --> SSRFGuard
        SSRFGuard --> |Safe Outbound HTTP| ExternalTarget[Target API System Under Test]
    end

    subgraph "AI Diagnostics Boundary"
        TestGen --> GeminiAI[Google Gemini AI]
        AppRouter --> Redactor[failure-analysis-redactor.ts]
        Redactor --> GeminiAI
    end

    subgraph "Persistence"
        AuthAPI --> Postgres[(PostgreSQL Neon)]
        ProjectAPI --> Postgres
        TestRunner --> Postgres
        SecScan --> Postgres
        CompareEngine --> Postgres
    end
```

---

## Local Development Setup

### Prerequisites
- **Node.js:** v20.x or higher (tested on Node v24.13.0)
- **npm:** v10.x or higher
- **PostgreSQL Database:** A running PostgreSQL instance (or Neon serverless connection string)

### 1. Clone & Install Dependencies
```bash
git clone https://github.com/rainageorge14/project_reqly.git
cd project_reqly/reqly
npm install
```

### 2. Environment Configuration
Create a `.env.local` file in the `reqly` root directory:

```env
# PostgreSQL connection string (Neon or local)
DATABASE_URL="postgresql://username:password@ep-example-pooler.region.neon.tech/neondb?sslmode=require"

# HMAC JWT session secret (minimum 32 characters)
SESSION_SECRET="your-secure-random-session-secret-key-at-least-32-chars-long"

# Google Gemini API key for test generation and failure diagnosis
AI_API_KEY="your-google-gemini-api-key"

# AI Model selection (defaults to gemini-1.5-pro)
AI_MODEL="gemini-1.5-pro"

# Optional: Set to "true" in production only if private network/internal IP testing is required
ALLOW_PRIVATE_NETWORK_TARGETS="false"
```

> [!WARNING]
> Never commit real database credentials, API keys, or session secrets to version control.

### 3. Database Migration & Prisma Setup
To initialize the database schema and generate the Prisma Client:
```bash
npx prisma db push
# Or apply existing migrations:
npx prisma migrate deploy
```

To validate the schema at any time:
```bash
npx prisma validate
```

---

## Available Commands

| Command | Description |
|---|---|
| `npm run dev` | Starts the Next.js local development server with Turbopack at `http://localhost:3000`. |
| `npm run lint` | Runs ESLint across all TypeScript and TSX files. |
| `npm test` | Runs the automated test suite (34 scenarios across OpenAPI, comparison, SSRF, and report export). |
| `npx tsc --noEmit` | Runs the TypeScript compiler in check mode for strict type safety. |
| `npm run build` | Compiles the production bundle and validates static/dynamic routes. |
| `npm run start` | Starts the optimized production server. |

---

## How to Use Test-Run Regression Comparison

1. Navigate to your project workspace and open the **Test Runs** tab.
2. Once you have at least two completed test runs recorded, click the **Compare Runs** button in the top action bar.
3. The **Regression Intelligence** panel will open:
   - Select your **Baseline Run** (the reference or previous build).
   - Select your **Target Run** (the newer execution build).
   - Use the swap button (`⇄`) to invert the comparison orientation.
4. Review the differential metrics:
   - **Regressions:** Highlights test cases that degraded from Passed to Failed.
   - **Recoveries:** Highlights test cases that were successfully fixed.
   - **Status Code Mutations:** Displays changes in observed HTTP response codes (e.g. `200 → 500`).
   - **Latency Delta:** Computes observed execution timing variations.
5. Use the filter tabs to isolate regressions or review newly added/removed tests.
6. Click **Export Comparison JSON** to archive the differential report.

---

## How to Export Run Reports

1. In the **Test Runs** tab, select any historical run from the history bar.
2. In the run header, click **Export JSON** or **Export CSV**.
3. The report will download with sanitized outcome records, failure notes, deterministic security posture snapshot, and AI failure diagnostics.

---

## Security Architecture & Deployment Considerations

- **Tenant Isolation:** All database access paths strictly evaluate `where: { id: ..., projectId: ... }` and check `project.userId === session.id`.
- **SSRF Hardening:** Server-side probes employ `validateTargetUrl` and `redirect: "manual"` to prevent metadata leakage and internal pivot attacks. In production, requests to loopback and private networks are blocked by default.
- **Credential Hygiene:** Sensitive authorization headers and request body passwords/tokens are scrubbed from database records, display logs, and Gemini AI prompts.
- **Audit Logging:** Administrative and execution actions are logged to the `AuditLog` table with timestamped user attribution.
- **Disclaimer:** Reqly provides functional validation and deterministic security heuristics. It is designed to assist software engineering reliability, not replace formal human-led penetration testing or certified regulatory audits.
