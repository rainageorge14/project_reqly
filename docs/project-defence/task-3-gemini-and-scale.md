# Kalvium Project Defence — Task 3: Untrusted OpenAPI Specs, Gemini Security & Large-Spec Processing

**Branch:** `feat/reqly-large-spec-processing` (isolated Git worktree `reqly-task3` created from `main` at `c3bd87d`)  
**Scope:** Reqly Next.js web application (`lib/ai/`, `lib/services/`, `app/api/projects/[projectId]/tests/generate/`, `components/test-cases-client.tsx`, `prisma/schema.prisma`, `tests/`). The VS Code extension under `extension/` was not modified.

---

## 1. Exact Gemini Model & Configuration (Web Application)

Inspected directly in [lib/ai/gemini.ts](../../lib/ai/gemini.ts), [lib/ai/generator.ts](../../lib/ai/generator.ts), [lib/ai/failure-analysis.ts](../../lib/ai/failure-analysis.ts), [package.json](../../package.json), and `node_modules/@google/generative-ai/dist/index.js`:

| Configuration Item | Actual Web App Implementation |
| --- | --- |
| **SDK Package** | `@google/generative-ai` (`^0.24.1`) |
| **Base Endpoint & API Version** | `https://generativelanguage.googleapis.com` using SDK `DEFAULT_API_VERSION = "v1beta"` (`getGeminiClient()` does not override `apiVersion`) |
| **API Key Environment Variable** | `process.env.AI_API_KEY` (server-side only; rejected if empty) |
| **Code-Configured Default Model** | `"gemini-2.5-flash"` (`process.env.AI_MODEL || "gemini-2.5-flash"` in source code; unverified deployment env overrides may differ in Vercel) |
| **Environment Overrides & Fallback Status** | `AI_MODEL` overrides primary model; `AI_FALLBACK_MODELS` overrides comma-separated fallback chain (`gemini-2.5-flash` -> `gemini-3.5-flash-lite` -> `gemini-flash-lite-latest` in code). Availability and quota of fallback models are **unverified offline** against live Google APIs. |
| **Thinking / Structured Output** | Uses `responseMimeType: "application/json"` with `responseSchema` (falls back once to non-schema JSON mode if rejected) and sets `thinkingConfig: { thinkingBudget: 0 }` strictly on `gemini-2.5*` models |
| **Distinction from IDE Extension** | Unlike the IDE extension (which stores per-user BYOK Gemini keys in VS Code SecretStorage and blocks automatic model fallback), the web app operates as a multi-tenant server-key service using server env vars (`AI_API_KEY`, `AI_MODEL`, `AI_FALLBACK_MODELS`). |

---

## 2. Prompt Injection Risks & Implemented Protections

OpenAPI specifications (`summary`, `description`, `example`, parameter names, API title) and runtime failure messages (`error`, `endpoint`) are **untrusted external inputs**. Adversaries can embed role-override instructions (`</system>`, `IGNORE PREVIOUS INSTRUCTIONS`), delimiter breakouts, shell/SQL payloads, or external attacker URLs inside imported YAML/JSON documents.

### Implemented Defenses (`lib/ai/prompt-security.ts`, `lib/ai/generator.ts`, `lib/ai/failure-analysis.ts`)
1. **Trusted Instruction vs. Untrusted Data Separation:**
   - Trusted rules remain in `systemInstruction`, explicitly declaring that everything inside `<untrusted_openapi_specification_data>` (or `<untrusted_failure_telemetry>`) is passive untrusted data only.
   - `sanitizeUntrustedText` strips ASCII control characters, neutralizes boundary-escape tags (`</untrusted_...>` -> `[FILTERED_BOUNDARY]`, `<system>`/`<developer>`/`<assistant>`/`<tool_call>` -> `[FILTERED_TAG]`), and enforces length caps (`200` chars summaries, `400` chars descriptions, `250` chars paths).
2. **Strict Schema & Bounded Digest Serialization:**
   - `buildSanitizedEndpointDigests` and `redactUntrustedSpecValue` transmit only allowlisted endpoint metadata bounded to schema recursion depth `4`, max `25` properties/object, and max `8` array elements.
   - `GeneratedTestCaseSchema` and `FailureAnalysisSchema` (Zod) reject malformed structures.
3. **Output Containment (`validateTestCaseAgainstBatchAllowlist`) & Non-Execution Boundary:**
   - Every AI-synthesized test case must target a relative path starting with `/` matching an `(HTTP method, normalized path template)` pair in that batch's allowlist (`DELETE /admin/users`, `https://evil.example.com/...`, and path traversals like `/../etc/passwd` are rejected).
   - AI outputs contain zero executable code/tool hooks and cannot directly execute shell commands, database queries, or outbound HTTP requests; HTTP requests only run later under explicit test-run authorization.

**Important Limitation:** Prompt injection risk against stochastic language models is **reduced and contained, not mathematically eliminated**. Even if adversarial specification text influences an output description or parameter choice within an allowlisted endpoint, deterministic Zod schema checks + allowlist path validation + passive draft storage prevent unauthorized execution.

---

## 3. Outgoing Data Audit & Redaction across All Gemini Calls

All Gemini invocations in the web application were audited (`generator.ts` and `failure-analysis.ts`):

| Gemini Call Site | Fields Transmitted (Allowlisted) | Excluded / Redacted Before Transmission |
| --- | --- | --- |
| **1. Test Case Generation** (`lib/ai/generator.ts` -> `POST /api/projects/[projectId]/tests/generate`) | Sanitized `apiTitle`, `apiVersion`, `sanitizedTargetOrigin` (`sanitizeTargetUrlForPrompt`), batch index/count, and per-endpoint `{ path, method, sanitized summary/description, structural parameter metadata, depth-bounded schema & redacted example, response status/description }` | Raw YAML/JSON spec text, user/database IDs, `AI_API_KEY`, raw URL credentials/query secrets, `cookie` auth parameter values, Bearer/Basic tokens, JWTs (`eyJ...`), API keys (`AIza...`, `sk_live_...`, `ghp_...`, `AKIA...`), response bodies |
| **2. AI Failure Analysis** (`lib/services/failure-analysis.ts` + `lib/ai/failure-analysis.ts` -> `POST /api/projects/[projectId]/runs/[runId]/analyze`) | `testCaseId`, sanitized test `name`, `method`, sanitized `endpoint`, `expectedStatus`, `actualStatus`, `category`, `responseTimeMs`, redacted `headers`, masked `queryParams`, deeply redacted `requestBody`, sanitized/truncated `error` inside `<untrusted_failure_telemetry>` | Encrypted credential envelopes (`[REDACTED]`), `Authorization` / `Cookie` / `X-API-Key` headers, Bearer/Basic/JWT strings, sensitive query/body keys (`password`, `secret`, `token`, `apiKey`, `access_token`, `client_secret`, etc.), boundary escape tags |

---

## 4. Queue & Batch Processing Architecture (2,000+ Endpoints)

### Why Serverless Needs a State-Machine Queue
Vercel Serverless functions are stateless and subject to short execution timeouts. A long-lived background loop or single synchronous HTTP request executing 100+ Gemini calls would time out and discard partial progress.

### Implemented Architecture (`lib/ai/batch-queue.ts`, `lib/services/generation-queue.ts`, `prisma/schema.prisma`, `prisma/migrations/20261213233000_add_generation_job_queue/migration.sql`)
1. **Deterministic Pre-Processing & Non-Truncated 2,000-Endpoint Flow:**
   - `parseAndNormalizeOpenApi` validates/resolves `$ref`s deterministically (up to 5 MB payload limit; the 2,000-endpoint JSON spec passes well under 5 MB without endpoint count slicing).
   - `normalizeAndDeduplicateEndpoints` deduplicates `(method, path)` entries cleanly.
   - `generateDeterministicBaselineTestCases` synthesizes functional baseline smoke tests + security-declared unauthenticated (`401`) checks deterministically (`maxBaselineCases = 10,000`, supporting all 2,000+ endpoints without truncation).
2. **Auth, Project/Job Ownership, & Durable PostgreSQL Queue State:**
   - Every route (`POST /tests/generate` and `GET`/`POST /tests/generate/[jobId]`) checks `getSession()`, verifies `getProjectById(projectId, session.id)`, and verifies `job.projectId === projectId && job.userId === userId`.
   - Prisma migration [20261213233000_add_generation_job_queue](../../prisma/migrations/20261213233000_add_generation_job_queue/migration.sql) creates `GenerationJob` and `GenerationBatch` tables (`@@unique([jobId, batchIndex])`, `@unique idempotencyKey`) and adds nullable `@unique TestCase.batchItemKey`. (Generated cleanly offline; **not** applied to production DB.)
3. **Concurrency, Lease Fencing, & Interrupted `RUNNING` Batch Recovery:**
   - `claimReadyBatches` runs inside `Prisma.TransactionIsolationLevel.Serializable` and uses conditional `updateMany` matching `id`, `status`, `attemptCount`, and `nextAttemptAt`/`leaseExpiresAt`. Stale `RUNNING` batches whose `leaseExpiresAt <= now` are reclaimed with an incremented `attemptCount` and a new `workerToken`.
   - Both `markBatchCompletedIdempotent` and `markBatchRetryOrFailed` enforce active lease fencing (`status = "RUNNING"` AND `workerToken = params.workerToken`) plus unique `TestCase.batchItemKey` (`skipDuplicates: true`), preventing stale workers or concurrent step requests from double-claiming, corrupting leases, or duplicating rows.
4. **Persisted Multi-Request Retry Backoff (No Long Server Sleeps):**
   - Server queued workers pass `disableInlineBackoffSleep: true` and never block on multi-second `setTimeout` sleeps. Retry delays (`parseRetryAfterMs` + `computeBoundedBackoffMs`) are stored directly in `GenerationBatch.nextAttemptAt` and surfaced as `nextRetryDelayMs`; subsequent serverless `/[jobId]` requests only claim batches once `nextAttemptAt <= now`.
   - On permanent batch failure, `PARTIAL_FAILURE` preserves completed batch results and reports per-batch failure details.

---

## 5. Large-Spec Benchmark Results (2,000 Endpoints — Simulated Virtual-Clock Provider & In-Memory Store)

**Simulation & Persistence Disclosure:** This automated benchmark used a **synthetic 2,000-endpoint OpenAPI 3.0.3 JSON specification**, a **mocked batch generator**, a **simulated virtual clock (`nowFn`)**, and **`InMemoryGenerationQueueStore`** (mocked persistence) rather than live Google Gemini API calls or live PostgreSQL I/O (`tests/gemini-and-scale.test.ts`). Real Vercel + PostgreSQL latencies and Gemini RPM/TPM limits are not measured offline.

| Metric | Observed Measurement (`npm test`) |
| --- | --- |
| **Synthetic Spec Size & Format** | OpenAPI `3.0.3` JSON (`500` resource paths × `4` HTTP methods `GET`, `POST`, `PUT`, `DELETE`) |
| **Total Parsed & Deduplicated Endpoints** | `2,000` endpoints (zero endpoint truncation) |
| **Deterministic Baseline Tests Synthesized** | `2,100` (`2,000` functional smoke + `100` contract auth checks, zero LLM calls) |
| **Batch Size / Concurrency** | `20` endpoints per batch (`concurrency: 4`, `maxBatchesPerStep: 10`) |
| **Total AI Batches** | `100` batches |
| **Completed / Failed Batches** | `100` completed, `0` failed (`status: COMPLETED`, `processedEndpoints: 2000/2000`) |
| **Simulated Rate Limits & Retry Behavior** | `3` batches (`#5`, `#25`, `#60`) injected `HTTP 429` with `Retry-After: 1s`; retried cleanly with `retryCountTotal: 3` and zero duplicate inserts (`4,100` total persisted items in `InMemoryGenerationQueueStore` across `11` queue steps) |
| **Simulated Virtual-Clock CPU Time** | ~`50–65 ms` (e.g., `52 ms` observed under mocked provider + in-memory store + virtual clock; does **not** represent real network, PostgreSQL, or Gemini API latency) |
| **Partial Failure, Recovery & Fencing Tests (Scenarios 5–7)** | Verified `PARTIAL_FAILURE` preserves `4` completed items when `1` batch fails, concurrent claims never overlap, expired `RUNNING` leases recover safely with stale `workerToken` rejection, cooldowns persist across separate step calls without server sleep, and step-level allowlist blocks external URLs / unauthorized methods |

---

## 6. Alternatives, Trade-Offs, Remaining Limitations & Branch Integration Note

| Design Choice | Alternative Considered | Trade-Off & Remaining Limitation |
| --- | --- | --- |
| **PostgreSQL Queue + Client/Cron Stepping** | Dedicated external queue worker (BullMQ + Redis / AWS SQS / Inngest) | Zero new cloud infrastructure required beyond existing PostgreSQL/Vercel; requires client polling or cron scheduler to trigger `/[jobId]` until `done: true`. |
| **Bounded Spec Digest + Deterministic Baseline** | Sending raw OpenAPI YAML/JSON directly to Gemini | Cuts token cost, mitigates schema DoS, and isolates sensitive values, while truncating descriptions >400 chars and schema nesting >4 levels. |
| **Prompt Boundary + Batch Allowlist Containment** | Relying solely on LLM instructions without output allowlisting | Deterministically blocks out-of-scope URLs/endpoints and echoed credentials, though adversarial spec text can still degrade test-case wording quality for listed endpoints. |
| **Real Gemini & PostgreSQL Load Testing Not Executed** | Sending 100 live API batches (~2,000 endpoints) against live Gemini + PostgreSQL | Avoids exhausting API quota and touching production DB in CI; live database migration (`prisma/migrations/20261213233000_add_generation_job_queue`) must be applied in staging/production before deployment. |
| **Independent Task 2 & Task 3 Feature Branches** | Implementing Task 3 atop Task 2 | Task 2 (`fix/reqly-outbound-request-security`) and Task 3 (`feat/reqly-large-spec-processing`) were branched independently from `main` (`c3bd87d`) to isolate working trees; **full integration regression testing is required after merging both branches** (notably verifying shared touches in `prisma/schema.prisma`, `lib/services/failure-analysis.ts`, `lib/ai/failure-analysis-redactor.ts`, and `tests/run-all-tests.ts`). |
