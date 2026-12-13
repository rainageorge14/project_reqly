import React, { useEffect, useMemo, useState } from "react";
import { DiscoveredEndpoint } from "../../src/types/api";
import {
  ExtensionViewState,
  TestCaseViewItem,
  TestRunViewSummary,
} from "../../src/types/messages";
import {
  AssertionOutcome,
  MissingRequiredInput,
  PersistedTestRunRecord,
  TestCaseExecutionResult,
  TestCategory,
  TestExecutionStatus,
} from "../../src/types/testing";
import { getMethodColorClass, postToHost } from "./vscodeBridge";

interface TestsDashboardProps {
  state: ExtensionViewState;
  selectedEndpoint?: DiscoveredEndpoint;
}

const PAGE_SIZE = 25;

const STATUS_BADGE: Record<TestExecutionStatus, string> = {
  passed: "badge-ok",
  failed: "badge-fail",
  skipped: "badge-neutral",
  cancelled: "badge-warn",
  error: "badge-fail",
  inconclusive: "badge-warn",
};

const ASSERTION_BADGE: Record<AssertionOutcome, string> = {
  passed: "badge-ok",
  failed: "badge-fail",
  warning: "badge-warn",
  unverified: "badge-warn",
  "not-applicable": "badge-neutral",
};

const SENSITIVE_FIELD_PATTERN =
  /(authorization|bearer|token|secret|password|passwd|pwd|api[-_]?key|apikey|cookie|session|credential|private[-_]?key)/i;

function inputKeyForMissing(missing: MissingRequiredInput): string {
  return missing.name;
}

export const TestsDashboard: React.FC<TestsDashboardProps> = ({
  state,
  selectedEndpoint,
}) => {
  const generatedTests = useMemo(
    () => state.generatedTests ?? [],
    [state.generatedTests]
  );
  const latestRun: TestRunViewSummary | undefined = state.latestTestRun;
  const runHistory: PersistedTestRunRecord[] = state.testRunHistory ?? [];
  const activeJob = state.activeJob;
  const isJobRunning = Boolean(activeJob);
  const isTestRunActive = activeJob?.kind === "automated-tests";

  const [allowMutating, setAllowMutating] = useState(false);
  const [maxLatencyText, setMaxLatencyText] = useState("");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [onlySelectedEndpoint, setOnlySelectedEndpoint] = useState(false);
  const [selectedTestIds, setSelectedTestIds] = useState<string[]>([]);
  const [expandedTestId, setExpandedTestId] = useState<string | undefined>();
  const [page, setPage] = useState(1);

  // Local draft for missing input configuration scoped to selectedEndpoint
  const persistedInputsForEndpoint = useMemo(() => {
    if (!selectedEndpoint) return {};
    return state.configuredTestInputsByEndpoint?.[selectedEndpoint.id] ?? {};
  }, [selectedEndpoint, state.configuredTestInputsByEndpoint]);

  const [draftInputs, setDraftInputs] = useState<Record<string, string>>({});
  const [inputSaveError, setInputSaveError] = useState<string | undefined>();

  useEffect(() => {
    setDraftInputs(persistedInputsForEndpoint);
    setInputSaveError(undefined);
  }, [selectedEndpoint?.id, persistedInputsForEndpoint]);

  // Index latest execution results by testCaseId
  const resultByTestId = useMemo(() => {
    const map = new Map<string, TestCaseExecutionResult>();
    if (!latestRun) return map;
    for (const r of latestRun.results) {
      map.set(r.testCaseId, r);
    }
    return map;
  }, [latestRun]);

  const staleEndpointSet = useMemo(
    () => new Set(latestRun?.staleEndpointIds ?? []),
    [latestRun?.staleEndpointIds]
  );

  // Prune stale checked test IDs when generated tests change
  useEffect(() => {
    const validIds = new Set(generatedTests.map((t) => t.id));
    setSelectedTestIds((prev) => prev.filter((id) => validIds.has(id)));
  }, [generatedTests]);

  // Unique missing inputs for selectedEndpoint (non-auth parameter inputs)
  const missingInputsForSelected = useMemo(() => {
    if (!selectedEndpoint) return [];
    const seen = new Map<string, MissingRequiredInput>();
    for (const test of generatedTests) {
      if (test.endpointId !== selectedEndpoint.id) continue;
      for (const item of test.missingRequiredInputs) {
        if (item.kind === "auth-credential") continue;
        const key = inputKeyForMissing(item);
        if (!seen.has(key)) {
          seen.set(key, item);
        }
      }
    }
    // Also surface any existing configured keys so developers can edit or clear them
    for (const existingKey of Object.keys(persistedInputsForEndpoint)) {
      if (!seen.has(existingKey)) {
        seen.set(existingKey, {
          kind: "query-parameter",
          name: existingKey,
          reason: "Previously configured test input.",
        });
      }
    }
    return Array.from(seen.entries());
  }, [selectedEndpoint, generatedTests, persistedInputsForEndpoint]);

  const filteredTests = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return generatedTests.filter((test) => {
      if (onlySelectedEndpoint && selectedEndpoint && test.endpointId !== selectedEndpoint.id) {
        return false;
      }
      if (categoryFilter !== "all" && test.category !== categoryFilter) {
        return false;
      }
      const res = resultByTestId.get(test.id);
      if (statusFilter === "ready" && !test.readyForExecution) return false;
      if (statusFilter === "needs-config" && !test.requiresConfiguration) return false;
      if (statusFilter === "executed" && !res) return false;
      if (statusFilter === "not-executed" && res) return false;
      if (
        (statusFilter === "passed" ||
          statusFilter === "failed" ||
          statusFilter === "skipped" ||
          statusFilter === "error" ||
          statusFilter === "inconclusive") &&
        res?.status !== statusFilter
      ) {
        return false;
      }
      if (q) {
        const haystack = `${test.method} ${test.pathTemplate} ${test.name} ${test.variant} ${test.category}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [
    generatedTests,
    onlySelectedEndpoint,
    selectedEndpoint,
    categoryFilter,
    statusFilter,
    searchQuery,
    resultByTestId,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredTests.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const visibleTests = filteredTests.slice(
    (safePage - 1) * PAGE_SIZE,
    safePage * PAGE_SIZE
  );

  useEffect(() => {
    setPage(1);
  }, [categoryFilter, statusFilter, searchQuery, onlySelectedEndpoint]);

  const parseLatencyThreshold = (): number | undefined => {
    const trimmed = maxLatencyText.trim();
    if (!trimmed) return undefined;
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed) || parsed < 50 || parsed > 60000) {
      return undefined;
    }
    return Math.floor(parsed);
  };

  const handleSaveInputs = () => {
    if (!selectedEndpoint) return;
    const sanitized: Record<string, string> = {};
    for (const [key, val] of Object.entries(draftInputs)) {
      if (SENSITIVE_FIELD_PATTERN.test(key)) {
        setInputSaveError(
          `Field "${key}" looks like a credential. Configure credentials under Authentication instead.`
        );
        return;
      }
      if (val.trim().length > 0) {
        sanitized[key] = val.trim();
      }
    }
    setInputSaveError(undefined);
    postToHost({
      type: "configureTestInputs",
      payload: {
        endpointId: selectedEndpoint.id,
        inputs: sanitized,
        regenerate: true,
      },
    });
  };

  const toggleTestSelection = (id: string) => {
    setSelectedTestIds((prev) =>
      prev.includes(id)
        ? prev.filter((item) => item !== id)
        : prev.length >= 200
        ? prev
        : [...prev, id]
    );
  };

  return (
    <div className="phase3f-stack">
      <section className="dashboard-pane">
        <div className="pane-header-row">
          <div>
            <h2 className="section-heading">Deterministic Automated Tests</h2>
            <p className="field-hint">
              Generated strictly from OpenAPI contracts and discovered routes. Mutating methods
              (POST/PUT/PATCH/DELETE) require explicit opt-in and native per-request confirmation.
            </p>
          </div>
          <div className="inline-actions-wrap">
            {selectedEndpoint && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={isJobRunning}
                onClick={() =>
                  postToHost({
                    type: "generateTests",
                    payload: { scope: "endpoint", endpointIds: [selectedEndpoint.id] },
                  })
                }
              >
                Generate for Endpoint
              </button>
            )}
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={isJobRunning || state.endpoints.length === 0}
              onClick={() =>
                postToHost({
                  type: "generateTests",
                  payload: { scope: "workspace" },
                })
              }
            >
              Generate Workspace Suite
            </button>
            {selectedTestIds.length > 0 && (
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={!state.workspaceTrusted || isJobRunning}
                onClick={() =>
                  postToHost({
                    type: "runTests",
                    payload: {
                      scope: "selected",
                      testIds: selectedTestIds,
                      allowMutatingMethods: allowMutating,
                      configuredAuth:
                        state.requestConfig.auth.type !== "none"
                          ? state.requestConfig.auth
                          : undefined,
                      maxLatencyMs: parseLatencyThreshold(),
                    },
                  })
                }
              >
                Run Selected ({selectedTestIds.length})
              </button>
            )}
            {selectedEndpoint && (
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={!state.workspaceTrusted || isJobRunning}
                onClick={() =>
                  postToHost({
                    type: "runTests",
                    payload: {
                      scope: "endpoint",
                      endpointId: selectedEndpoint.id,
                      allowMutatingMethods: allowMutating,
                      configuredAuth:
                        state.requestConfig.auth.type !== "none"
                          ? state.requestConfig.auth
                          : undefined,
                      maxLatencyMs: parseLatencyThreshold(),
                    },
                  })
                }
              >
                Run Endpoint Suite
              </button>
            )}
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={
                !state.workspaceTrusted ||
                isJobRunning ||
                state.endpoints.length === 0
              }
              onClick={() =>
                postToHost({
                  type: "runTests",
                  payload: {
                    scope: "workspace",
                    allowMutatingMethods: allowMutating,
                    configuredAuth:
                      state.requestConfig.auth.type !== "none"
                        ? state.requestConfig.auth
                        : undefined,
                    maxLatencyMs: parseLatencyThreshold(),
                  },
                })
              }
            >
              Run Workspace Tests
            </button>
            {isTestRunActive && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => postToHost({ type: "cancelTestRun" })}
              >
                Cancel Run
              </button>
            )}
          </div>
        </div>

        <div className="phase3f-options-bar">
          <label className="checkbox-inline">
            <input
              type="checkbox"
              className="reqly-checkbox"
              checked={allowMutating}
              disabled={isJobRunning}
              onChange={(e) => setAllowMutating(e.target.checked)}
            />
            <span>Include mutating methods (POST/PUT/PATCH/DELETE)</span>
          </label>
          <label className="inline-number-field">
            <span>Max latency (ms):</span>
            <input
              type="number"
              min={50}
              max={60000}
              placeholder="Optional"
              value={maxLatencyText}
              onChange={(e) => setMaxLatencyText(e.target.value)}
              className="reqly-input input-compact mono"
            />
          </label>
        </div>

        {!state.workspaceTrusted && (
          <div className="notice-box" role="status">
            <strong>Restricted Mode:</strong> Automated HTTP test execution is blocked until you
            trust this workspace. Test generation inspection remains available.
          </div>
        )}

        {state.testGenerationSummary && (
          <div className="phase3f-metrics-strip">
            <span className="reqly-pill badge-neutral">
              Generated: {state.testGenerationSummary.totalTestsGenerated}
            </span>
            <span className="reqly-pill badge-ok">
              Ready: {state.testGenerationSummary.readyForExecutionCount}
            </span>
            <span className="reqly-pill badge-warn">
              Needs Config: {state.testGenerationSummary.requiresConfigurationCount}
            </span>
            <span className="reqly-pill badge-neutral">
              Confirmed Contracts: {state.testGenerationSummary.confirmedConfidenceCount}
            </span>
            <span className="reqly-pill badge-neutral">
              Inferred Routes: {state.testGenerationSummary.inferredConfidenceCount}
            </span>
            {state.testGenerationSummary.truncated && (
              <span className="reqly-pill badge-warn">Suite cap reached</span>
            )}
          </div>
        )}

        {latestRun && (
          <div className="phase3f-run-summary">
            <div className="pane-header-row">
              <div className="inline-actions-wrap">
                <strong>
                  {latestRun.isHistorical ? "Historical Test Run" : "Latest Test Run"}
                </strong>
                <span className="reqly-pill badge-neutral mono">
                  {latestRun.status}
                </span>
                <span className="reqly-pill badge-neutral mono">
                  {latestRun.targetOrigin}
                </span>
                {latestRun.isHistorical && (
                  <span className="reqly-pill badge-warn">Historical Record</span>
                )}
                {staleEndpointSet.size > 0 && (
                  <span className="reqly-pill badge-warn">
                    Stale ({staleEndpointSet.size} endpoint
                    {staleEndpointSet.size === 1 ? "" : "s"} changed)
                  </span>
                )}
              </div>
              <span className="field-hint mono">
                {latestRun.durationMs} ms · {new Date(latestRun.completedAt).toLocaleString()}
              </span>
            </div>
            <div className="phase3f-metrics-strip">
              <span className="reqly-pill badge-ok">
                Passed: {latestRun.counts.passed}
              </span>
              <span className="reqly-pill badge-fail">
                Failed: {latestRun.counts.failed}
              </span>
              <span className="reqly-pill badge-neutral">
                Skipped: {latestRun.counts.skipped}
              </span>
              <span className="reqly-pill badge-warn">
                Inconclusive: {latestRun.counts.inconclusive}
              </span>
              <span className="reqly-pill badge-fail">
                Errors: {latestRun.counts.error}
              </span>
              <span className="reqly-pill badge-warn">
                Cancelled: {latestRun.counts.cancelled}
              </span>
            </div>
            {latestRun.diagnostics.length > 0 && (
              <ul className="diagnostic-list">
                {latestRun.diagnostics.map((d, idx) => (
                  <li key={`${d.code}-${idx}`} className="diagnostic-line">
                    <span className="mono">{d.code}</span>: {d.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

            {selectedEndpoint && (missingInputsForSelected.length > 0 || generatedTests.some((t) => t.endpointId === selectedEndpoint.id && t.requiresConfiguration)) && (
        <section className="dashboard-pane">
          <div className="pane-header-row">
            <div>
              <h3 className="section-heading">
                Test Input Configuration —{" "}
                <span className="mono">
                  {selectedEndpoint.method} {selectedEndpoint.path}
                </span>
              </h3>
              <p className="field-hint">
                Provide non-secret test inputs (resource IDs, query params, bodies). Never paste
                passwords, bearer tokens, or API keys here — use the Authentication tab instead.
              </p>
            </div>
            {missingInputsForSelected.length > 0 && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={isJobRunning}
                onClick={handleSaveInputs}
              >
                Save Inputs &amp; Regenerate
              </button>
            )}
          </div>

          {inputSaveError && (
            <div className="global-error-banner" role="alert">
              <span>{inputSaveError}</span>
            </div>
          )}

          {missingInputsForSelected.length === 0 ? (
            <p className="field-hint">
              {generatedTests.some(
                (t) =>
                  t.endpointId === selectedEndpoint.id &&
                  t.authReadiness === "unsupported"
              )
                ? "Endpoint authentication scheme (such as combined multi-scheme, OAuth2, or cookie auth) is not supported for automated SecretStorage injection."
                : "Required authentication credential is not yet configured for this target origin. Configure it using SecretStorage under Request Builder -> Authentication."}
            </p>
          ) : (
            <div className="kv-table-wrapper">
              <table className="reqly-table">
                <thead>
                  <tr>
                    <th>Location / Key</th>
                    <th>Test Value</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {missingInputsForSelected.map(([key, info]) => (
                    <tr key={key}>
                      <td className="mono">{key}</td>
                      <td>
                        <input
                          type="text"
                          className="reqly-input mono"
                          value={draftInputs[key] ?? ""}
                          placeholder={`Enter ${info.name}`}
                          onChange={(e) =>
                            setDraftInputs((prev) => ({
                              ...prev,
                              [key]: e.target.value,
                            }))
                          }
                          aria-label={`Test input for ${key}`}
                        />
                      </td>
                      <td className="field-hint">{info.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="dashboard-pane">
        <div className="pane-header-row">
          <h3 className="section-heading">
            Test Cases ({filteredTests.length}
            {filteredTests.length !== generatedTests.length
              ? ` of ${generatedTests.length}`
              : ""}
            )
          </h3>

          <div className="phase3f-filter-bar">
            <input
              type="search"
              className="reqly-input"
              placeholder="Filter path, name, variant..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Filter test cases"
            />
            <select
              className="reqly-select"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as TestCategory | "all")}
              aria-label="Filter by test category"
            >
              <option value="all">All Categories</option>
              <option value="valid-baseline">Valid Baseline</option>
              <option value="smoke-inferred">Inferred Smoke</option>
              <option value="missing-required-query">Missing Query</option>
              <option value="missing-required-header">Missing Header</option>
              <option value="invalid-param-type">Invalid Param Type</option>
              <option value="invalid-enum-value">Invalid Enum</option>
              <option value="missing-body-field">Missing Body Field</option>
              <option value="invalid-body-field-type">Invalid Body Field</option>
              <option value="missing-auth">Missing Auth</option>
              <option value="invalid-auth">Invalid Auth</option>
              <option value="boundary-numeric-violation">Numeric Boundary</option>
              <option value="boundary-string-violation">String Boundary</option>
            </select>
            <select
              className="reqly-select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by test status"
            >
              <option value="all">All States</option>
              <option value="ready">Ready to Run</option>
              <option value="needs-config">Needs Config</option>
              <option value="executed">Executed</option>
              <option value="not-executed">Not Executed</option>
              <option value="passed">Passed</option>
              <option value="failed">Failed</option>
              <option value="skipped">Skipped</option>
              <option value="inconclusive">Inconclusive</option>
              <option value="error">Error</option>
            </select>
            {selectedEndpoint && (
              <label className="checkbox-inline">
                <input
                  type="checkbox"
                  className="reqly-checkbox"
                  checked={onlySelectedEndpoint}
                  onChange={(e) => setOnlySelectedEndpoint(e.target.checked)}
                />
                <span>Selected Endpoint Only</span>
              </label>
            )}
          </div>
        </div>

        {generatedTests.length === 0 ? (
          <div className="empty-state">
            <p>No test cases generated yet.</p>
            <p className="field-hint">
              Scan your workspace or import an OpenAPI specification, then click &ldquo;Generate Workspace Suite&rdquo;.
            </p>
          </div>
        ) : visibleTests.length === 0 ? (
          <div className="empty-state">
            <p>No test cases match the active filters.</p>
          </div>
        ) : (
          <>
            <div className="phase3f-list">
              {visibleTests.map((test: TestCaseViewItem) => {
                const res = resultByTestId.get(test.id);
                const isExpanded = expandedTestId === test.id;
                const isStale = staleEndpointSet.has(test.endpointId);
                return (
                  <div key={test.id} className="phase3f-card">
                    <div className="phase3f-card-row">
                      <label className="checkbox-inline">
                        <input
                          type="checkbox"
                          className="reqly-checkbox"
                          checked={selectedTestIds.includes(test.id)}
                          onChange={() => toggleTestSelection(test.id)}
                          aria-label={`Select test ${test.name}`}
                        />
                        <span className={`method-badge ${getMethodColorClass(test.method)}`}>
                          {test.method}
                        </span>
                        <span className="mono phase3f-path">{test.pathTemplate}</span>
                      </label>

                      <div className="inline-actions-wrap">
                        <span className="reqly-pill badge-neutral">{test.category}</span>
                        <span
                          className={`reqly-pill ${
                            test.confidence === "confirmed" ? "badge-ok" : "badge-warn"
                          }`}
                        >
                          {test.confidence}
                        </span>
                        {test.mutatingMethod && (
                          <span className="reqly-pill badge-warn">mutating</span>
                        )}
                        {test.authReadiness === "configured" && (
                          <span
                            className="reqly-pill badge-ok"
                            title="Credential is stored in SecretStorage for the current target origin (validated only when executed)."
                          >
                            auth stored
                          </span>
                        )}
                        {test.authReadiness === "missing" && (
                          <span className="reqly-pill badge-warn">auth missing</span>
                        )}
                        {test.authReadiness === "unsupported" && (
                          <span className="reqly-pill badge-neutral">unsupported auth</span>
                        )}
                        {test.requiresConfiguration && (
                          <span className="reqly-pill badge-warn">needs config</span>
                        )}
                        {isStale && (
                          <span className="reqly-pill badge-warn">stale</span>
                        )}
                        {res ? (
                          <span className={`reqly-pill ${STATUS_BADGE[res.status]}`}>
                            {res.status}
                            {res.httpStatus !== null ? ` · HTTP ${res.httpStatus}` : ""}
                          </span>
                        ) : (
                          <span className="reqly-pill badge-neutral">not executed</span>
                        )}
                        {res &&
                          latestRun &&
                          (res.status === "failed" ||
                            res.status === "error" ||
                            res.status === "inconclusive") && (
                            <button
                              type="button"
                              className="btn-secondary btn-xs"
                              disabled={!state.workspaceTrusted}
                              onClick={() =>
                                postToHost({
                                  type: "prepareAiAnalysis",
                                  payload: {
                                    targetKind: "failed-test",
                                    targetId: res.testCaseId,
                                    runId: latestRun.runId,
                                  },
                                })
                              }
                            >
                              Analyze Failure
                            </button>
                          )}
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          disabled={!state.workspaceTrusted || isJobRunning}
                          onClick={() =>
                            postToHost({
                              type: "runTests",
                              payload: {
                                scope: "single",
                                testIds: [test.id],
                                allowMutatingMethods: allowMutating,
                                configuredAuth:
                                  state.requestConfig.auth.type !== "none"
                                    ? state.requestConfig.auth
                                    : undefined,
                                maxLatencyMs: parseLatencyThreshold(),
                              },
                            })
                          }
                        >
                          Run
                        </button>
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          aria-expanded={isExpanded}
                          onClick={() =>
                            setExpandedTestId(isExpanded ? undefined : test.id)
                          }
                        >
                          {isExpanded ? "Hide" : "Details"}
                        </button>
                      </div>
                    </div>

                    <div className="phase3f-card-sub">
                      <strong>{test.name}</strong> —{" "}
                      <span className="field-hint">{test.description}</span>
                    </div>

                    {isExpanded && (
                      <div className="phase3f-card-details">
                        {test.missingRequiredInputs.length > 0 && (
                          <div>
                            <strong>Missing Required Inputs:</strong>
                            <ul className="diagnostic-list">
                              {test.missingRequiredInputs.map((m, i) => (
                                <li key={`${m.kind}-${m.name}-${i}`}>
                                  <span className="mono">
                                    {m.kind}: {m.name}
                                  </span>{" "}
                                  — {m.reason}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {test.contractWarnings.length > 0 && (
                          <div>
                            <strong>Contract Notices:</strong>
                            <ul className="diagnostic-list">
                              {test.contractWarnings.map((w, i) => (
                                <li key={i}>{w}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        <div>
                          <strong>Assertions:</strong>
                          <ul className="diagnostic-list">
                            {test.assertions.map((a) => {
                              const evalRes = res?.assertions.find(
                                (ea) => ea.assertionId === a.id
                              );
                              return (
                                <li key={a.id} className="assertion-row">
                                  <span className="reqly-pill badge-neutral">
                                    {a.provenance}
                                  </span>
                                  {evalRes && (
                                    <span
                                      className={`reqly-pill ${
                                        ASSERTION_BADGE[evalRes.outcome]
                                      }`}
                                    >
                                      {evalRes.outcome}
                                    </span>
                                  )}
                                  <span>{a.description}</span>
                                  {evalRes && (
                                    <span className="field-hint">
                                      — {evalRes.message}
                                    </span>
                                  )}
                                </li>
                              );
                            })}
                          </ul>
                        </div>

                        {res?.skipReason && (
                          <div className="notice-box">
                            <strong>Skip Reason ({res.skipCode}):</strong>{" "}
                            {res.skipReason}
                          </div>
                        )}
                        {res?.transportErrorCode && (
                          <div className="global-error-banner">
                            <span>
                              Transport error: <span className="mono">{res.transportErrorCode}</span>
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {totalPages > 1 && (
              <div className="pagination-bar">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </button>
                <span className="field-hint mono">
                  Page {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  Next
                </button>
              </div>
            )}
          </>
        )}
      </section>

      <section className="dashboard-pane">
        <div className="pane-header-row">
          <h3 className="section-heading">
            Local Automated Test History ({runHistory.length})
          </h3>
          {runHistory.length > 0 && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={isJobRunning}
              onClick={() => postToHost({ type: "clearTestHistory" })}
            >
              Clear Test History
            </button>
          )}
        </div>

        {runHistory.length === 0 ? (
          <p className="field-hint">
            No persisted test runs for {state.baseUrl} yet.
          </p>
        ) : (
          <div className="history-list">
            {runHistory.map((run) => {
              const isSelected = state.selectedHistoricalTestRunId === run.runId;
              return (
                <button
                  key={run.runId}
                  type="button"
                  className={`history-row ${isSelected ? "history-row-active" : ""}`}
                  onClick={() =>
                    postToHost({
                      type: "selectHistoricalRun",
                      payload: { kind: "test", runId: run.runId },
                    })
                  }
                >
                  <div className="history-row-top">
                    <span className="reqly-pill badge-neutral mono">{run.status}</span>
                    <span className="reqly-pill badge-neutral">{run.scope}</span>
                    <span className="mono">{run.targetOrigin}</span>
                    <span className="field-hint">
                      {run.counts.passed} passed · {run.counts.failed} failed ·{" "}
                      {run.counts.skipped} skipped
                    </span>
                  </div>
                  <div className="history-row-meta mono">
                    <span>{new Date(run.completedAt).toLocaleString()}</span>
                    <span>{run.durationMs} ms</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
