import React, { useMemo, useState } from "react";
import { DiscoveredEndpoint } from "../../src/types/api";
import { ExtensionViewState } from "../../src/types/messages";
import {
  PersistedSecurityCheckRecord,
  PersistedSecurityScanRecord,
  SecurityCategoryCoverage,
  SecurityCheckCategory,
  SecurityConfidence,
  SecurityFinding,
  SecurityScoreSummary,
  SecuritySeverity,
} from "../../src/types/security";
import { getMethodColorClass, postToHost } from "./vscodeBridge";

interface SecurityDashboardProps {
  state: ExtensionViewState;
  selectedEndpoint?: DiscoveredEndpoint;
}

const PAGE_SIZE = 25;

const SEVERITY_BADGE: Record<SecuritySeverity, string> = {
  critical: "badge-fail",
  high: "badge-fail",
  medium: "badge-warn",
  low: "badge-neutral",
  informational: "badge-neutral",
};

const CONFIDENCE_BADGE: Record<SecurityConfidence, string> = {
  confirmed: "badge-ok",
  suspected: "badge-warn",
  informational: "badge-neutral",
};

const SCAN_CATEGORIES: Array<{ id: SecurityCheckCategory; label: string }> = [
  { id: "authentication", label: "Authentication" },
  { id: "input-validation", label: "Input Validation" },
  { id: "error-disclosure", label: "Error Disclosure" },
  { id: "security-headers", label: "Headers & CORS" },
  { id: "tls-transport", label: "TLS / Transport" },
];

const CHECK_OUTCOME_BADGE: Record<string, string> = {
  passed: "badge-ok",
  finding: "badge-warn",
  inconclusive: "badge-warn",
  cancelled: "badge-warn",
  error: "badge-fail",
  untested: "badge-neutral",
  skipped: "badge-neutral",
  "not-applicable": "badge-neutral",
};

export const SecurityDashboard: React.FC<SecurityDashboardProps> = ({
  state,
  selectedEndpoint,
}) => {
  const latestScan = state.latestSecurityScan;
  const scoreSummary: SecurityScoreSummary | undefined =
    latestScan?.scoreSummary ?? state.securityScore;
  const scanHistory: PersistedSecurityScanRecord[] =
    state.securityScanHistory ?? [];
  const activeJob = state.activeJob;
  const isJobRunning = Boolean(activeJob);
  const isSecurityScanActive = activeJob?.kind === "security-scan";

  const [allowMutating, setAllowMutating] = useState(false);
  const [selectedCategories, setSelectedCategories] = useState<
    SecurityCheckCategory[]
  >([
    "authentication",
    "input-validation",
    "error-disclosure",
    "security-headers",
    "tls-transport",
  ]);
  const [detailTab, setDetailTab] = useState<
    "findings" | "deductions" | "checks" | "history"
  >("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [confidenceFilter, setConfidenceFilter] = useState<string>("all");
  const [checkOutcomeFilter, setCheckOutcomeFilter] = useState<string>("all");
  const [page, setPage] = useState(1);

  const toggleCategory = (cat: SecurityCheckCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const filteredFindings = useMemo(() => {
    const list = latestScan?.findings ?? [];
    return list.filter((f: SecurityFinding) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (confidenceFilter !== "all" && f.confidence !== confidenceFilter) {
        return false;
      }
      return true;
    });
  }, [latestScan?.findings, severityFilter, confidenceFilter]);

  const filteredChecks = useMemo(() => {
    const list = latestScan?.results ?? [];
    return list.filter((c: PersistedSecurityCheckRecord) => {
      if (checkOutcomeFilter !== "all" && c.outcome !== checkOutcomeFilter) {
        return false;
      }
      return true;
    });
  }, [latestScan?.results, checkOutcomeFilter]);

  const currentAuthPolicy: "auto" | "required" | "public" = selectedEndpoint
    ? state.endpointAuthPolicies?.[selectedEndpoint.id] ?? "auto"
    : "auto";
  const isSelectedSensitive = selectedEndpoint
    ? (state.sensitiveEndpointIds ?? []).includes(selectedEndpoint.id)
    : false;

  const activeList = detailTab === "findings" ? filteredFindings : filteredChecks;
  const totalPages = Math.max(1, Math.ceil(activeList.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  const coverageCategories: SecurityCategoryCoverage[] = scoreSummary
    ? Object.values(scoreSummary.coverage.byCategory)
    : [];

  return (
    <div className="phase3f-stack">
      <section className="dashboard-pane">
        <div className="pane-header-row">
          <div>
            <h2 className="section-heading">Local API Security Analysis</h2>
            <p className="field-hint">
              Non-destructive deterministic security checks over loopback targets. Observed local
              scores are explainable heuristics and are not CVSS or security certifications.
            </p>
          </div>
          <div className="inline-actions-wrap">
            {selectedEndpoint && (
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={
                  !state.workspaceTrusted ||
                  isJobRunning ||
                  selectedCategories.length === 0
                }
                onClick={() =>
                  postToHost({
                    type: "runSecurityScan",
                    payload: {
                      scope: "endpoint",
                      endpointId: selectedEndpoint.id,
                      categories: selectedCategories,
                      allowMutatingMethods: allowMutating,
                      configuredAuth:
                        state.requestConfig.auth.type !== "none"
                          ? state.requestConfig.auth
                          : undefined,
                    },
                  })
                }
              >
                Scan Selected Endpoint
              </button>
            )}
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={
                !state.workspaceTrusted ||
                isJobRunning ||
                state.endpoints.length === 0 ||
                selectedCategories.length === 0
              }
              onClick={() =>
                postToHost({
                  type: "runSecurityScan",
                  payload: {
                    scope: "workspace",
                    categories: selectedCategories,
                    allowMutatingMethods: allowMutating,
                    configuredAuth:
                      state.requestConfig.auth.type !== "none"
                        ? state.requestConfig.auth
                        : undefined,
                  },
                })
              }
            >
              Scan Workspace APIs
            </button>
            {isSecurityScanActive && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => postToHost({ type: "cancelSecurityScan" })}
              >
                Cancel Scan
              </button>
            )}
          </div>
        </div>

        <div className="phase3f-options-bar">
          {SCAN_CATEGORIES.map((cat) => (
            <label key={cat.id} className="checkbox-inline">
              <input
                type="checkbox"
                className="reqly-checkbox"
                checked={selectedCategories.includes(cat.id)}
                disabled={isJobRunning}
                onChange={() => toggleCategory(cat.id)}
              />
              <span>{cat.label}</span>
            </label>
          ))}
          <span
            className="reqly-pill badge-neutral"
            title="Dual-identity cross-user access control probes are deferred until distinct test identities and resource ownership policies are configured."
          >
            Authorization (Dual-Identity): Untested / Deferred
          </span>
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
            <span>Include mutating probes (requires per-request confirmation)</span>
          </label>
        </div>

        {!state.workspaceTrusted && (
          <div className="notice-box" role="status">
            <strong>Restricted Mode:</strong> Security scans cannot execute network requests in an
            untrusted workspace.
          </div>
        )}

        {selectedEndpoint && (
          <div className="phase3f-policy-box">
            <div className="inline-actions-wrap">
              <span className="field-label">Selected Endpoint Security Context:</span>
              <span className="mono">
                {selectedEndpoint.method} {selectedEndpoint.path}
              </span>
            </div>
            <div className="inline-actions-wrap">
              <label className="inline-number-field">
                <span>Auth Expectation:</span>
                <select
                  className="reqly-select"
                  value={currentAuthPolicy}
                  disabled={isJobRunning}
                  onChange={(e) =>
                    postToHost({
                      type: "setEndpointSecurityPolicy",
                      payload: {
                        endpointId: selectedEndpoint.id,
                        authPolicy: e.target.value as "auto" | "required" | "public",
                        sensitive: isSelectedSensitive,
                      },
                    })
                  }
                >
                  <option value="auto">Auto (Contract / Unknown)</option>
                  <option value="required">Require Auth</option>
                  <option value="public">Explicitly Public</option>
                </select>
              </label>
              <label className="checkbox-inline">
                <input
                  type="checkbox"
                  className="reqly-checkbox"
                  checked={isSelectedSensitive}
                  disabled={isJobRunning}
                  onChange={(e) =>
                    postToHost({
                      type: "setEndpointSecurityPolicy",
                      payload: {
                        endpointId: selectedEndpoint.id,
                        authPolicy: currentAuthPolicy,
                        sensitive: e.target.checked,
                      },
                    })
                  }
                />
                <span>Sensitive endpoint (Cache-Control check)</span>
              </label>
            </div>
          </div>
        )}
      </section>

      <section className="dashboard-pane">
        <div className="pane-header-row">
          <div>
            <h3 className="section-heading">Observed Local Security Posture</h3>
            <p className="field-hint">
              {scoreSummary
                ? `Policy v${scoreSummary.policyVersion} · Target ${scoreSummary.targetOrigin ?? state.baseUrl}`
                : `No completed scan for ${state.baseUrl}`}
            </p>
          </div>
          <div className="inline-actions-wrap">
            {latestScan?.isHistorical && (
              <span className="reqly-pill badge-warn">Historical Scan</span>
            )}
            {latestScan?.stale && (
              <span className="reqly-pill badge-warn">
                Stale (Endpoints or auth policy changed)
              </span>
            )}
            {latestScan && (
              <span className="reqly-pill badge-neutral mono">
                {latestScan.status} · {latestScan.httpRequestsUsed}/
                {latestScan.httpRequestBudget} requests
              </span>
            )}
          </div>
        </div>

        <div className="security-score-banner">
          <div className="security-score-value">
            {scoreSummary && scoreSummary.score !== null ? (
              <>
                <span className="score-number mono">{scoreSummary.score}</span>
                <span className="score-denom mono">/ 100</span>
              </>
            ) : (
              <span className="score-withheld">Withheld</span>
            )}
            <span
              className={`reqly-pill ${
                scoreSummary && scoreSummary.score !== null
                  ? "badge-info"
                  : "badge-warn"
              }`}
            >
              {scoreSummary?.scoreLabel ?? "Unscanned"}
            </span>
          </div>

          <div className="security-score-meta">
            <div>
              <strong>Observed local score only</strong> — reflects automated checks run against{" "}
              <span className="mono">{state.baseUrl}</span>; never a production security
              certification.
            </div>
            {scoreSummary && scoreSummary.withholdingReasons.length > 0 && (
              <div className="field-hint">
                <strong>Score Withheld / Partial Reasons:</strong>{" "}
                <span className="mono">
                  {scoreSummary.withholdingReasons.join(", ")}
                </span>
              </div>
            )}
            {scoreSummary && (
              <div className="phase3f-metrics-strip">
                <span className="reqly-pill badge-neutral">
                  Unique Findings: {scoreSummary.uniqueFindingCount}
                </span>
                <span className="reqly-pill badge-neutral">
                  Points Deducted: {scoreSummary.totalPointsDeducted}
                </span>
                <span className="reqly-pill badge-neutral">
                  Conclusive Coverage:{" "}
                  {scoreSummary.coverage.conclusiveCoveragePercent !== null
                    ? `${scoreSummary.coverage.conclusiveCoveragePercent}%`
                    : "Unknown"}
                </span>
                <span className="reqly-pill badge-neutral">
                  Attempted Coverage:{" "}
                  {scoreSummary.coverage.attemptedCoveragePercent !== null
                    ? `${scoreSummary.coverage.attemptedCoveragePercent}%`
                    : "Unknown"}
                </span>
              </div>
            )}
          </div>
        </div>

        {coverageCategories.length > 0 && (
          <div className="coverage-grid">
            {coverageCategories.map((cat) => (
              <div key={cat.category} className="coverage-card">
                <div className="coverage-card-top">
                  <span className="coverage-name">{cat.category}</span>
                  <span className="mono coverage-pct">
                    {cat.category === "authorization"
                      ? "Untested"
                      : cat.conclusiveCoveragePercent !== null
                      ? `${cat.conclusiveCoveragePercent}%`
                      : "N/A"}
                  </span>
                </div>
                <div className="coverage-bar-track" aria-hidden="true">
                  <div
                    className="coverage-bar-fill"
                    style={{
                      width: `${
                        cat.conclusiveCoveragePercent !== null
                          ? Math.min(100, Math.max(0, cat.conclusiveCoveragePercent))
                          : 0
                      }%`,
                    }}
                  />
                </div>
                <div className="field-hint mono">
                  {cat.conclusiveChecks}/{cat.applicableChecks} conclusive
                  {cat.omittedDueToLimits > 0
                    ? ` · ${cat.omittedDueToLimits} omitted`
                    : ""}
                </div>
              </div>
            ))}
          </div>
        )}

        {latestScan && (
          <>
            <div className="phase3f-metrics-strip" aria-label="Security scan planning and scope counts">
              <span className="reqly-pill badge-neutral">
                Candidates: {latestScan.counts.candidateChecks}
              </span>
              <span className="reqly-pill badge-neutral">
                Planned: {latestScan.counts.planned}
              </span>
              {latestScan.counts.omittedDueToLimits > 0 && (
                <span className="reqly-pill badge-warn">
                  Omitted (Limits): {latestScan.counts.omittedDueToLimits}
                </span>
              )}
              <span className="reqly-pill badge-neutral">
                Applicable: {latestScan.counts.applicable}
              </span>
              <span className="reqly-pill badge-neutral">
                Executed: {latestScan.counts.executed}
              </span>
              <span className="reqly-pill badge-neutral">
                Conclusive: {latestScan.counts.conclusive}
              </span>
            </div>
            <div className="phase3f-metrics-strip" aria-label="Security check terminal outcomes">
              <span className="reqly-pill badge-ok">
                Passed: {latestScan.counts.passed}
              </span>
              <span className="reqly-pill badge-warn">
                Checks w/ Findings: {latestScan.counts.checksWithFindings}
              </span>
              <span className="reqly-pill badge-warn">
                Inconclusive: {latestScan.counts.inconclusive}
              </span>
              <span className="reqly-pill badge-neutral">
                Untested: {latestScan.counts.untested}
              </span>
              <span className="reqly-pill badge-neutral">
                Skipped: {latestScan.counts.skipped}
              </span>
              <span className="reqly-pill badge-warn">
                Cancelled: {latestScan.counts.cancelled}
              </span>
              <span className="reqly-pill badge-neutral">
                Not Applicable: {latestScan.counts.notApplicable}
              </span>
              <span className="reqly-pill badge-fail">
                Errors: {latestScan.counts.errors}
              </span>
            </div>
          </>
        )}
      </section>

      <section className="dashboard-pane">
        <div className="subtabs-bar" role="tablist" aria-label="Security details tabs">
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "findings"}
            className={`subtab-btn ${detailTab === "findings" ? "subtab-active" : ""}`}
            onClick={() => {
              setDetailTab("findings");
              setPage(1);
            }}
          >
            Findings ({latestScan?.findings.length ?? 0})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "deductions"}
            className={`subtab-btn ${detailTab === "deductions" ? "subtab-active" : ""}`}
            onClick={() => setDetailTab("deductions")}
          >
            Score Deductions ({scoreSummary?.deductions.length ?? 0})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "checks"}
            className={`subtab-btn ${detailTab === "checks" ? "subtab-active" : ""}`}
            onClick={() => {
              setDetailTab("checks");
              setPage(1);
            }}
          >
            Check Results ({latestScan?.results.length ?? 0})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={detailTab === "history"}
            className={`subtab-btn ${detailTab === "history" ? "subtab-active" : ""}`}
            onClick={() => setDetailTab("history")}
          >
            Scan History ({scanHistory.length})
          </button>
        </div>

        {detailTab === "findings" && (
          <>
            <div className="phase3f-filter-bar">
              <select
                className="reqly-select"
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter findings by severity"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>
              <select
                className="reqly-select"
                value={confidenceFilter}
                onChange={(e) => {
                  setConfidenceFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter findings by confidence"
              >
                <option value="all">All Confidence Levels</option>
                <option value="confirmed">Confirmed Observation</option>
                <option value="suspected">Suspected</option>
                <option value="informational">Informational</option>
              </select>
              {latestScan?.findingsTruncated && (
                <span className="reqly-pill badge-warn">
                  Persisted finding list truncated at retention limit
                </span>
              )}
            </div>

            {filteredFindings.length === 0 ? (
              <div className="empty-state">
                <p>No findings matching current filters.</p>
              </div>
            ) : (
              <div className="phase3f-list">
                {filteredFindings
                  .slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)
                  .map((finding) => (
                    <div key={finding.findingId} className="phase3f-card">
                      <div className="phase3f-card-row">
                        <div className="inline-actions-wrap">
                          <span
                            className={`reqly-pill ${SEVERITY_BADGE[finding.severity]}`}
                          >
                            {finding.severity}
                          </span>
                          <span
                            className={`reqly-pill ${CONFIDENCE_BADGE[finding.confidence]}`}
                          >
                            {finding.confidence}
                          </span>
                          <span className={`method-badge ${getMethodColorClass(finding.method)}`}>
                            {finding.method}
                          </span>
                          <span className="mono">{finding.endpointPath}</span>
                        </div>
                        <div className="inline-actions-wrap">
                          <span className="reqly-pill badge-neutral mono">
                            {finding.evidenceCode}
                            {finding.httpStatus !== null
                              ? ` · HTTP ${finding.httpStatus}`
                              : ""}
                          </span>
                          {latestScan && (
                            <button
                              type="button"
                              className="btn-secondary btn-xs"
                              disabled={!state.workspaceTrusted}
                              onClick={() =>
                                postToHost({
                                  type: "prepareAiAnalysis",
                                  payload: {
                                    targetKind: "security-finding",
                                    targetId: finding.findingId,
                                    scanId: latestScan.scanId,
                                  },
                                })
                              }
                            >
                              Explain Finding
                            </button>
                          )}
                        </div>
                      </div>
                      <p className="finding-text">{finding.explanation}</p>
                      <p className="field-hint">
                        <strong>Recommendation:</strong> {finding.recommendation}
                      </p>
                      <p className="field-hint">
                        <strong>Local Context:</strong> {finding.localDevContext}
                      </p>
                    </div>
                  ))}
              </div>
            )}
          </>
        )}

        {detailTab === "deductions" && (
          <>
            {!scoreSummary || scoreSummary.deductions.length === 0 ? (
              <div className="empty-state">
                <p>No score deductions recorded for the current scan.</p>
              </div>
            ) : (
              <div className="kv-table-wrapper">
                <table className="reqly-table reqly-table-structured">
                  <thead>
                    <tr>
                      <th className="col-deduction-class">Classification</th>
                      <th className="col-category">Severity / Confidence</th>
                      <th className="col-deduction-points">Points</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scoreSummary.deductions.map((d) => (
                      <tr key={d.findingId}>
                        <td className="mono col-deduction-class">{d.classification}</td>
                        <td className="col-category">
                          {d.severity} / {d.confidence}
                        </td>
                        <td className="mono col-deduction-points">
                          {d.pointsDeducted > 0 ? `-${d.pointsDeducted}` : "0"}
                        </td>
                        <td>{d.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {detailTab === "checks" && (
          <>
            <div className="phase3f-filter-bar">
              <select
                className="reqly-select"
                value={checkOutcomeFilter}
                onChange={(e) => {
                  setCheckOutcomeFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter check outcomes"
              >
                <option value="all">All Outcomes</option>
                <option value="finding">Finding</option>
                <option value="passed">Passed</option>
                <option value="inconclusive">Inconclusive</option>
                <option value="untested">Untested</option>
                <option value="skipped">Skipped</option>
                <option value="not-applicable">Not Applicable</option>
                <option value="error">Error</option>
              </select>
            </div>
            {filteredChecks.length === 0 ? (
              <div className="empty-state">
                <p>No security check results available.</p>
              </div>
            ) : (
              <div className="kv-table-wrapper">
                <table className="reqly-table reqly-table-structured">
                  <thead>
                    <tr>
                      <th className="col-check-endpoint">Check / Endpoint</th>
                      <th className="col-category">Category</th>
                      <th className="col-outcome">Outcome</th>
                      <th className="col-conclusive">Conclusive</th>
                      <th className="col-evidence">HTTP / Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredChecks
                      .slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)
                      .map((check) => (
                        <tr key={check.planId}>
                          <td className="col-check-endpoint">
                            <div className="mono">{check.checkId}</div>
                            <div className="field-hint mono">
                              {check.method} {check.pathTemplate}
                            </div>
                          </td>
                          <td className="col-category">{check.category}</td>
                          <td className="col-outcome">
                            <span
                              className={`reqly-pill ${
                                CHECK_OUTCOME_BADGE[check.outcome] ?? "badge-neutral"
                              }`}
                            >
                              {check.outcome}
                            </span>
                          </td>
                          <td className="col-conclusive">
                            {check.outcome === "not-applicable"
                              ? "N/A"
                              : check.conclusive
                              ? "Yes"
                              : "No"}
                          </td>
                          <td className="mono col-evidence">
                            {check.httpStatus !== null ? `HTTP ${check.httpStatus} · ` : ""}
                            {check.evidenceCodes.join(", ") ||
                              check.transportErrorCode ||
                              "—"}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {detailTab === "history" && (
          <div>
            <div className="pane-header-row">
              <span className="field-hint">
                Target-isolated scan records for{" "}
                <span className="mono">{state.baseUrl}</span>
              </span>
              {scanHistory.length > 0 && (
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={isJobRunning}
                  onClick={() => postToHost({ type: "clearSecurityHistory" })}
                >
                  Clear Security History
                </button>
              )}
            </div>
            {scanHistory.length === 0 ? (
              <div className="empty-state">
                <p>No persisted security scans for this origin yet.</p>
              </div>
            ) : (
              <div className="history-list">
                {scanHistory.map((scan) => {
                  const isSelected =
                    state.selectedHistoricalSecurityScanId === scan.scanId;
                  return (
                    <button
                      key={scan.scanId}
                      type="button"
                      className={`history-row ${isSelected ? "history-row-active" : ""}`}
                      onClick={() =>
                        postToHost({
                          type: "selectHistoricalRun",
                          payload: { kind: "security", runId: scan.scanId },
                        })
                      }
                    >
                      <div className="history-row-top">
                        <span className="reqly-pill badge-neutral mono">
                          {scan.status}
                        </span>
                        <span className="mono">{scan.targetOrigin}</span>
                        <span className="field-hint">
                          {scan.scoreSummary.score !== null
                            ? `Score: ${scan.scoreSummary.score}/100`
                            : `Score: Withheld (${scan.scoreSummary.scoreLabel})`}
                          {" · "}
                          {scan.counts.uniqueFindings} finding(s)
                        </span>
                      </div>
                      <div className="history-row-meta mono">
                        <span>{new Date(scan.completedAt).toLocaleString()}</span>
                        <span>{scan.durationMs} ms</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {(detailTab === "findings" || detailTab === "checks") && totalPages > 1 && (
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

        {latestScan && latestScan.diagnostics.length > 0 && (
          <div className="phase3f-run-summary">
            <strong>Scan Diagnostics</strong>
            <ul className="diagnostic-list">
              {latestScan.diagnostics.map((d, idx) => (
                <li key={`${d.code}-${idx}`} className="diagnostic-line">
                  <span className="mono">{d.code}</span>: {d.message}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>
    </div>
  );
};
