import React, { useState } from "react";
import {
  DiscoveredEndpoint,
  RequestConfiguration,
  RequestHistoryEntry,
} from "../../src/types/api";
import { DashboardSectionId, ExtensionViewState } from "../../src/types/messages";
import { AiDashboard } from "./AiDashboard";
import { RequestBuilder } from "./RequestBuilder";
import { DashboardTabId, RequestTabs } from "./RequestTabs";
import { ResponseViewer } from "./ResponseViewer";
import { SecurityDashboard } from "./SecurityDashboard";
import { TestsDashboard } from "./TestsDashboard";
import { createClientRequestId, postToHost } from "./vscodeBridge";

interface DashboardViewProps {
  version: string;
  iconUri: string;
  state: ExtensionViewState;
  lastGlobalError?: string;
  onDismissError?: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  version,
  iconUri,
  state,
  lastGlobalError,
  onDismissError,
}) => {
  const [activeTab, setActiveTab] = useState<DashboardTabId>("params");

  const selectedEndpoint: DiscoveredEndpoint | undefined = state.endpoints.find(
    (e) => e.id === state.selectedEndpointId
  );

  const isSending = Boolean(state.activeRequestId);
  const isBackgroundJobRunning = Boolean(state.activeJob);
  const activeSection: DashboardSectionId =
    state.activeSection ?? "request-builder";

  // Only show lastResponse if it belongs to the currently active endpoint context (or manual request)
  const isResponseForCurrentContext =
    state.lastResponse !== undefined &&
    (state.lastResponseEndpointId === undefined ||
      state.lastResponseEndpointId === state.selectedEndpointId);

  const manualAnalysisCandidate =
    state.latestManualAnalysisCandidate &&
    (state.latestManualAnalysisCandidate.endpointId === undefined ||
      state.latestManualAnalysisCandidate.endpointId === state.selectedEndpointId)
      ? state.latestManualAnalysisCandidate
      : undefined;

  const handleConfigChange = (nextConfig: RequestConfiguration) => {
    postToHost({
      type: "updateRequestConfig",
      payload: { config: nextConfig },
    });
  };

  const handleSend = () => {
    if (isSending || isBackgroundJobRunning) return;
    const requestId = createClientRequestId();
    postToHost({
      type: "executeRequest",
      payload: { requestId, config: state.requestConfig },
    });
  };

  const handleCancel = () => {
    if (!state.activeRequestId) return;
    postToHost({
      type: "cancelRequest",
      payload: { requestId: state.activeRequestId },
    });
  };

  const handleRestoreHistoryEntry = (entry: RequestHistoryEntry) => {
    onDismissError?.();
    if (entry.endpointId) {
      const stillExists = state.endpoints.some((e) => e.id === entry.endpointId);
      if (stillExists) {
        postToHost({
          type: "selectEndpoint",
          payload: { endpointId: entry.endpointId },
        });
        setActiveTab("params");
        return;
      }
    }

    // Restore safe template path & method only; never restore secrets, query values, or raw bodies
    let safePath = "/api/health";
    try {
      const parsedPath = new URL(entry.url).pathname || "/";
      safePath = parsedPath === "/[Manual request]" ? "/api/health" : parsedPath;
    } catch {
      safePath =
        entry.url.startsWith("/") && entry.url !== "/[Manual request]"
          ? entry.url
          : "/api/health";
    }

    handleConfigChange({
      ...state.requestConfig,
      endpointId: undefined,
      method: entry.method,
      path: safePath,
      pathParams: {},
      queryParams: [],
      headers: [],
      body: "",
      bodyContentType: "none",
      auth: { type: "none" },
    });
    setActiveTab("params");
  };

  return (
    <div className="dashboard-shell">
      <header className="dashboard-header">
        <div className="dashboard-brand">
          {iconUri && (
            <span className="reqly-logo-frame reqly-logo-frame-md" aria-hidden="true">
              <img
                src={iconUri}
                alt=""
                className="reqly-logo-md"
                width={22}
                height={22}
              />
            </span>
          )}
          <div>
            <h1 className="dashboard-title">Reqly Studio</h1>
            <p className="dashboard-subtitle">
              Local API Workspace · <span className="mono">{state.baseUrl}</span>
            </p>
          </div>
        </div>

        <div className="dashboard-header-meta">
          <span
            className={`reqly-pill ${
              state.workspaceTrusted ? "badge-ok" : "badge-warn"
            }`}
          >
            {state.workspaceTrusted ? "Trusted Workspace" : "Restricted Mode"}
          </span>
          <span className="reqly-pill badge-neutral mono">v{version}</span>
        </div>
      </header>

      {lastGlobalError && (
        <div className="global-error-banner" role="alert">
          <span>{lastGlobalError}</span>
          {onDismissError && (
            <button
              type="button"
              className="btn-icon"
              onClick={onDismissError}
              aria-label="Dismiss error"
            >
              ×
            </button>
          )}
        </div>
      )}

      {state.activeJob && (
        <div
          className="notice-box phase3f-job-banner"
          role="status"
          aria-live="polite"
        >
          <span>{state.activeJob.label}</span>
          {(state.activeJob.kind === "automated-tests" ||
            state.activeJob.kind === "security-scan") && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={state.activeJob.status === "cancelling"}
              onClick={() =>
                postToHost({
                  type:
                    state.activeJob?.kind === "automated-tests"
                      ? "cancelTestRun"
                      : "cancelSecurityScan",
                })
              }
            >
              {state.activeJob.status === "cancelling" ? "Cancelling..." : "Cancel"}
            </button>
          )}
        </div>
      )}

      <nav
        className="dashboard-section-tabs subtabs-bar"
        role="tablist"
        aria-label="Dashboard Sections"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeSection === "request-builder"}
          className={`subtab-btn ${
            activeSection === "request-builder" ? "subtab-active" : ""
          }`}
          onClick={() =>
            postToHost({
              type: "setDashboardSection",
              payload: { section: "request-builder" },
            })
          }
        >
          Request Builder
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeSection === "automated-tests"}
          className={`subtab-btn ${
            activeSection === "automated-tests" ? "subtab-active" : ""
          }`}
          onClick={() =>
            postToHost({
              type: "setDashboardSection",
              payload: { section: "automated-tests" },
            })
          }
        >
          Automated Tests
          {state.generatedTests && state.generatedTests.length > 0
            ? ` (${state.generatedTests.length})`
            : ""}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeSection === "security"}
          className={`subtab-btn ${
            activeSection === "security" ? "subtab-active" : ""
          }`}
          onClick={() =>
            postToHost({
              type: "setDashboardSection",
              payload: { section: "security" },
            })
          }
        >
          Security
          {state.securityScore?.score !== null &&
          state.securityScore?.score !== undefined
            ? ` (${state.securityScore.score}/100)`
            : ""}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeSection === "ai-analysis"}
          className={`subtab-btn ${
            activeSection === "ai-analysis" ? "subtab-active" : ""
          }`}
          onClick={() =>
            postToHost({
              type: "setDashboardSection",
              payload: { section: "ai-analysis" },
            })
          }
        >
          AI Analysis
          {state.aiState?.activeJob &&
          state.aiState.activeJob.stage !== "completed" &&
          state.aiState.activeJob.stage !== "cancelled" &&
          state.aiState.activeJob.stage !== "error"
            ? " (Active)"
            : ""}
        </button>
      </nav>

      {activeSection === "request-builder" && (
        <>
          <RequestBuilder
            config={state.requestConfig}
            selectedEndpoint={selectedEndpoint}
            workspaceTrusted={state.workspaceTrusted}
            isSending={isSending || isBackgroundJobRunning}
            onChange={handleConfigChange}
            onSend={handleSend}
            onCancel={handleCancel}
          />

          <div className="dashboard-split">
            <div className="dashboard-pane">
              <RequestTabs
                activeTab={activeTab}
                onSelectTab={setActiveTab}
                config={state.requestConfig}
                selectedEndpoint={selectedEndpoint}
                baseUrl={state.baseUrl}
                workspaceTrusted={state.workspaceTrusted}
                authSecretStatuses={state.authSecretStatuses}
                history={state.history}
                onChangeConfig={handleConfigChange}
                onRestoreHistoryEntry={handleRestoreHistoryEntry}
              />
            </div>

            <div className="dashboard-pane">
              <ResponseViewer
                response={isResponseForCurrentContext ? state.lastResponse : undefined}
                error={state.lastRequestError}
                isSending={isSending}
                workspaceTrusted={state.workspaceTrusted}
                manualAnalysisCandidate={manualAnalysisCandidate}
              />
            </div>
          </div>
        </>
      )}

      {activeSection === "automated-tests" && (
        <TestsDashboard state={state} selectedEndpoint={selectedEndpoint} />
      )}

      {activeSection === "security" && (
        <SecurityDashboard state={state} selectedEndpoint={selectedEndpoint} />
      )}

      {activeSection === "ai-analysis" && <AiDashboard state={state} />}
    </div>
  );
};
