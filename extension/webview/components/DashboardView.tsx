import React, { useState } from "react";
import {
  DiscoveredEndpoint,
  RequestConfiguration,
  RequestHistoryEntry,
} from "../../src/types/api";
import { ExtensionViewState } from "../../src/types/messages";
import { RequestBuilder } from "./RequestBuilder";
import { DashboardTabId, RequestTabs } from "./RequestTabs";
import { ResponseViewer } from "./ResponseViewer";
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

  // Only show lastResponse if it belongs to the currently active endpoint context (or manual request)
  const isResponseForCurrentContext =
    state.lastResponse !== undefined &&
    (state.lastResponseEndpointId === undefined ||
      state.lastResponseEndpointId === state.selectedEndpointId);

  const handleConfigChange = (nextConfig: RequestConfiguration) => {
    postToHost({
      type: "updateRequestConfig",
      payload: { config: nextConfig },
    });
  };

  const handleSend = () => {
    if (isSending) return;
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
            <img
              src={iconUri}
              alt="Reqly logo"
              className="reqly-logo-md"
              width={24}
              height={24}
            />
          )}
          <div>
            <h1 className="dashboard-title">Reqly 2.0</h1>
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

      <RequestBuilder
        config={state.requestConfig}
        selectedEndpoint={selectedEndpoint}
        workspaceTrusted={state.workspaceTrusted}
        isSending={isSending}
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
          />
        </div>
      </div>
    </div>
  );
};
