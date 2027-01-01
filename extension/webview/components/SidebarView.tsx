import React from "react";
import { ExtensionViewState } from "../../src/types/messages";
import { DiscoveryStatus } from "./DiscoveryStatus";
import { EndpointList } from "./EndpointList";
import { EnvironmentSelector } from "./EnvironmentSelector";
import { postToHost } from "./vscodeBridge";

interface SidebarViewProps {
  version: string;
  iconUri: string;
  state: ExtensionViewState;
  progressDiscoveredCount?: number;
  lastError?: string;
  onClearError?: () => void;
}

export const SidebarView: React.FC<SidebarViewProps> = ({
  version,
  iconUri,
  state,
  progressDiscoveredCount,
  lastError,
  onClearError,
}) => {
  return (
    <div className="sidebar-shell">
      <header className="sidebar-header">
        <div className="sidebar-brand">
          {iconUri && (
            <span className="reqly-logo-frame reqly-logo-frame-sm" aria-hidden="true">
              <img
                src={iconUri}
                alt=""
                className="reqly-logo-sm"
                width={18}
                height={18}
              />
            </span>
          )}
          <div className="sidebar-brand-text">
            <span className="sidebar-title">Reqly Studio</span>
            <span className="sidebar-version mono">v{version}</span>
          </div>
        </div>

        <button
          type="button"
          className="btn-secondary btn-xs"
          onClick={() => postToHost({ type: "openDashboardPanel" })}
          title="Open Reqly Studio Dashboard tab"
        >
          Dashboard
        </button>
      </header>

      <nav className="sidebar-quick-nav" aria-label="Workspace Views">
        <button
          type="button"
          className={`btn-secondary btn-xs ${
            (state.activeSection ?? "request-builder") === "request-builder"
              ? "nav-active"
              : ""
          }`}
          aria-current={
            (state.activeSection ?? "request-builder") === "request-builder"
              ? "page"
              : undefined
          }
          onClick={() => postToHost({ type: "openDashboardPanel" })}
          title="Open Request Builder"
        >
          Builder
        </button>
        <button
          type="button"
          className={`btn-secondary btn-xs ${
            state.activeSection === "automated-tests" ? "nav-active" : ""
          }`}
          aria-current={
            state.activeSection === "automated-tests" ? "page" : undefined
          }
          onClick={() => postToHost({ type: "openTestsView" })}
          title="Open Automated Tests"
        >
          Tests
          {state.generatedTests && state.generatedTests.length > 0
            ? ` (${state.generatedTests.length})`
            : ""}
        </button>
        <button
          type="button"
          className={`btn-secondary btn-xs ${
            state.activeSection === "security" ? "nav-active" : ""
          }`}
          aria-current={state.activeSection === "security" ? "page" : undefined}
          onClick={() => postToHost({ type: "openSecurityView" })}
          title="Open Security Dashboard"
        >
          Security
          {state.securityScore?.score !== null && state.securityScore?.score !== undefined
            ? ` (${state.securityScore.score})`
            : ""}
        </button>
        <button
          type="button"
          className={`btn-secondary btn-xs ${
            state.activeSection === "ai-analysis" ? "nav-active" : ""
          }`}
          aria-current={state.activeSection === "ai-analysis" ? "page" : undefined}
          onClick={() => postToHost({ type: "openAiAnalysisView" })}
          title="Open AI Failure Analysis"
        >
          AI
        </button>
      </nav>

      <DiscoveryStatus
        workspaceTrusted={state.workspaceTrusted}
        hasWorkspace={state.hasWorkspace}
        scanStatus={state.scanStatus}
        scannedFiles={state.scannedFiles}
        endpointCount={state.endpoints.length}
        diagnostics={state.diagnostics}
        progressDiscoveredCount={progressDiscoveredCount}
        lastError={lastError}
      />

      <EnvironmentSelector baseUrl={state.baseUrl} />

      <EndpointList
        endpoints={state.endpoints}
        selectedEndpointId={state.selectedEndpointId}
        onSelectEndpoint={(endpointId) => {
          onClearError?.();
          postToHost({ type: "selectEndpoint", payload: { endpointId } });
        }}
      />
    </div>
  );
};
