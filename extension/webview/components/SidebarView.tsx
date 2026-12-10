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
            <img
              src={iconUri}
              alt="Reqly logo"
              className="reqly-logo-sm"
              width={20}
              height={20}
            />
          )}
          <div className="sidebar-brand-text">
            <span className="sidebar-title">Reqly</span>
            <span className="sidebar-version mono">v{version}</span>
          </div>
        </div>

        <button
          type="button"
          className="btn-secondary btn-xs"
          onClick={() => postToHost({ type: "openDashboardPanel" })}
          title="Open Reqly 2.0 Dashboard tab"
        >
          Dashboard
        </button>
      </header>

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
