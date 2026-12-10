import React from "react";
import {
  AuthSecretStatus,
  DiscoveredEndpoint,
  RequestConfiguration,
  RequestHistoryEntry,
} from "../../src/types/api";
import { AuthenticationEditor } from "./AuthenticationEditor";
import { BodyEditor } from "./BodyEditor";
import { HeadersEditor } from "./HeadersEditor";
import { HistoryPanel } from "./HistoryPanel";
import { ParametersEditor } from "./ParametersEditor";

export type DashboardTabId = "params" | "headers" | "body" | "auth" | "history";

interface RequestTabsProps {
  activeTab: DashboardTabId;
  onSelectTab: (tab: DashboardTabId) => void;
  config: RequestConfiguration;
  selectedEndpoint?: DiscoveredEndpoint;
  baseUrl: string;
  workspaceTrusted: boolean;
  authSecretStatuses: AuthSecretStatus[];
  history: RequestHistoryEntry[];
  onChangeConfig: (next: RequestConfiguration) => void;
  onRestoreHistoryEntry: (entry: RequestHistoryEntry) => void;
}

export const RequestTabs: React.FC<RequestTabsProps> = ({
  activeTab,
  onSelectTab,
  config,
  selectedEndpoint,
  baseUrl,
  workspaceTrusted,
  authSecretStatuses,
  history,
  onChangeConfig,
  onRestoreHistoryEntry,
}) => {
  const activeQueryCount = config.queryParams.filter((q) => q.enabled).length;
  const activeHeaderCount = config.headers.filter((h) => h.enabled).length;

  return (
    <div className="request-tabs-container">
      <div className="subtabs-bar" role="tablist" aria-label="Request builder sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "params"}
          className={`subtab-btn ${activeTab === "params" ? "subtab-active" : ""}`}
          onClick={() => onSelectTab("params")}
        >
          Parameters{activeQueryCount > 0 ? ` (${activeQueryCount})` : ""}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "headers"}
          className={`subtab-btn ${activeTab === "headers" ? "subtab-active" : ""}`}
          onClick={() => onSelectTab("headers")}
        >
          Headers{activeHeaderCount > 0 ? ` (${activeHeaderCount})` : ""}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "body"}
          className={`subtab-btn ${activeTab === "body" ? "subtab-active" : ""}`}
          onClick={() => onSelectTab("body")}
        >
          Body{config.bodyContentType !== "none" ? " •" : ""}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "auth"}
          className={`subtab-btn ${activeTab === "auth" ? "subtab-active" : ""}`}
          onClick={() => onSelectTab("auth")}
        >
          Auth{config.auth.type !== "none" ? ` (${config.auth.type})` : ""}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "history"}
          className={`subtab-btn ${activeTab === "history" ? "subtab-active" : ""}`}
          onClick={() => onSelectTab("history")}
        >
          History ({history.length})
        </button>
      </div>

      {activeTab === "params" && (
        <ParametersEditor
          config={config}
          endpoint={selectedEndpoint}
          onChange={onChangeConfig}
        />
      )}

      {activeTab === "headers" && (
        <HeadersEditor config={config} onChange={onChangeConfig} />
      )}

      {activeTab === "body" && (
        <BodyEditor
          config={config}
          endpoint={selectedEndpoint}
          onChange={onChangeConfig}
        />
      )}

      {activeTab === "auth" && (
        <AuthenticationEditor
          config={config}
          baseUrl={baseUrl}
          workspaceTrusted={workspaceTrusted}
          authSecretStatuses={authSecretStatuses}
          onChange={onChangeConfig}
        />
      )}

      {activeTab === "history" && (
        <HistoryPanel
          history={history}
          onRestoreSafeTemplate={onRestoreHistoryEntry}
        />
      )}
    </div>
  );
};
