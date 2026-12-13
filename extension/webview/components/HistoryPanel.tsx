import React from "react";
import { RequestHistoryEntry } from "../../src/types/api";
import { getMethodColorClass, postToHost } from "./vscodeBridge";

interface HistoryPanelProps {
  history: RequestHistoryEntry[];
  onRestoreSafeTemplate: (entry: RequestHistoryEntry) => void;
}

function formatTimestamp(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export const HistoryPanel: React.FC<HistoryPanelProps> = ({
  history,
  onRestoreSafeTemplate,
}) => {
  return (
    <div className="editor-pane">
      <div className="subsection-header-row">
        <span className="subsection-title">
          Sanitized History ({history.length} / 100)
        </span>
        {history.length > 0 && (
          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => postToHost({ type: "clearHistory" })}
          >
            Clear History
          </button>
        )}
      </div>

      <p className="inline-notice notice-muted">
        Only endpoint templates, status codes, timings, and redaction counts are
        stored. Credentials, bodies, and query values are always omitted.
      </p>

      {history.length === 0 ? (
        <p className="empty-hint">
          No requests recorded yet in this workspace.
        </p>
      ) : (
        <div className="history-list" role="list">
          {history.map((entry) => (
            <button
              key={entry.id}
              type="button"
              role="listitem"
              className="history-row"
              onClick={() => onRestoreSafeTemplate(entry)}
              aria-label={`Restore safe template ${entry.method} ${entry.url}`}
              title={`Restore safe method and endpoint template: ${entry.method} ${entry.url} (never restores secrets or auto-executes)`}
            >
              <div className="history-row-top">
                <span
                  className={`method-badge ${getMethodColorClass(entry.method)}`}
                >
                  {entry.method}
                </span>
                <span className="history-url mono" title={entry.url}>
                  {entry.url}
                </span>
                {entry.status !== null ? (
                  <span
                    className={`status-pill-sm ${
                      entry.status < 400 ? "badge-ok" : "badge-warn"
                    }`}
                  >
                    {entry.status}
                  </span>
                ) : (
                  <span className="status-pill-sm badge-error">
                    {entry.statusText || "ERROR"}
                  </span>
                )}
              </div>
              <div className="history-row-meta mono">
                <span>{formatTimestamp(entry.timestamp)}</span>
                {entry.latencyMs !== null && <span>{entry.latencyMs} ms</span>}
                {entry.sizeBytes !== null && <span>{entry.sizeBytes} B</span>}
                {entry.redactedSummary.hadAuth && <span>auth redacted</span>}
                {entry.error && <span className="text-error">{entry.error}</span>}
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
};
