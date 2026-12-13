import React, { useMemo, useState } from "react";
import { HttpResponse, RequestExecutionError } from "../../src/types/api";
import { ManualAnalysisCandidateView } from "../../src/types/messages";
import {
  describeResponseOutcome,
  formatResponseSize,
  postToHost,
} from "./vscodeBridge";

const PREVIEW_CHAR_LIMIT = 150_000;

const SENSITIVE_RESPONSE_HEADERS = new Set([
  "set-cookie",
  "set-cookie2",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

interface ResponseViewerProps {
  response?: HttpResponse;
  error?: RequestExecutionError;
  isSending: boolean;
  workspaceTrusted?: boolean;
  manualAnalysisCandidate?: ManualAnalysisCandidateView;
}

function getStatusBadgeClass(status: number): string {
  if (status >= 200 && status < 300) return "status-2xx";
  if (status >= 300 && status < 400) return "status-3xx";
  if (status >= 400 && status < 500) return "status-4xx";
  return "status-5xx";
}

export const ResponseViewer: React.FC<ResponseViewerProps> = ({
  response,
  error,
  isSending,
  workspaceTrusted = false,
  manualAnalysisCandidate,
}) => {
  const [activeTab, setActiveTab] = useState<"body" | "headers">("body");
  const [viewMode, setViewMode] = useState<"pretty" | "raw">("pretty");
  const [expandLarge, setExpandLarge] = useState(false);
  const [copied, setCopied] = useState(false);

  const displayedText = useMemo(() => {
    if (!response) return "";
    if (viewMode === "pretty" && response.isJson && response.formattedJson) {
      return response.formattedJson;
    }
    return response.bodyText;
  }, [response, viewMode]);

  const isLargeBody = displayedText.length > PREVIEW_CHAR_LIMIT;
  const visibleBodyText =
    isLargeBody && !expandLarge
      ? `${displayedText.slice(0, PREVIEW_CHAR_LIMIT)}\n\n... [Preview truncated at ${PREVIEW_CHAR_LIMIT.toLocaleString()} characters to keep UI responsive]`
      : displayedText;

  const headerEntries = useMemo(
    () => (response ? Object.entries(response.headers) : []),
    [response]
  );

  const handleCopy = async () => {
    if (!displayedText) return;
    try {
      await navigator.clipboard.writeText(displayedText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  if (isSending) {
    return (
      <section className="response-section" aria-label="HTTP response viewer">
        <div className="response-empty">
          Executing local request against approved loopback target...
        </div>
      </section>
    );
  }

  if (error) {
    const errorOutcome = describeResponseOutcome(undefined, error);
    return (
      <section className="response-section" aria-label="HTTP execution error">
        <div className="response-error-card" role="alert">
          <div className="response-error-header">
            <div className="inline-actions-wrap">
              <span className={`reqly-pill ${errorOutcome.badgeClass}`}>
                {errorOutcome.label}
              </span>
              <span className="reqly-pill badge-neutral mono">{error.code}</span>
            </div>
            <div className="inline-actions-wrap">
              {error.latencyMs !== undefined && (
                <span className="mono text-muted">{error.latencyMs} ms</span>
              )}
              {manualAnalysisCandidate && !error.cancelled && (
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={!workspaceTrusted}
                  onClick={() =>
                    postToHost({
                      type: "prepareAiAnalysis",
                      payload: {
                        targetKind: "manual-response",
                        targetId: manualAnalysisCandidate.snapshotId,
                      },
                    })
                  }
                >
                  Analyze Response
                </button>
              )}
            </div>
          </div>
          <p className="response-error-message">{error.message}</p>
        </div>
      </section>
    );
  }

  if (!response) {
    return (
      <section className="response-section" aria-label="HTTP response viewer">
        <div className="response-empty">
          Configure your request and click <strong>Send</strong> to inspect the
          response body, headers, latency, and status code.
        </div>
      </section>
    );
  }

  const outcome = describeResponseOutcome(response);

  return (
    <section className="response-section" aria-label="HTTP response viewer">
      <div className="response-summary-bar">
        <div className="response-metrics">
          <span className={`status-pill ${getStatusBadgeClass(response.status)}`}>
            HTTP {response.status}
            {response.statusText ? ` ${response.statusText}` : ""}
          </span>
          <span className={`reqly-pill ${outcome.badgeClass}`}>
            {outcome.label}
          </span>
          <span className="metric-item mono">{response.latencyMs} ms</span>
          <span
            className="metric-item mono"
            title={`${response.sizeBytes.toLocaleString()} bytes`}
          >
            {formatResponseSize(response.sizeBytes)}
          </span>
          <span className="metric-item mono" title={response.contentType}>
            {response.contentType.split(";")[0]}
          </span>
        </div>

        <div className="response-actions">
          {response.isJson && activeTab === "body" && (
            <div className="body-mode-group" role="group" aria-label="Response view mode">
              <button
                type="button"
                className={`filter-pill ${
                  viewMode === "pretty" ? "filter-pill-active" : ""
                }`}
                onClick={() => setViewMode("pretty")}
              >
                Pretty JSON
              </button>
              <button
                type="button"
                className={`filter-pill ${
                  viewMode === "raw" ? "filter-pill-active" : ""
                }`}
                onClick={() => setViewMode("raw")}
              >
                Raw
              </button>
            </div>
          )}

          {response.bodyText && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              onClick={() => void handleCopy()}
            >
              {copied ? "Copied" : "Copy Body"}
            </button>
          )}
          {response.status >= 400 && manualAnalysisCandidate && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={!workspaceTrusted}
              onClick={() =>
                postToHost({
                  type: "prepareAiAnalysis",
                  payload: {
                    targetKind: "manual-response",
                    targetId: manualAnalysisCandidate.snapshotId,
                  },
                })
              }
            >
              Analyze Response
            </button>
          )}
        </div>
      </div>

      {response.redirected && (
        <div className="inline-notice notice-warn">
          Redirect (HTTP {response.status}) returned directly without automatic
          redirect following
          {response.redirectLocation
            ? ` -> ${response.redirectLocation}`
            : "."}
        </div>
      )}

      {response.status >= 400 && (
        <div className="inline-notice notice-muted">
          Server returned an HTTP {response.status} response (transport completed;
          not a passed API assertion).
        </div>
      )}

      <div className="subtabs-bar" role="tablist" aria-label="Response sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "body"}
          className={`subtab-btn ${activeTab === "body" ? "subtab-active" : ""}`}
          onClick={() => setActiveTab("body")}
        >
          Response Body
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "headers"}
          className={`subtab-btn ${activeTab === "headers" ? "subtab-active" : ""}`}
          onClick={() => setActiveTab("headers")}
        >
          Headers ({headerEntries.length})
        </button>
      </div>

      {activeTab === "body" ? (
        <div className="response-body-container">
          {response.bodyText === "" ? (
            <p className="empty-hint">
              Empty response body (HTTP {response.status}).
            </p>
          ) : (
            <>
              <pre className="response-pre mono">
                <code>{visibleBodyText}</code>
              </pre>
              {isLargeBody && (
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => setExpandLarge((v) => !v)}
                >
                  {expandLarge
                    ? "Collapse Large Response"
                    : `Show Full Response (${displayedText.length.toLocaleString()} chars)`}
                </button>
              )}
            </>
          )}
        </div>
      ) : (
        <div className="response-headers-table" role="region" aria-label="Response headers">
          {headerEntries.length === 0 ? (
            <p className="empty-hint">No response headers returned.</p>
          ) : (
            <table className="reqly-table">
              <thead>
                <tr>
                  <th>Header</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                {headerEntries.map(([key, value]) => {
                  const isSensitive = SENSITIVE_RESPONSE_HEADERS.has(
                    key.toLowerCase()
                  );
                  return (
                    <tr key={key}>
                      <td className="mono">{key}</td>
                      <td className="mono">
                        {isSensitive ? "•••••••• (masked)" : value}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </section>
  );
};
