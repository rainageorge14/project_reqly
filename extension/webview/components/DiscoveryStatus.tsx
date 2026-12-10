import React, { useState } from "react";
import { DiscoveryDiagnostic } from "../../src/types/api";
import { DiscoveryPhaseStatus } from "../../src/types/messages";
import { postToHost } from "./vscodeBridge";

interface DiscoveryStatusProps {
  workspaceTrusted: boolean;
  hasWorkspace: boolean;
  scanStatus: DiscoveryPhaseStatus;
  scannedFiles: number;
  endpointCount: number;
  diagnostics: DiscoveryDiagnostic[];
  progressDiscoveredCount?: number;
  lastError?: string;
}

export const DiscoveryStatus: React.FC<DiscoveryStatusProps> = ({
  workspaceTrusted,
  hasWorkspace,
  scanStatus,
  scannedFiles,
  endpointCount,
  diagnostics,
  progressDiscoveredCount,
  lastError,
}) => {
  const [showDiagnostics, setShowDiagnostics] = useState(false);

  const isScanning = scanStatus === "scanning";
  const hasLimitReached = diagnostics.some((d) => d.code === "SCAN_LIMIT_REACHED");
  const warningCount = diagnostics.filter(
    (d) => d.severity === "warning" || d.severity === "error"
  ).length;

  let statusText = "Not scanned";
  let statusBadgeClass = "badge-neutral";

  if (!workspaceTrusted) {
    statusText = "Restricted Mode";
    statusBadgeClass = "badge-warn";
  } else if (!hasWorkspace && endpointCount === 0) {
    statusText = "No workspace open";
    statusBadgeClass = "badge-neutral";
  } else if (isScanning) {
    statusText = `Scanning (${scannedFiles} files)...`;
    statusBadgeClass = "badge-info";
  } else if (scanStatus === "cancelled") {
    statusText = "Scan cancelled";
    statusBadgeClass = "badge-warn";
  } else if (scanStatus === "failed") {
    statusText = "Discovery failed";
    statusBadgeClass = "badge-error";
  } else if (scanStatus === "completed") {
    if (hasLimitReached) {
      statusText = "Partial (limit reached)";
      statusBadgeClass = "badge-warn";
    } else if (endpointCount === 0) {
      statusText = "0 endpoints found";
      statusBadgeClass = "badge-neutral";
    } else if (warningCount > 0) {
      statusText = `${endpointCount} endpoints · ${warningCount} warning(s)`;
      statusBadgeClass = "badge-warn";
    } else {
      statusText = `${endpointCount} endpoint${endpointCount === 1 ? "" : "s"}`;
      statusBadgeClass = "badge-ok";
    }
  }

  return (
    <section className="sidebar-section" aria-label="Workspace discovery">
      <div className="section-header-row">
        <span className="section-label">Discovery</span>
        <span className={`reqly-pill ${statusBadgeClass}`}>{statusText}</span>
      </div>

      {!workspaceTrusted && (
        <p className="inline-notice notice-warn" role="alert">
          Workspace is in Restricted Mode. Grant Workspace Trust to scan files or
          import specs.
        </p>
      )}

      {workspaceTrusted && !hasWorkspace && (
        <p className="inline-notice notice-muted">
          No workspace folder open. You can still import an OpenAPI file or send
          manual localhost requests.
        </p>
      )}

      {lastError && (
        <p className="inline-notice notice-error" role="alert">
          {lastError}
        </p>
      )}

      <div className="action-row">
        {!isScanning ? (
          <button
            type="button"
            className="btn-primary btn-compact flex-1"
            disabled={!workspaceTrusted || !hasWorkspace}
            onClick={() => postToHost({ type: "scanWorkspace" })}
            aria-label="Scan workspace for OpenAPI specs and Next.js routes"
          >
            Scan Workspace
          </button>
        ) : (
          <button
            type="button"
            className="btn-secondary btn-compact flex-1"
            onClick={() => postToHost({ type: "cancelScan" })}
            aria-label="Cancel workspace scan"
          >
            Cancel Scan
          </button>
        )}

        <button
          type="button"
          className="btn-secondary btn-compact"
          disabled={!workspaceTrusted || isScanning}
          onClick={() => postToHost({ type: "importOpenApi" })}
          aria-label="Import OpenAPI specification file"
        >
          Import OpenAPI
        </button>
      </div>

      {isScanning && (
        <div className="scan-progress-text" aria-live="polite">
          Files inspected: {scannedFiles}
          {progressDiscoveredCount !== undefined
            ? ` · ${progressDiscoveredCount} found`
            : ""}
        </div>
      )}

      {diagnostics.length > 0 && (
        <div className="diagnostics-block">
          <button
            type="button"
            className="link-toggle"
            onClick={() => setShowDiagnostics((v) => !v)}
            aria-expanded={showDiagnostics}
          >
            {showDiagnostics ? "Hide" : "Show"} diagnostics ({diagnostics.length})
          </button>

          {showDiagnostics && (
            <ul className="diagnostics-list">
              {diagnostics.slice(0, 25).map((diag, idx) => (
                <li
                  key={`${diag.code}-${idx}`}
                  className={`diag-item diag-${diag.severity}`}
                >
                  <div className="diag-meta">
                    <span className="diag-code">{diag.code}</span>
                    {diag.sourceFile && (
                      <span className="diag-file" title={diag.sourceFile}>
                        {diag.sourceFile}
                        {diag.lineNumber ? `:${diag.lineNumber}` : ""}
                      </span>
                    )}
                  </div>
                  <div className="diag-msg">{diag.message}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
};
