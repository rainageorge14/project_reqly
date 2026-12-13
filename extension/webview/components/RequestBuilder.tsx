import React, { useMemo } from "react";
import {
  DiscoveredEndpoint,
  HTTP_METHODS,
  HttpMethod,
  RequestConfiguration,
} from "../../src/types/api";
import { computeResolvedUrlPreview } from "./vscodeBridge";

interface RequestBuilderProps {
  config: RequestConfiguration;
  selectedEndpoint?: DiscoveredEndpoint;
  workspaceTrusted: boolean;
  isSending: boolean;
  onChange: (next: RequestConfiguration) => void;
  onSend: () => void;
  onCancel: () => void;
}

export const RequestBuilder: React.FC<RequestBuilderProps> = ({
  config,
  selectedEndpoint,
  workspaceTrusted,
  isSending,
  onChange,
  onSend,
  onCancel,
}) => {
  const { preview, missingRequiredParams } = useMemo(
    () => computeResolvedUrlPreview(config),
    [config]
  );

  const rawPath = config.path.trim();
  const hasOriginOverride =
    rawPath.startsWith("//") ||
    rawPath.includes("://") ||
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath);

  const canSend =
    workspaceTrusted &&
    !isSending &&
    rawPath.length > 0 &&
    !hasOriginOverride &&
    missingRequiredParams.length === 0;

  return (
    <section className="request-toolbar-card" aria-label="Request builder toolbar">
      {selectedEndpoint && (
        <div className="selected-endpoint-banner">
          <span
            className={`source-tag ${
              selectedEndpoint.confidence === "confirmed"
                ? "source-confirmed"
                : "source-inferred"
            }`}
          >
            {selectedEndpoint.primarySource === "openapi"
              ? "OpenAPI Confirmed"
              : "Next.js Inferred"}
          </span>
          {selectedEndpoint.summary && (
            <span className="endpoint-summary-text">{selectedEndpoint.summary}</span>
          )}
          <span className="endpoint-provenance mono">
            {selectedEndpoint.sources[0]?.sourceFile}
            {selectedEndpoint.sources[0]?.lineNumber
              ? `:${selectedEndpoint.sources[0].lineNumber}`
              : ""}
          </span>
        </div>
      )}

      <div className="request-bar">
        <select
          className="reqly-select method-select"
          value={config.method}
          onChange={(e) => {
            const nextMethod = e.target.value as HttpMethod;
            const forceNoBody = nextMethod === "GET" || nextMethod === "HEAD";
            onChange({
              ...config,
              method: nextMethod,
              bodyContentType: forceNoBody ? "none" : config.bodyContentType,
              body: forceNoBody ? "" : config.body,
            });
          }}
          aria-label="HTTP method"
        >
          {HTTP_METHODS.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>

        <input
          type="text"
          className={`reqly-input mono path-input ${
            hasOriginOverride || rawPath.length === 0 ? "input-invalid" : ""
          }`}
          value={config.path}
          onChange={(e) =>
            onChange({
              ...config,
              path: e.target.value,
            })
          }
          onKeyDown={(e) => {
            if (e.key === "Enter" && canSend) {
              onSend();
            }
          }}
          placeholder="/api/endpoint"
          aria-label="Endpoint path"
        />

        {!isSending ? (
          <button
            type="button"
            className="btn-primary send-button"
            disabled={!canSend}
            onClick={onSend}
          >
            Send
          </button>
        ) : (
          <button
            type="button"
            className="btn-secondary send-button"
            onClick={onCancel}
          >
            Cancel
          </button>
        )}
      </div>

      <div className="resolved-preview-row">
        <span className="preview-label">Target:</span>
        <span className="preview-url mono">{preview}</span>
      </div>

      {!workspaceTrusted && (
        <p className="field-error" role="alert">
          Workspace is in Restricted Mode. Sending requests is disabled until
          Workspace Trust is granted.
        </p>
      )}

      {hasOriginOverride && (
        <p className="field-error" role="alert">
          Endpoint path must be relative to the approved loopback base URL and
          cannot override origin or scheme.
        </p>
      )}

      {missingRequiredParams.length > 0 && (
        <p className="field-error" role="alert">
          Missing required path parameter(s):{" "}
          {missingRequiredParams.join(", ")} (open the Parameters tab).
        </p>
      )}
    </section>
  );
};
