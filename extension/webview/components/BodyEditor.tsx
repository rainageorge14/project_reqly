import React, { useMemo } from "react";
import {
  DiscoveredEndpoint,
  RequestBodyContentType,
  RequestConfiguration,
} from "../../src/types/api";

const MAX_BODY_BYTES = 1_048_576;

interface BodyEditorProps {
  config: RequestConfiguration;
  endpoint?: DiscoveredEndpoint;
  onChange: (next: RequestConfiguration) => void;
}

export const BodyEditor: React.FC<BodyEditorProps> = ({
  config,
  endpoint,
  onChange,
}) => {
  const isBodyDisabledForMethod =
    config.method === "GET" || config.method === "HEAD";

  const byteLength = useMemo(
    () => new TextEncoder().encode(config.body).length,
    [config.body]
  );

  const jsonValidation = useMemo(() => {
    if (config.bodyContentType !== "application/json") {
      return { valid: true };
    }
    if (!config.body.trim()) {
      return { valid: false, error: "JSON body cannot be empty when JSON mode is selected." };
    }
    try {
      JSON.parse(config.body);
      return { valid: true };
    } catch (err: unknown) {
      return {
        valid: false,
        error: err instanceof Error ? err.message : "Invalid JSON syntax.",
      };
    }
  }, [config.body, config.bodyContentType]);

  const handleFormatJson = () => {
    try {
      const parsed = JSON.parse(config.body);
      onChange({ ...config, body: JSON.stringify(parsed, null, 2) });
    } catch {
      // Leave invalid JSON intact
    }
  };

  const handleUseOpenApiExample = () => {
    const example = endpoint?.requestBodyTemplate?.exampleJson;
    if (!example) return;
    onChange({
      ...config,
      bodyContentType: "application/json",
      body: example,
    });
  };

  if (isBodyDisabledForMethod) {
    return (
      <div className="editor-pane">
        <p className="inline-notice notice-muted">
          <strong>{config.method}</strong> requests do not carry a request body.
          Switch to POST, PUT, PATCH, DELETE, or OPTIONS to attach a payload.
        </p>
      </div>
    );
  }

  return (
    <div className="editor-pane">
      <div className="subsection-header-row">
        <div className="body-mode-group" role="group" aria-label="Body content type">
          {(["none", "application/json", "text/plain"] as RequestBodyContentType[]).map(
            (mode) => (
              <button
                key={mode}
                type="button"
                className={`filter-pill ${
                  config.bodyContentType === mode ? "filter-pill-active" : ""
                }`}
                onClick={() => onChange({ ...config, bodyContentType: mode })}
                aria-pressed={config.bodyContentType === mode}
              >
                {mode === "none"
                  ? "No Body"
                  : mode === "application/json"
                  ? "JSON"
                  : "Plain Text"}
              </button>
            )
          )}
        </div>

        <div className="body-actions">
          {endpoint?.requestBodyTemplate?.exampleJson && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              onClick={handleUseOpenApiExample}
            >
              Load OpenAPI Example
            </button>
          )}
          {config.bodyContentType === "application/json" && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={!jsonValidation.valid}
              onClick={handleFormatJson}
            >
              Format JSON
            </button>
          )}
        </div>
      </div>

      {config.bodyContentType === "none" ? (
        <p className="empty-hint">No request body will be sent.</p>
      ) : (
        <>
          <textarea
            className={`reqly-textarea mono ${
              !jsonValidation.valid || byteLength > MAX_BODY_BYTES
                ? "input-invalid"
                : ""
            }`}
            rows={10}
            value={config.body}
            onChange={(e) => onChange({ ...config, body: e.target.value })}
            placeholder={
              config.bodyContentType === "application/json"
                ? '{\n  "example": true\n}'
                : "Plain-text payload..."
            }
            aria-label="Request body editor"
          />

          <div className="body-footer-row">
            <span
              className={`mono ${
                byteLength > MAX_BODY_BYTES ? "text-error" : "text-muted"
              }`}
            >
              {byteLength.toLocaleString()} / {MAX_BODY_BYTES.toLocaleString()} bytes (max 1 MiB)
            </span>
            <span className="text-muted">Bodies remain transient in memory.</span>
          </div>

          {!jsonValidation.valid && (
            <p className="field-error" role="alert">
              {jsonValidation.error}
            </p>
          )}
          {byteLength > MAX_BODY_BYTES && (
            <p className="field-error" role="alert">
              Request body exceeds the maximum 1 MiB payload limit.
            </p>
          )}
        </>
      )}
    </div>
  );
};
