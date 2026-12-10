import React from "react";
import {
  DiscoveredEndpoint,
  KeyValueEntry,
  RequestConfiguration,
} from "../../src/types/api";
import { extractTemplatePlaceholders } from "./vscodeBridge";

interface ParametersEditorProps {
  config: RequestConfiguration;
  endpoint?: DiscoveredEndpoint;
  onChange: (next: RequestConfiguration) => void;
}

export const ParametersEditor: React.FC<ParametersEditorProps> = ({
  config,
  endpoint,
  onChange,
}) => {
  const placeholders = extractTemplatePlaceholders(config.path);

  const updatePathParam = (name: string, value: string) => {
    onChange({
      ...config,
      pathParams: {
        ...config.pathParams,
        [name]: value,
      },
    });
  };

  const updateQueryParam = (idx: number, patch: Partial<KeyValueEntry>) => {
    const next = config.queryParams.map((entry, i) =>
      i === idx ? { ...entry, ...patch } : entry
    );
    onChange({ ...config, queryParams: next });
  };

  const addQueryParam = () => {
    onChange({
      ...config,
      queryParams: [...config.queryParams, { key: "", value: "", enabled: true }],
    });
  };

  const removeQueryParam = (idx: number) => {
    onChange({
      ...config,
      queryParams: config.queryParams.filter((_, i) => i !== idx),
    });
  };

  return (
    <div className="editor-pane">
      {placeholders.length > 0 && (
        <div className="editor-subsection">
          <div className="subsection-title">Path Parameters</div>
          <div className="kv-table">
            {placeholders.map((p) => {
              const currentVal = config.pathParams[p.name] ?? "";
              const meta = endpoint?.parameters.find(
                (epParam) =>
                  epParam.location === "path" && epParam.name === p.name
              );
              const missingRequired = p.required && currentVal.trim() === "";

              return (
                <div key={p.name} className="path-param-row">
                  <div className="path-param-meta">
                    <span className="mono param-name">{p.name}</span>
                    <span
                      className={`reqly-pill ${
                        p.required ? "badge-warn" : "badge-neutral"
                      }`}
                    >
                      {p.kind === "catch-all"
                        ? "Catch-all · Required"
                        : p.kind === "optional-catch-all"
                        ? "Optional catch-all"
                        : "Required"}
                    </span>
                    {meta?.schemaType && (
                      <span className="param-type mono">{meta.schemaType}</span>
                    )}
                  </div>
                  <input
                    type="text"
                    className={`reqly-input mono ${
                      missingRequired ? "input-invalid" : ""
                    }`}
                    value={currentVal}
                    onChange={(e) => updatePathParam(p.name, e.target.value)}
                    placeholder={
                      p.kind === "catch-all"
                        ? "segment-a/segment-b"
                        : p.kind === "optional-catch-all"
                        ? "optional/segments"
                        : `Value for {${p.name}}`
                    }
                    aria-label={`Path parameter ${p.name}`}
                  />
                  {missingRequired && (
                    <span className="field-error">
                      Required path parameter must be provided before sending.
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="editor-subsection">
        <div className="subsection-header-row">
          <span className="subsection-title">Query Parameters</span>
          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={addQueryParam}
          >
            + Add Parameter
          </button>
        </div>

        {config.queryParams.length === 0 ? (
          <p className="empty-hint">No query parameters configured.</p>
        ) : (
          <div className="kv-table">
            {config.queryParams.map((entry, idx) => (
              <div key={idx} className="kv-row">
                <input
                  type="checkbox"
                  checked={entry.enabled}
                  onChange={(e) =>
                    updateQueryParam(idx, { enabled: e.target.checked })
                  }
                  aria-label={`Enable query parameter row ${idx + 1}`}
                />
                <input
                  type="text"
                  className="reqly-input mono"
                  value={entry.key}
                  onChange={(e) => updateQueryParam(idx, { key: e.target.value })}
                  placeholder="Key"
                  aria-label={`Query parameter key ${idx + 1}`}
                />
                <input
                  type="text"
                  className="reqly-input mono"
                  value={entry.value}
                  onChange={(e) => updateQueryParam(idx, { value: e.target.value })}
                  placeholder="Value"
                  aria-label={`Query parameter value ${idx + 1}`}
                />
                <button
                  type="button"
                  className="btn-icon"
                  onClick={() => removeQueryParam(idx)}
                  aria-label={`Remove query parameter ${entry.key || idx + 1}`}
                  title="Remove parameter"
                >
                  ×
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
