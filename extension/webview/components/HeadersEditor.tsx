import React from "react";
import { KeyValueEntry, RequestConfiguration } from "../../src/types/api";

const RESTRICTED_HEADER_NAMES = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-authorization",
  "proxy-authenticate",
  "proxy-connection",
  "accept-encoding",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "forwarded",
  "via",
]);

const HEADER_TOKEN_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;

interface HeadersEditorProps {
  config: RequestConfiguration;
  onChange: (next: RequestConfiguration) => void;
}

export const HeadersEditor: React.FC<HeadersEditorProps> = ({
  config,
  onChange,
}) => {
  const updateHeader = (idx: number, patch: Partial<KeyValueEntry>) => {
    const next = config.headers.map((entry, i) =>
      i === idx ? { ...entry, ...patch } : entry
    );
    onChange({ ...config, headers: next });
  };

  const addHeader = () => {
    onChange({
      ...config,
      headers: [...config.headers, { key: "", value: "", enabled: true }],
    });
  };

  const removeHeader = (idx: number) => {
    onChange({
      ...config,
      headers: config.headers.filter((_, i) => i !== idx),
    });
  };

  const validateHeaderRow = (entry: KeyValueEntry): string | null => {
    if (!entry.enabled) return null;
    const key = entry.key.trim();
    if (!key) return "Enabled header name cannot be empty.";
    if (!HEADER_TOKEN_REGEX.test(key)) return "Invalid HTTP header token characters.";
    if (RESTRICTED_HEADER_NAMES.has(key.toLowerCase())) {
      return `Restricted transport header "${key}" is blocked by host security policy.`;
    }
    if (/[\r\n\0]/.test(entry.value)) {
      return "Header value cannot contain newline or NUL control characters.";
    }
    return null;
  };

  return (
    <div className="editor-pane">
      <div className="subsection-header-row">
        <span className="subsection-title">Request Headers</span>
        <button
          type="button"
          className="btn-secondary btn-xs"
          onClick={addHeader}
        >
          + Add Header
        </button>
      </div>

      <p className="inline-notice notice-muted">
        Custom header values stay transient in memory and are never saved in request
        history or workspace settings.
      </p>

      {config.headers.length === 0 ? (
        <p className="empty-hint">No custom request headers configured.</p>
      ) : (
        <div className="kv-table">
          {config.headers.map((entry, idx) => {
            const rowError = validateHeaderRow(entry);
            return (
              <div key={idx} className="kv-row-wrap">
                <div className="kv-row">
                  <input
                    type="checkbox"
                    checked={entry.enabled}
                    onChange={(e) =>
                      updateHeader(idx, { enabled: e.target.checked })
                    }
                    aria-label={`Enable header row ${idx + 1}`}
                  />
                  <input
                    type="text"
                    className={`reqly-input mono ${rowError ? "input-invalid" : ""}`}
                    value={entry.key}
                    onChange={(e) => updateHeader(idx, { key: e.target.value })}
                    placeholder="Header-Name"
                    aria-label={`Header name ${idx + 1}`}
                  />
                  <input
                    type="text"
                    className="reqly-input mono"
                    value={entry.value}
                    onChange={(e) => updateHeader(idx, { value: e.target.value })}
                    placeholder="Header value"
                    aria-label={`Header value ${idx + 1}`}
                  />
                  <button
                    type="button"
                    className="btn-icon"
                    onClick={() => removeHeader(idx)}
                    aria-label={`Remove header ${entry.key || idx + 1}`}
                    title="Remove header"
                  >
                    ×
                  </button>
                </div>
                {rowError && <span className="field-error">{rowError}</span>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
