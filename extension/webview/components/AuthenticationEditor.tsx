import React, { useState } from "react";
import {
  AuthSecretStatus,
  AuthenticationConfiguration,
  RequestConfiguration,
} from "../../src/types/api";
import { postToHost } from "./vscodeBridge";

interface AuthenticationEditorProps {
  config: RequestConfiguration;
  baseUrl: string;
  workspaceTrusted: boolean;
  authSecretStatuses: AuthSecretStatus[];
  onChange: (next: RequestConfiguration) => void;
}

const SCOPE_KEY_BEARER = "default-bearer";
const SCOPE_KEY_BASIC = "default-basic";
const SCOPE_KEY_APIKEY = "default-apikey";

export const AuthenticationEditor: React.FC<AuthenticationEditorProps> = ({
  config,
  baseUrl,
  workspaceTrusted,
  authSecretStatuses,
  onChange,
}) => {
  const auth = config.auth;
  const [basicUsername, setBasicUsername] = useState(
    auth.type === "basic" ? auth.username : ""
  );
  const [apiKeyName, setApiKeyName] = useState(
    auth.type === "apiKey" ? auth.headerName : "X-API-Key"
  );
  const [apiKeyLocation, setApiKeyLocation] = useState<"header" | "query">(
    auth.type === "apiKey" ? auth.location : "header"
  );

  let targetOrigin = baseUrl;
  try {
    targetOrigin = new URL(baseUrl).origin;
  } catch {
    // Keep provided baseUrl fallback
  }

  const getStatusForScope = (scopeKey: string): AuthSecretStatus | undefined =>
    authSecretStatuses.find(
      (s) => s.scopeKey === scopeKey && s.hasSecret && (!s.targetOrigin || s.targetOrigin === targetOrigin)
    );

  const selectAuthType = (nextType: AuthenticationConfiguration["type"]) => {
    if (nextType === "none") {
      onChange({ ...config, auth: { type: "none" } });
    } else if (nextType === "bearer") {
      onChange({
        ...config,
        auth: { type: "bearer", secretKeyId: SCOPE_KEY_BEARER },
      });
    } else if (nextType === "basic") {
      const existing = getStatusForScope(SCOPE_KEY_BASIC);
      const user = basicUsername || existing?.username || "dev";
      setBasicUsername(user);
      onChange({
        ...config,
        auth: { type: "basic", username: user, secretKeyId: SCOPE_KEY_BASIC },
      });
    } else {
      const existing = getStatusForScope(SCOPE_KEY_APIKEY);
      const hdr = apiKeyName || existing?.headerName || "X-API-Key";
      const loc = existing?.location || apiKeyLocation;
      setApiKeyName(hdr);
      setApiKeyLocation(loc);
      onChange({
        ...config,
        auth: {
          type: "apiKey",
          headerName: hdr,
          location: loc,
          secretKeyId: SCOPE_KEY_APIKEY,
        },
      });
    }
  };

  const activeScopeKey =
    auth.type === "bearer"
      ? auth.secretKeyId
      : auth.type === "basic"
      ? auth.secretKeyId
      : auth.type === "apiKey"
      ? auth.secretKeyId
      : undefined;

  const activeStatus = activeScopeKey ? getStatusForScope(activeScopeKey) : undefined;
  const hasConfiguredSecret = Boolean(activeStatus?.hasSecret);

  const handlePromptSecret = () => {
    if (!workspaceTrusted) return;
    if (auth.type === "bearer") {
      postToHost({
        type: "saveAuthSecret",
        payload: {
          scopeKey: auth.secretKeyId,
          authType: "bearer",
        },
      });
    } else if (auth.type === "basic") {
      const user = basicUsername.trim();
      if (!user) return;
      onChange({
        ...config,
        auth: { ...auth, username: user },
      });
      postToHost({
        type: "saveAuthSecret",
        payload: {
          scopeKey: auth.secretKeyId,
          authType: "basic",
          username: user,
        },
      });
    } else if (auth.type === "apiKey") {
      const hdr = apiKeyName.trim();
      if (!hdr) return;
      onChange({
        ...config,
        auth: { ...auth, headerName: hdr, location: apiKeyLocation },
      });
      postToHost({
        type: "saveAuthSecret",
        payload: {
          scopeKey: auth.secretKeyId,
          authType: "apiKey",
          headerName: hdr,
          location: apiKeyLocation,
        },
      });
    }
  };

  const handleRemoveSecret = () => {
    if (!activeScopeKey) return;
    postToHost({
      type: "clearAuthSecret",
      payload: { scopeKey: activeScopeKey },
    });
  };

  return (
    <div className="editor-pane">
      <div className="subsection-header-row">
        <span className="subsection-title">Authentication</span>
        <span className="reqly-pill badge-neutral mono">
          Origin scope: {targetOrigin}
        </span>
      </div>

      <div className="body-mode-group" role="group" aria-label="Authentication mode">
        {(
          [
            { id: "none", label: "No Auth" },
            { id: "bearer", label: "Bearer Token" },
            { id: "basic", label: "Basic Auth" },
            { id: "apiKey", label: "API Key" },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            className={`filter-pill ${
              auth.type === item.id ? "filter-pill-active" : ""
            }`}
            onClick={() => selectAuthType(item.id)}
            aria-pressed={auth.type === item.id}
          >
            {item.label}
          </button>
        ))}
      </div>

      {auth.type === "none" ? (
        <p className="empty-hint">
          Requests will be sent without authentication headers or query keys.
        </p>
      ) : (
        <div className="auth-card">
          {auth.type === "basic" && (
            <div className="form-field">
              <label className="field-label" htmlFor="reqly-basic-user">
                Username
              </label>
              <input
                id="reqly-basic-user"
                type="text"
                className="reqly-input mono"
                value={basicUsername}
                onChange={(e) => {
                  const val = e.target.value;
                  setBasicUsername(val);
                  onChange({
                    ...config,
                    auth: { ...auth, username: val },
                  });
                }}
                placeholder="Username"
              />
            </div>
          )}

          {auth.type === "apiKey" && (
            <div className="auth-apikey-grid">
              <div className="form-field">
                <label className="field-label" htmlFor="reqly-apikey-name">
                  Key / Header Name
                </label>
                <input
                  id="reqly-apikey-name"
                  type="text"
                  className="reqly-input mono"
                  value={apiKeyName}
                  onChange={(e) => {
                    const val = e.target.value;
                    setApiKeyName(val);
                    onChange({
                      ...config,
                      auth: { ...auth, headerName: val },
                    });
                  }}
                  placeholder="X-API-Key"
                />
              </div>

              <div className="form-field">
                <label className="field-label" htmlFor="reqly-apikey-loc">
                  Placement
                </label>
                <select
                  id="reqly-apikey-loc"
                  className="reqly-select"
                  value={apiKeyLocation}
                  onChange={(e) => {
                    const loc = e.target.value as "header" | "query";
                    setApiKeyLocation(loc);
                    onChange({
                      ...config,
                      auth: { ...auth, location: loc },
                    });
                  }}
                >
                  <option value="header">Header</option>
                  <option value="query">Query Parameter</option>
                </select>
              </div>
            </div>
          )}

          <div className="auth-secret-status-row">
            <span className="field-label">Credential Status:</span>
            {hasConfiguredSecret ? (
              <span className="reqly-pill badge-ok">
                Configured for {targetOrigin} (VS Code SecretStorage)
              </span>
            ) : (
              <span className="reqly-pill badge-warn">
                Not configured for {targetOrigin}
              </span>
            )}
          </div>

          <p className="inline-notice notice-muted">
            Secrets are entered via VS Code&apos;s native masked prompt, encrypted on
            the host, bound strictly to this workspace and {targetOrigin}, and never
            returned to the webview.
          </p>

          <div className="action-row">
            <button
              type="button"
              className="btn-primary btn-compact"
              disabled={
                !workspaceTrusted ||
                (auth.type === "basic" && !basicUsername.trim()) ||
                (auth.type === "apiKey" && !apiKeyName.trim())
              }
              onClick={handlePromptSecret}
            >
              {hasConfiguredSecret
                ? "Replace Credential..."
                : "Configure Credential..."}
            </button>

            {hasConfiguredSecret && (
              <button
                type="button"
                className="btn-secondary btn-compact"
                onClick={handleRemoveSecret}
              >
                Remove Credential
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
