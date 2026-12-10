import React, { useEffect, useState } from "react";
import { isLoopbackUrlSyntaxValid, postToHost } from "./vscodeBridge";

interface EnvironmentSelectorProps {
  baseUrl: string;
}

export const EnvironmentSelector: React.FC<EnvironmentSelectorProps> = ({
  baseUrl,
}) => {
  const [draftUrl, setDraftUrl] = useState(baseUrl);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    setDraftUrl(baseUrl);
    setDirty(false);
  }, [baseUrl]);

  const check = isLoopbackUrlSyntaxValid(draftUrl);

  const handleApply = () => {
    if (!check.valid) return;
    postToHost({
      type: "updateBaseUrl",
      payload: { baseUrl: draftUrl.trim() },
    });
    setDirty(false);
  };

  return (
    <section className="sidebar-section" aria-label="Local environment base URL">
      <div className="section-header-row">
        <span className="section-label">Target Environment</span>
        <span className="reqly-pill badge-ok" title="Restricted to localhost, 127.0.0.1, or [::1]">
          Loopback Only
        </span>
      </div>

      <div className="env-input-group">
        <input
          type="text"
          className={`reqly-input mono ${!check.valid ? "input-invalid" : ""}`}
          value={draftUrl}
          onChange={(e) => {
            setDraftUrl(e.target.value);
            setDirty(true);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && check.valid && dirty) {
              handleApply();
            }
          }}
          placeholder="http://localhost:3000"
          aria-label="Localhost base URL"
        />
        {dirty && (
          <button
            type="button"
            className="btn-primary btn-xs"
            disabled={!check.valid}
            onClick={handleApply}
          >
            Save
          </button>
        )}
      </div>

      {!check.valid && (
        <p className="field-error" role="alert">
          {check.reason}
        </p>
      )}
    </section>
  );
};
