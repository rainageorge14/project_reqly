import React from "react";
import { DiscoveredEndpoint } from "../../src/types/api";
import { getMethodColorClass } from "./vscodeBridge";

interface EndpointItemProps {
  endpoint: DiscoveredEndpoint;
  selected: boolean;
  onSelect: (endpointId: string) => void;
}

export const EndpointItem: React.FC<EndpointItemProps> = ({
  endpoint,
  selected,
  onSelect,
}) => {
  const primaryRef = endpoint.sources[0];
  const sourceLabel =
    endpoint.primarySource === "openapi" ? "OpenAPI" : "Next.js";
  const confidenceLabel =
    endpoint.confidence === "confirmed" ? "Confirmed" : "Inferred";
  const hasWarnings = Boolean(endpoint.warnings && endpoint.warnings.length > 0);
  const locationText = primaryRef
    ? `${primaryRef.sourceFile}${
        primaryRef.lineNumber ? `:${primaryRef.lineNumber}` : ""
      }`
    : "";

  return (
    <button
      type="button"
      className={`endpoint-row ${selected ? "endpoint-row-selected" : ""}`}
      onClick={() => onSelect(endpoint.id)}
      aria-pressed={selected}
      title={`${endpoint.method} ${endpoint.path} (${sourceLabel} · ${confidenceLabel})`}
    >
      <div className="endpoint-row-top">
        <span className={`method-badge ${getMethodColorClass(endpoint.method)}`}>
          {endpoint.method}
        </span>
        <span className="endpoint-path mono">{endpoint.path}</span>
        {hasWarnings && (
          <span
            className="endpoint-warn-dot"
            title={endpoint.warnings?.join("\n")}
            aria-label="Endpoint has discovery warnings"
          >
            !
          </span>
        )}
      </div>

      <div className="endpoint-row-meta">
        <span
          className={`source-tag ${
            endpoint.confidence === "confirmed"
              ? "source-confirmed"
              : "source-inferred"
          }`}
        >
          {sourceLabel} · {confidenceLabel}
        </span>
        {endpoint.sources.length > 1 && (
          <span className="source-multi">+{endpoint.sources.length - 1}</span>
        )}
        {locationText && (
          <span className="endpoint-file mono" title={locationText}>
            {locationText}
          </span>
        )}
      </div>
    </button>
  );
};
