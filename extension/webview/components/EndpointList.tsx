import React, { useMemo, useState } from "react";
import { DiscoveredEndpoint, HttpMethod } from "../../src/types/api";
import { EndpointItem } from "./EndpointItem";

interface EndpointListProps {
  endpoints: DiscoveredEndpoint[];
  selectedEndpointId?: string;
  onSelectEndpoint: (endpointId: string) => void;
}

const FILTER_METHODS: ReadonlyArray<"ALL" | HttpMethod> = [
  "ALL",
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
];

function getGroupLabel(endpoint: DiscoveredEndpoint): string {
  const ref = endpoint.sources[0];
  if (ref?.specTitle) {
    return `${endpoint.workspaceFolder} · ${ref.specTitle}`;
  }
  return endpoint.workspaceFolder || "Workspace";
}

export const EndpointList: React.FC<EndpointListProps> = ({
  endpoints,
  selectedEndpointId,
  onSelectEndpoint,
}) => {
  const [search, setSearch] = useState("");
  const [methodFilter, setMethodFilter] = useState<"ALL" | HttpMethod>("ALL");

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (methodFilter !== "ALL" && ep.method !== methodFilter) {
        return false;
      }
      if (!query) return true;
      return (
        ep.path.toLowerCase().includes(query) ||
        ep.method.toLowerCase().includes(query) ||
        ep.tags.some((t) => t.toLowerCase().includes(query)) ||
        (ep.summary?.toLowerCase().includes(query) ?? false)
      );
    });
  }, [endpoints, search, methodFilter]);

  const grouped = useMemo(() => {
    const map = new Map<string, DiscoveredEndpoint[]>();
    for (const ep of filtered) {
      const label = getGroupLabel(ep);
      const list = map.get(label);
      if (list) list.push(ep);
      else map.set(label, [ep]);
    }
    return Array.from(map.entries());
  }, [filtered]);

  const showGroupHeaders = grouped.length > 1;

  return (
    <section className="sidebar-endpoints" aria-label="Discovered endpoints">
      <div className="section-header-row">
        <span className="section-label">Endpoints ({filtered.length})</span>
      </div>

      <input
        type="search"
        className="reqly-input"
        placeholder="Filter by path, method, or tag..."
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        aria-label="Search endpoints by path, method, or tag"
      />

      <div className="filter-pills" role="group" aria-label="Filter by HTTP method">
        {FILTER_METHODS.map((m) => (
          <button
            key={m}
            type="button"
            className={`filter-pill ${methodFilter === m ? "filter-pill-active" : ""}`}
            onClick={() => setMethodFilter(m)}
            aria-pressed={methodFilter === m}
          >
            {m}
          </button>
        ))}
      </div>

      {endpoints.length === 0 ? (
        <p className="empty-hint">
          Run <strong>Scan Workspace</strong> or <strong>Import OpenAPI</strong>{" "}
          to populate endpoints, or open the Dashboard to build a manual request.
        </p>
      ) : filtered.length === 0 ? (
        <p className="empty-hint">No endpoints match the current filter.</p>
      ) : (
        <div className="endpoint-groups">
          {grouped.map(([groupName, groupEndpoints]) => (
            <div key={groupName} className="endpoint-group">
              {showGroupHeaders && (
                <div className="endpoint-group-header" title={groupName}>
                  {groupName} ({groupEndpoints.length})
                </div>
              )}
              <div className="endpoint-group-items">
                {groupEndpoints.map((ep) => (
                  <EndpointItem
                    key={ep.id}
                    endpoint={ep}
                    selected={ep.id === selectedEndpointId}
                    onSelect={onSelectEndpoint}
                  />
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
