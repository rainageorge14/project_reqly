import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

type SurfaceKind = "sidebar" | "panel";

interface InitPayload {
  version: string;
  surface: SurfaceKind;
  workspaceTrusted: boolean;
  iconUri: string;
}

type HostMessage = {
  type: "init";
  payload: InitPayload;
};

interface VsCodeApi {
  postMessage(message: { type: "ready" } | { type: "openDashboardPanel" }): void;
}

declare function acquireVsCodeApi(): VsCodeApi;

const vscodeApi: VsCodeApi | null =
  typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;

function isHostInitMessage(raw: unknown): raw is HostMessage {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return false;
  }
  const msg = raw as { type?: unknown; payload?: unknown };
  if (msg.type !== "init" || !msg.payload || typeof msg.payload !== "object") {
    return false;
  }
  const payload = msg.payload as Record<string, unknown>;
  return (
    typeof payload.version === "string" &&
    (payload.surface === "sidebar" || payload.surface === "panel") &&
    typeof payload.workspaceTrusted === "boolean" &&
    typeof payload.iconUri === "string"
  );
}

function App() {
  const [state, setState] = useState<InitPayload | null>(null);

  useEffect(() => {
    const handleMessage = (event: MessageEvent<unknown>) => {
      if (isHostInitMessage(event.data)) {
        setState(event.data.payload);
      }
    };

    window.addEventListener("message", handleMessage);
    vscodeApi?.postMessage({ type: "ready" });

    return () => {
      window.removeEventListener("message", handleMessage);
    };
  }, []);

  return (
    <main className="reqly-shell">
      <section className="reqly-card">
        <header className="reqly-header">
          {state?.iconUri && (
            <img
              src={state.iconUri}
              alt="Reqly logo"
              className="reqly-logo"
              width={36}
              height={36}
            />
          )}
          <div className="reqly-title-group">
            <h1 className="reqly-title">Reqly 2.0</h1>
            <p className="reqly-tagline">
              API Testing · Security · AI Analysis
            </p>
          </div>
        </header>

        <p className="reqly-welcome">
          Welcome to Reqly for your editor. The extension foundation is ready
          and isolated from the web deployment. OpenAPI discovery, local HTTP
          execution, security checks, and optional AI debugging will be layered
          in over the next phases.
        </p>

        <div className="reqly-status-list" aria-label="Extension foundation status">
          <div className="reqly-status-row">
            <span className="reqly-status-label">Foundation Status</span>
            <span className="reqly-badge reqly-badge-ready">Ready</span>
          </div>
          <div className="reqly-status-row">
            <span className="reqly-status-label">Extension Version</span>
            <span className="reqly-mono">v{state?.version ?? "0.1.0"}</span>
          </div>
          <div className="reqly-status-row">
            <span className="reqly-status-label">Workspace Trust</span>
            <span
              className={`reqly-badge ${
                state?.workspaceTrusted
                  ? "reqly-badge-ready"
                  : "reqly-badge-restricted"
              }`}
            >
              {state
                ? state.workspaceTrusted
                  ? "Trusted"
                  : "Restricted Mode"
                : "Checking..."}
            </span>
          </div>
        </div>

        {state?.surface === "sidebar" && (
          <div className="reqly-actions">
            <button
              type="button"
              className="reqly-button"
              onClick={() => vscodeApi?.postMessage({ type: "openDashboardPanel" })}
            >
              Open Dashboard Tab
            </button>
          </div>
        )}
      </section>
    </main>
  );
}

const container = document.getElementById("root");
if (container) {
  createRoot(container).render(<App />);
}
