import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ExtensionViewState,
  HostToWebviewMessage,
  SurfaceKind,
} from "../src/types/messages";
import { DashboardView } from "./components/DashboardView";
import { SidebarView } from "./components/SidebarView";
import { postToHost } from "./components/vscodeBridge";

const FALLBACK_STATE: ExtensionViewState = {
  workspaceTrusted: false,
  hasWorkspace: false,
  workspaceNames: [],
  scanStatus: "idle",
  scannedFiles: 0,
  baseUrl: "http://localhost:3000",
  endpoints: [],
  diagnostics: [],
  isScanning: false,
  requestConfig: {
    method: "GET",
    baseUrl: "http://localhost:3000",
    path: "/api/health",
    pathParams: {},
    queryParams: [],
    headers: [],
    body: "",
    bodyContentType: "none",
    auth: { type: "none" },
    timeoutMs: 10_000,
  },
  history: [],
  authSecretStatuses: [],
};

function isValidHostMessage(raw: unknown): raw is HostToWebviewMessage {
  return (
    raw !== null &&
    typeof raw === "object" &&
    !Array.isArray(raw) &&
    typeof (raw as { type?: unknown }).type === "string"
  );
}

function App() {
  const [surface, setSurface] = useState<SurfaceKind>("sidebar");
  const [version, setVersion] = useState("0.1.1");
  const [iconUri, setIconUri] = useState("");
  const [hostState, setHostState] = useState<ExtensionViewState | null>(null);
  const [progressDiscovered, setProgressDiscovered] = useState<number | undefined>();
  const [lastError, setLastError] = useState<string | undefined>();

  useEffect(() => {
    const handleMessage = (event: MessageEvent<unknown>) => {
      if (!isValidHostMessage(event.data)) {
        return;
      }

      const msg = event.data;
      switch (msg.type) {
        case "init":
          setSurface(msg.payload.surface);
          setVersion(msg.payload.version);
          setIconUri(msg.payload.iconUri);
          if (msg.payload.state) {
            setHostState(msg.payload.state);
          } else {
            setHostState({
              ...FALLBACK_STATE,
              workspaceTrusted: msg.payload.workspaceTrusted,
            });
          }
          break;

        case "stateSync":
          setHostState(msg.payload.state);
          if (!msg.payload.state.isScanning) {
            setProgressDiscovered(undefined);
          }
          break;

        case "scanStarted":
          setLastError(undefined);
          setProgressDiscovered(0);
          break;

        case "scanProgress":
          setProgressDiscovered(msg.payload.discoveredCount);
          setHostState((prev) =>
            prev
              ? { ...prev, scannedFiles: msg.payload.scannedFiles }
              : prev
          );
          break;

        case "scanError":
          setLastError(msg.payload.message);
          setProgressDiscovered(undefined);
          break;

        case "error":
          setLastError(msg.payload.message);
          break;

        case "requestStarted":
          setLastError(undefined);
          break;

        case "testProgressUpdated":
          setHostState((prev) =>
            prev
              ? {
                  ...prev,
                  activeJob: {
                    kind: "automated-tests",
                    jobId: msg.payload.progress.runId,
                    status: prev.activeJob?.status ?? "running",
                    label: `Running automated tests (${msg.payload.progress.completedCount}/${msg.payload.progress.totalPlanned})...`,
                    testProgress: msg.payload.progress,
                  },
                }
              : prev
          );
          break;

        case "securityProgressUpdated":
          setHostState((prev) =>
            prev
              ? {
                  ...prev,
                  activeJob: {
                    kind: "security-scan",
                    jobId: msg.payload.progress.scanId,
                    status: prev.activeJob?.status ?? "running",
                    label: `Running security checks (${msg.payload.progress.executed}/${msg.payload.progress.planned})...`,
                    securityProgress: msg.payload.progress,
                  },
                }
              : prev
          );
          break;

        case "aiProgressUpdated":
          setHostState((prev) =>
            prev && prev.aiState
              ? {
                  ...prev,
                  aiState: {
                    ...prev.aiState,
                    activeJob: msg.payload.job,
                  },
                }
              : prev
          );
          break;

        default:
          break;
      }
    };

    window.addEventListener("message", handleMessage);
    postToHost({ type: "ready" });

    return () => {
      window.removeEventListener("message", handleMessage);
    };
  }, []);

  if (!hostState) {
    return (
      <main className="loading-shell">
        <span>Initializing Reqly Studio...</span>
      </main>
    );
  }

  if (surface === "sidebar") {
    return (
      <SidebarView
        version={version}
        iconUri={iconUri}
        state={hostState}
        progressDiscoveredCount={progressDiscovered}
        lastError={lastError}
        onClearError={() => setLastError(undefined)}
      />
    );
  }

  return (
    <DashboardView
      version={version}
      iconUri={iconUri}
      state={hostState}
      lastGlobalError={lastError}
      onDismissError={() => setLastError(undefined)}
    />
  );
}

const container = document.getElementById("root");
if (container) {
  createRoot(container).render(<App />);
}
