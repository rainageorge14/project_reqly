import {
  AuthenticationConfiguration,
  AuthSecretStatus,
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  HttpMethod,
  HttpResponse,
  RequestConfiguration,
  RequestExecutionError,
} from "../types/api";
import {
  DiscoveryPhaseStatus,
  ExtensionViewState,
  HostToWebviewMessage,
  validateWebviewToHostMessage,
} from "../types/messages";
import {
  AuthResolver,
  CredentialPromptProvider,
  SecretStore,
  sanitizeErrorMessage,
} from "./auth-resolver";
import {
  DiscoveryResult,
} from "../types/api";
import {
  DiscoverWorkspaceApisOptions,
  WorkspaceScanTarget,
  discoverWorkspaceApis,
  importManualOpenApiSpecification,
} from "./discovery-service";
import {
  ExecutionSecurityContext,
  LoopbackHttpExecutor,
} from "./http-executor";
import {
  DEFAULT_LOCAL_BASE_URL,
  validateLoopbackBaseUrl,
} from "./loopback-policy";
import { DEFAULT_REQUEST_TIMEOUT_MS } from "./request-builder";
import {
  HistoryStorageBackend,
  RequestHistoryService,
} from "./request-history";

const BASE_URL_STORAGE_KEY = "reqly.baseUrl";
const AUTH_STATUSES_STORAGE_KEY = "reqly.authStatuses";

export interface HostControllerLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export interface HostEnvironmentAdapter extends CredentialPromptProvider {
  isWorkspaceTrusted(): boolean;
  getWorkspaces(): WorkspaceScanTarget[];
  getWorkspaceScopeId(): string;
  confirmModal(options: {
    message: string;
    detail?: string;
    confirmLabel: string;
  }): Promise<boolean>;
  pickOpenApiFile(): Promise<
    | {
        filePath: string;
        workspaceFolder?: string;
        workspaceRootPath?: string;
      }
    | undefined
  >;
  getMetadata<T>(key: string): T | undefined;
  setMetadata<T>(key: string, value: T): Promise<void>;
  /**
   * Optional override used in tests to inject deterministic controlled discovery.
   */
  discoverFn?: (options: DiscoverWorkspaceApisOptions) => Promise<DiscoveryResult>;
  importOpenApiFn?: typeof importManualOpenApiSpecification;
}

interface StoredAuthStatusMeta {
  scopeKey: string;
  type: AuthenticationConfiguration["type"];
  targetOrigin: string;
  headerName?: string;
  location?: "header" | "query";
  username?: string;
}

function createEmptyRequestConfig(baseUrl: string): RequestConfiguration {
  return {
    method: "GET",
    baseUrl,
    path: "/api/health",
    pathParams: {},
    queryParams: [],
    headers: [],
    body: "",
    bodyContentType: "none",
    auth: { type: "none" },
    timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS,
  };
}

function buildConfigFromEndpoint(
  endpoint: DiscoveredEndpoint,
  baseUrl: string,
  previousAuth: AuthenticationConfiguration
): RequestConfiguration {
  const pathParams: Record<string, string> = {};
  const queryParams: RequestConfiguration["queryParams"] = [];
  const headers: RequestConfiguration["headers"] = [];

  for (const param of endpoint.parameters) {
    if (param.location === "path") {
      // Populate only OpenAPI-declared defaults; never invent values for inferred Next.js params
      pathParams[param.name] =
        endpoint.confidence === "confirmed" && param.defaultValue !== undefined
          ? param.defaultValue
          : "";
    } else if (param.location === "query") {
      queryParams.push({
        key: param.name,
        value: param.value || param.defaultValue || "",
        enabled: param.required,
      });
    } else if (param.location === "header") {
      headers.push({
        key: param.name,
        value: param.value || param.defaultValue || "",
        enabled: param.required,
      });
    }
  }

  const supportsBody = endpoint.method !== "GET" && endpoint.method !== "HEAD";
  const hasJsonExample =
    supportsBody && endpoint.requestBodyTemplate?.exampleJson !== undefined;
  const contentTypeRaw =
    endpoint.requestBodyTemplate?.contentType.toLowerCase() || "";

  let bodyContentType: RequestConfiguration["bodyContentType"] = "none";
  if (supportsBody && endpoint.requestBodyTemplate) {
    bodyContentType = contentTypeRaw.includes("json")
      ? "application/json"
      : "text/plain";
  }

  return {
    endpointId: endpoint.id,
    method: endpoint.method,
    baseUrl,
    path: endpoint.path,
    pathParams,
    queryParams,
    headers,
    body: hasJsonExample ? endpoint.requestBodyTemplate?.exampleJson || "" : "",
    bodyContentType,
    auth: previousAuth,
    timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS,
  };
}

/**
 * Authoritative host-side coordinator connecting discovery, request builder,
 * loopback executor, auth secret resolution, and sanitized request history.
 * Shared across both the Activity Bar sidebar and main dashboard editor panel.
 */
export class ReqlyHostController {
  private readonly authResolver: AuthResolver;
  private readonly historyService: RequestHistoryService;
  private readonly executor: LoopbackHttpExecutor;
  private readonly listeners = new Set<(message: HostToWebviewMessage) => void>();

  private readonly workspaceScopeId: string;
  private state: ExtensionViewState;
  private initialized = false;
  private disposed = false;

  private activeScanToken: { isCancellationRequested: boolean; scanSeq: number } | null = null;
  private scanSequence = 0;

  private requestSequence = 0;
  private latestCompletedRequestSeq = 0;
  private readonly activeRequests = new Map<
    string,
    {
      controller: AbortController;
      seq: number;
      endpointId?: string;
    }
  >();

  constructor(
    private readonly deps: {
      env: HostEnvironmentAdapter;
      secretStore: SecretStore;
      historyStorage: HistoryStorageBackend;
      logger: HostControllerLogger;
    }
  ) {
    this.workspaceScopeId = deps.env.getWorkspaceScopeId();
    const persistedBaseUrl = this.loadValidatedBaseUrl();

    this.authResolver = new AuthResolver(deps.secretStore, this.workspaceScopeId);
    this.historyService = new RequestHistoryService(deps.historyStorage);

    const securityContext: ExecutionSecurityContext = {
      isWorkspaceTrusted: () => this.deps.env.isWorkspaceTrusted(),
      confirmStateChangingRequest: async (prompt) => {
        return this.deps.env.confirmModal({
          message: `Execute ${prompt.method} request to ${prompt.sanitizedTarget}?`,
          detail:
            "This local HTTP method may modify server or database state in your running local development server.",
          confirmLabel: `Send ${prompt.method}`,
        });
      },
    };

    this.executor = new LoopbackHttpExecutor({
      securityContext,
      authResolver: this.authResolver,
      historyService: this.historyService,
    });

    const workspaces = deps.env.getWorkspaces();
    this.state = {
      workspaceTrusted: deps.env.isWorkspaceTrusted(),
      hasWorkspace: workspaces.length > 0,
      workspaceNames: workspaces.map((w) => w.name),
      scanStatus: "idle",
      scannedFiles: 0,
      baseUrl: persistedBaseUrl,
      endpoints: [],
      diagnostics: [],
      isScanning: false,
      requestConfig: createEmptyRequestConfig(persistedBaseUrl),
      history: [],
      authSecretStatuses: [],
    };
  }

  private loadValidatedBaseUrl(): string {
    const saved = this.deps.env.getMetadata<unknown>(BASE_URL_STORAGE_KEY);
    if (typeof saved === "string") {
      const check = validateLoopbackBaseUrl(saved);
      if (check.valid && check.normalizedUrl) {
        return check.normalizedUrl.replace(/\/+$/, "");
      }
    }
    return DEFAULT_LOCAL_BASE_URL;
  }

  public getStateSnapshot(): ExtensionViewState {
    return {
      ...this.state,
      workspaceNames: [...this.state.workspaceNames],
      endpoints: [...this.state.endpoints],
      diagnostics: [...this.state.diagnostics],
      requestConfig: {
        ...this.state.requestConfig,
        pathParams: { ...this.state.requestConfig.pathParams },
        queryParams: this.state.requestConfig.queryParams.map((q) => ({ ...q })),
        headers: this.state.requestConfig.headers.map((h) => ({ ...h })),
      },
      history: [...this.state.history],
      authSecretStatuses: this.state.authSecretStatuses.map((s) => ({ ...s })),
    };
  }

  public subscribe(
    listener: (message: HostToWebviewMessage) => void
  ): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(message: HostToWebviewMessage): void {
    if (this.disposed) return;
    for (const listener of this.listeners) {
      try {
        listener(message);
      } catch (err: unknown) {
        this.deps.logger.warn(
          `Listener error while posting "${message.type}": ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }
  }

  private emitStateSync(): void {
    this.emit({
      type: "stateSync",
      payload: { state: this.getStateSnapshot() },
    });
  }

  public async ensureInitialized(): Promise<ExtensionViewState> {
    this.refreshWorkspaceContext();
    if (!this.initialized) {
      this.initialized = true;
      await Promise.all([
        this.reloadHistoryInternal(),
        this.refreshAuthStatusesForOrigin(),
      ]);
    }
    return this.getStateSnapshot();
  }

  public async notifyWorkspaceContextChanged(): Promise<void> {
    this.refreshWorkspaceContext();
    await this.refreshAuthStatusesForOrigin();
    this.emitStateSync();
  }

  private refreshWorkspaceContext(): void {
    const workspaces = this.deps.env.getWorkspaces();
    this.state = {
      ...this.state,
      workspaceTrusted: this.deps.env.isWorkspaceTrusted(),
      hasWorkspace: workspaces.length > 0,
      workspaceNames: workspaces.map((w) => w.name),
    };
  }

  private async reloadHistoryInternal(): Promise<void> {
    const entries = await this.historyService.loadHistory(this.workspaceScopeId);
    this.state = { ...this.state, history: entries };
  }

  private getStoredAuthMeta(): StoredAuthStatusMeta[] {
    const raw = this.deps.env.getMetadata<unknown>(AUTH_STATUSES_STORAGE_KEY);
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (item): item is StoredAuthStatusMeta =>
        Boolean(item) &&
        typeof item === "object" &&
        typeof (item as StoredAuthStatusMeta).scopeKey === "string" &&
        typeof (item as StoredAuthStatusMeta).type === "string" &&
        typeof (item as StoredAuthStatusMeta).targetOrigin === "string"
    );
  }

  private async refreshAuthStatusesForOrigin(): Promise<void> {
    const currentOrigin = new URL(this.state.baseUrl).origin;
    const metas = this.getStoredAuthMeta().filter(
      (m) => m.targetOrigin === currentOrigin
    );

    const statuses: AuthSecretStatus[] = [];
    for (const meta of metas) {
      const hasSecret = await this.authResolver.hasSecret(
        meta.scopeKey,
        currentOrigin
      );
      if (hasSecret) {
        statuses.push({
          scopeKey: meta.scopeKey,
          type: meta.type,
          hasSecret: true,
          targetOrigin: meta.targetOrigin,
          headerName: meta.headerName,
          location: meta.location,
          username: meta.username,
        });
      }
    }

    this.state = { ...this.state, authSecretStatuses: statuses };
  }

  public async handleWebviewMessage(
    raw: unknown,
    hooks?: { openDashboardPanel?: () => void }
  ): Promise<void> {
    if (this.disposed) return;

    const validation = validateWebviewToHostMessage(raw);
    if (!validation.valid) {
      this.deps.logger.warn(`Rejected invalid webview message: ${validation.reason}`);
      this.emit({
        type: "error",
        payload: { code: "INVALID_MESSAGE", message: validation.reason },
      });
      return;
    }

    const msg = validation.message;
    await this.ensureInitialized();

    switch (msg.type) {
      case "ready":
        this.emitStateSync();
        return;

      case "openDashboardPanel":
        hooks?.openDashboardPanel?.();
        return;

      case "scanWorkspace":
        await this.handleScanWorkspace();
        return;

      case "cancelScan":
        this.handleCancelScan();
        return;

      case "importOpenApi":
        await this.handleImportOpenApi();
        return;

      case "updateBaseUrl":
        await this.handleUpdateBaseUrl(msg.payload.baseUrl);
        return;

      case "selectEndpoint":
        this.handleSelectEndpoint(msg.payload.endpointId);
        return;

      case "updateRequestConfig":
        this.handleUpdateRequestConfig(msg.payload.config);
        return;

      case "saveAuthSecret":
        await this.handleSaveAuthSecret(msg.payload);
        return;

      case "clearAuthSecret":
        await this.handleClearAuthSecret(msg.payload.scopeKey);
        return;

      case "executeRequest":
        await this.handleExecuteRequest(msg.payload.requestId, msg.payload.config);
        return;

      case "cancelRequest":
        this.handleCancelRequest(msg.payload.requestId);
        return;

      case "loadHistory":
        await this.reloadHistoryInternal();
        this.emit({ type: "historyUpdated", payload: { history: [...this.state.history] } });
        this.emitStateSync();
        return;

      case "clearHistory":
        await this.handleClearHistory();
        return;
    }
  }

  private async handleScanWorkspace(): Promise<void> {
    this.refreshWorkspaceContext();

    if (!this.state.workspaceTrusted) {
      const message = "Workspace discovery is disabled in Restricted Mode.";
      this.state = {
        ...this.state,
        scanStatus: "failed",
        isScanning: false,
        diagnostics: [
          { severity: "warning", code: "UNREADABLE_FILE", message },
        ],
      };
      this.emit({ type: "scanError", payload: { message } });
      this.emitStateSync();
      return;
    }

    if (this.state.isScanning) {
      return;
    }

    const workspaces = this.deps.env.getWorkspaces();
    const scanSeq = ++this.scanSequence;
    const token = { isCancellationRequested: false, scanSeq };
    this.activeScanToken = token;

    this.state = {
      ...this.state,
      isScanning: true,
      scanStatus: "scanning",
      scannedFiles: 0,
    };
    this.emit({ type: "scanStarted" });
    this.emitStateSync();

    const discover = this.deps.env.discoverFn ?? discoverWorkspaceApis;

    try {
      const result = await discover({
        workspaces,
        workspaceTrusted: this.state.workspaceTrusted,
        cancellationToken: token,
        onProgress: (p) => {
          if (this.disposed || token.scanSeq !== this.scanSequence) return;
          this.state = { ...this.state, scannedFiles: p.scannedFiles };
          this.emit({
            type: "scanProgress",
            payload: {
              scannedFiles: p.scannedFiles,
              discoveredCount: p.endpointsFound,
            },
          });
        },
      });

      if (this.disposed || token.scanSeq !== this.scanSequence) {
        return;
      }

      if (this.activeScanToken === token) {
        this.activeScanToken = null;
      }

      const nextStatus: DiscoveryPhaseStatus =
        result.status === "cancelled"
          ? "cancelled"
          : result.status === "failed"
          ? "failed"
          : "completed";

      // Preserve previously selected endpoint only if it still exists
      const nextSelectedId =
        this.state.selectedEndpointId &&
        result.endpoints.some((e) => e.id === this.state.selectedEndpointId)
          ? this.state.selectedEndpointId
          : undefined;

      this.state = {
        ...this.state,
        isScanning: false,
        scanStatus: nextStatus,
        scannedFiles: result.scannedFiles,
        endpoints: result.endpoints,
        diagnostics: result.diagnostics,
        selectedEndpointId: nextSelectedId,
      };

      if (nextStatus === "cancelled") {
        this.emit({
          type: "scanCancelled",
          payload: { scannedFiles: result.scannedFiles },
        });
      } else if (nextStatus === "failed") {
        this.emit({
          type: "scanError",
          payload: { message: result.error || "Workspace scan failed." },
        });
      } else {
        this.emit({ type: "scanCompleted", payload: { result } });
      }
      this.emitStateSync();
    } catch (err: unknown) {
      if (this.activeScanToken === token) {
        this.activeScanToken = null;
      }
      const message = sanitizeErrorMessage(
        err instanceof Error ? err.message : "Unexpected workspace scan failure."
      );
      this.state = {
        ...this.state,
        isScanning: false,
        scanStatus: "failed",
      };
      this.emit({ type: "scanError", payload: { message } });
      this.emitStateSync();
    }
  }

  private handleCancelScan(): void {
    if (!this.activeScanToken || !this.state.isScanning) {
      return;
    }
    this.activeScanToken.isCancellationRequested = true;
    const scannedFiles = this.state.scannedFiles;
    this.state = {
      ...this.state,
      isScanning: false,
      scanStatus: "cancelled",
    };
    this.emit({ type: "scanCancelled", payload: { scannedFiles } });
    this.emitStateSync();
  }

  private async handleImportOpenApi(): Promise<void> {
    this.refreshWorkspaceContext();
    if (!this.state.workspaceTrusted) {
      this.emit({
        type: "error",
        payload: {
          code: "UNTRUSTED_WORKSPACE",
          message: "OpenAPI import requires a trusted workspace.",
        },
      });
      return;
    }

    const picked = await this.deps.env.pickOpenApiFile();
    if (!picked) {
      return;
    }

    const importer =
      this.deps.env.importOpenApiFn ?? importManualOpenApiSpecification;
    const workspaces = this.deps.env.getWorkspaces();
    const fallbackWorkspace = workspaces[0];

    const res = await importer({
      filePath: picked.filePath,
      workspaceFolder: picked.workspaceFolder ?? fallbackWorkspace?.name ?? "manual",
      workspaceRootPath: picked.workspaceRootPath ?? fallbackWorkspace?.rootPath,
    });

    if (!res.success) {
      this.state = {
        ...this.state,
        diagnostics: [...res.diagnostics, ...this.state.diagnostics].slice(0, 100),
      };
      this.emit({
        type: "error",
        payload: {
          code: res.diagnostics[0]?.code || "INVALID_SPEC",
          message:
            res.diagnostics[0]?.message || "Failed to import OpenAPI specification.",
        },
      });
      this.emitStateSync();
      return;
    }

    // Merge endpoints from imported spec without merging across unrelated specs
    const importedIds = new Set(res.output.endpoints.map((e) => e.id));
    const retained = this.state.endpoints.filter(
      (e) => e.specId !== res.output.specId && !importedIds.has(e.id)
    );
    const mergedEndpoints = [...retained, ...res.output.endpoints];

    this.state = {
      ...this.state,
      scanStatus: "completed",
      endpoints: mergedEndpoints,
      diagnostics: [...res.output.diagnostics, ...this.state.diagnostics].slice(0, 100),
      selectedEndpointId:
        res.output.endpoints[0]?.id ?? this.state.selectedEndpointId,
    };

    if (res.output.endpoints[0]) {
      this.state.requestConfig = buildConfigFromEndpoint(
        res.output.endpoints[0],
        this.state.baseUrl,
        this.state.requestConfig.auth
      );
    }

    this.emitStateSync();
  }

  private async handleUpdateBaseUrl(rawBaseUrl: string): Promise<void> {
    const check = validateLoopbackBaseUrl(rawBaseUrl);
    if (!check.valid || !check.normalizedUrl) {
      this.emit({
        type: "error",
        payload: {
          code: "POLICY_VIOLATION",
          message:
            check.error ||
            "Only localhost, 127.0.0.1, or [::1] base URLs are permitted.",
        },
      });
      return;
    }

    const normalized = check.normalizedUrl.replace(/\/+$/, "");
    await this.deps.env.setMetadata(BASE_URL_STORAGE_KEY, normalized);

    this.state = {
      ...this.state,
      baseUrl: normalized,
      requestConfig: {
        ...this.state.requestConfig,
        baseUrl: normalized,
      },
    };

    await this.refreshAuthStatusesForOrigin();

    // Ensure auth config isn't pointing to a key unavailable in the new target origin
    const currentAuth = this.state.requestConfig.auth;
    if (
      currentAuth.type !== "none" &&
      !this.state.authSecretStatuses.some((s) => s.scopeKey === currentAuth.secretKeyId)
    ) {
      this.state.requestConfig = {
        ...this.state.requestConfig,
        auth: { type: "none" },
      };
    }

    this.emitStateSync();
  }

  private handleSelectEndpoint(endpointId: string): void {
    const endpoint = this.state.endpoints.find((e) => e.id === endpointId);
    if (!endpoint) {
      this.deps.logger.warn(`Rejected selectEndpoint for unknown ID "${endpointId}".`);
      this.emit({
        type: "error",
        payload: {
          code: "INVALID_REQUEST",
          message: "Selected endpoint is no longer in the discovered catalog.",
        },
      });
      return;
    }

    // Preserve active auth reference ONLY if valid for current target origin; keep headers/body transient cleanly
    const nextConfig = buildConfigFromEndpoint(
      endpoint,
      this.state.baseUrl,
      this.state.requestConfig.auth
    );

    this.state = {
      ...this.state,
      selectedEndpointId: endpoint.id,
      requestConfig: nextConfig,
      lastRequestError: undefined,
    };

    this.emitStateSync();
  }

  private handleUpdateRequestConfig(config: RequestConfiguration): void {
    if (config.endpointId) {
      const exists = this.state.endpoints.some((e) => e.id === config.endpointId);
      if (!exists) {
        this.emit({
          type: "error",
          payload: {
            code: "INVALID_REQUEST",
            message: "Referenced endpointId does not exist in catalog.",
          },
        });
        return;
      }
    }

    const baseCheck = validateLoopbackBaseUrl(config.baseUrl);
    if (!baseCheck.valid) {
      this.emit({
        type: "error",
        payload: {
          code: "POLICY_VIOLATION",
          message: baseCheck.error || "Invalid loopback base URL.",
        },
      });
      return;
    }

    this.state = {
      ...this.state,
      requestConfig: {
        ...config,
        baseUrl: this.state.baseUrl,
      },
    };
    this.emitStateSync();
  }

  private async handleSaveAuthSecret(payload: {
    scopeKey: string;
    authType: "bearer" | "apiKey" | "basic";
    headerName?: string;
    location?: "header" | "query";
    username?: string;
  }): Promise<void> {
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.emit({
        type: "error",
        payload: {
          code: "UNTRUSTED_WORKSPACE",
          message: "Credential storage is disabled in untrusted workspaces.",
        },
      });
      return;
    }

    const currentOrigin = new URL(this.state.baseUrl).origin;
    const label =
      payload.authType === "bearer"
        ? "Bearer Token"
        : payload.authType === "basic"
        ? `Password for "${payload.username || "user"}"`
        : `API Key (${payload.headerName || "header"})`;

    const secretValue = await this.deps.env.promptForSecret({
      title: `Reqly: Enter ${label}`,
      prompt: `Credential will be encrypted in VS Code SecretStorage and bound strictly to workspace + ${currentOrigin}.`,
      placeHolder: "Paste secret value (input is masked)",
      password: true,
    });

    if (secretValue === undefined || secretValue.trim() === "") {
      return;
    }

    try {
      await this.authResolver.saveSecret(
        payload.scopeKey,
        secretValue,
        currentOrigin
      );
    } catch (err: unknown) {
      this.emit({
        type: "error",
        payload: {
          code: "INVALID_REQUEST",
          message:
            err instanceof Error ? err.message : "Failed to save credential.",
        },
      });
      return;
    }

    const existingMetas = this.getStoredAuthMeta().filter(
      (m) => !(m.scopeKey === payload.scopeKey && m.targetOrigin === currentOrigin)
    );
    const nextMeta: StoredAuthStatusMeta = {
      scopeKey: payload.scopeKey,
      type: payload.authType,
      targetOrigin: currentOrigin,
      headerName: payload.headerName,
      location: payload.location,
      username: payload.username,
    };
    await this.deps.env.setMetadata(AUTH_STATUSES_STORAGE_KEY, [
      nextMeta,
      ...existingMetas,
    ]);

    await this.refreshAuthStatusesForOrigin();

    let nextAuth: AuthenticationConfiguration;
    if (payload.authType === "bearer") {
      nextAuth = { type: "bearer", secretKeyId: payload.scopeKey };
    } else if (payload.authType === "basic") {
      nextAuth = {
        type: "basic",
        username: payload.username || "",
        secretKeyId: payload.scopeKey,
      };
    } else {
      nextAuth = {
        type: "apiKey",
        headerName: payload.headerName || "X-API-Key",
        location: payload.location || "header",
        secretKeyId: payload.scopeKey,
      };
    }

    this.state = {
      ...this.state,
      requestConfig: {
        ...this.state.requestConfig,
        auth: nextAuth,
      },
    };

    const statusObj = this.state.authSecretStatuses.find(
      (s) => s.scopeKey === payload.scopeKey
    );
    if (statusObj) {
      this.emit({ type: "authStatusUpdated", payload: { status: statusObj } });
    }
    this.emitStateSync();
  }

  private async handleClearAuthSecret(scopeKey: string): Promise<void> {
    const currentOrigin = new URL(this.state.baseUrl).origin;
    await this.authResolver.deleteSecret(scopeKey, currentOrigin);

    const remaining = this.getStoredAuthMeta().filter(
      (m) => !(m.scopeKey === scopeKey && m.targetOrigin === currentOrigin)
    );
    await this.deps.env.setMetadata(AUTH_STATUSES_STORAGE_KEY, remaining);
    await this.refreshAuthStatusesForOrigin();

    const currentAuth = this.state.requestConfig.auth;
    const shouldResetAuth =
      currentAuth.type !== "none" && currentAuth.secretKeyId === scopeKey;

    this.state = {
      ...this.state,
      requestConfig: shouldResetAuth
        ? { ...this.state.requestConfig, auth: { type: "none" } }
        : this.state.requestConfig,
    };

    this.emit({
      type: "authStatusUpdated",
      payload: {
        status: {
          scopeKey,
          type: "none",
          hasSecret: false,
          targetOrigin: currentOrigin,
        },
      },
    });
    this.emitStateSync();
  }

  private async handleExecuteRequest(
    requestId: string,
    rawConfig: RequestConfiguration
  ): Promise<void> {
    if (this.activeRequests.has(requestId)) {
      const error: RequestExecutionError = {
        requestId,
        code: "INVALID_REQUEST",
        message: "Duplicate requestId rejected; request is already active.",
        cancelled: false,
      };
      this.emit({ type: "requestFailed", payload: { error } });
      return;
    }

    // Validate endpointId ownership against discovered catalog when supplied
    let trustedTemplateUrl: string | undefined;
    if (rawConfig.endpointId) {
      const catalogEp = this.state.endpoints.find(
        (e) => e.id === rawConfig.endpointId
      );
      if (!catalogEp) {
        const error: RequestExecutionError = {
          requestId,
          code: "INVALID_REQUEST",
          message: "Endpoint reference is not present in the discovered catalog.",
          cancelled: false,
        };
        this.emit({ type: "requestFailed", payload: { error } });
        return;
      }
      if (catalogEp.path === rawConfig.path) {
        trustedTemplateUrl = `${this.state.baseUrl}${catalogEp.path}`;
      }
    }

    // Force host-authoritative loopback baseUrl snapshot so webview cannot swap origins
    const snapshotConfig: RequestConfiguration = {
      ...rawConfig,
      baseUrl: this.state.baseUrl,
      pathParams: { ...rawConfig.pathParams },
      queryParams: rawConfig.queryParams.map((q) => ({ ...q })),
      headers: rawConfig.headers.map((h) => ({ ...h })),
    };

    const controller = new AbortController();
    const seq = ++this.requestSequence;
    this.activeRequests.set(requestId, {
      controller,
      seq,
      endpointId: snapshotConfig.endpointId,
    });

    this.state = {
      ...this.state,
      activeRequestId: requestId,
      requestConfig: snapshotConfig,
      lastRequestError: undefined,
    };
    this.emit({ type: "requestStarted", payload: { requestId } });
    this.emitStateSync();

    try {
      const result = await this.executor.execute({
        requestId,
        config: snapshotConfig,
        workspaceId: this.workspaceScopeId,
        signal: controller.signal,
        trustedTemplateUrl,
      });

      this.activeRequests.delete(requestId);
      await this.reloadHistoryInternal();

      const isStaleSequence = seq < this.latestCompletedRequestSeq;
      const endpointChangedSinceDispatch =
        snapshotConfig.endpointId !== undefined &&
        this.state.selectedEndpointId !== undefined &&
        this.state.selectedEndpointId !== snapshotConfig.endpointId;

      if (!isStaleSequence) {
        this.latestCompletedRequestSeq = seq;
      }

      if (result.ok) {
        if (!isStaleSequence && !endpointChangedSinceDispatch) {
          this.state = {
            ...this.state,
            activeRequestId:
              this.state.activeRequestId === requestId
                ? undefined
                : this.state.activeRequestId,
            lastResponse: result.response,
            lastResponseEndpointId: snapshotConfig.endpointId,
            lastRequestError: undefined,
          };
          this.emit({
            type: "requestCompleted",
            payload: { requestId, response: result.response },
          });
        } else if (this.state.activeRequestId === requestId) {
          this.state = { ...this.state, activeRequestId: undefined };
        }
      } else {
        if (!isStaleSequence && !endpointChangedSinceDispatch) {
          this.state = {
            ...this.state,
            activeRequestId:
              this.state.activeRequestId === requestId
                ? undefined
                : this.state.activeRequestId,
            lastRequestError: result.error,
          };
          this.emit({
            type: "requestFailed",
            payload: { error: result.error },
          });
        } else if (this.state.activeRequestId === requestId) {
          this.state = { ...this.state, activeRequestId: undefined };
        }
      }

      this.emit({ type: "historyUpdated", payload: { history: [...this.state.history] } });
      this.emitStateSync();
    } catch (err: unknown) {
      this.activeRequests.delete(requestId);
      const error: RequestExecutionError = {
        requestId,
        code: "NETWORK_ERROR",
        message: sanitizeErrorMessage(
          err instanceof Error ? err.message : "Unexpected execution failure."
        ),
        cancelled: false,
      };
      if (this.state.activeRequestId === requestId) {
        this.state = {
          ...this.state,
          activeRequestId: undefined,
          lastRequestError: error,
        };
      }
      this.emit({ type: "requestFailed", payload: { error } });
      this.emitStateSync();
    }
  }

  private handleCancelRequest(requestId: string): void {
    const entry = this.activeRequests.get(requestId);
    if (!entry) {
      this.deps.logger.warn(
        `Ignored cancelRequest for unknown or inactive requestId "${requestId}".`
      );
      return;
    }

    entry.controller.abort();
    this.activeRequests.delete(requestId);
    if (this.state.activeRequestId === requestId) {
      this.state = { ...this.state, activeRequestId: undefined };
    }
    this.emitStateSync();
  }

  private async handleClearHistory(): Promise<void> {
    if (this.state.history.length === 0) {
      return;
    }

    const confirmed = await this.deps.env.confirmModal({
      message: "Clear local request history for this workspace?",
      detail: `Removes ${this.state.history.length} sanitized history entry(ies) from extension storage.`,
      confirmLabel: "Clear History",
    });
    if (!confirmed) {
      return;
    }

    await this.historyService.clearHistory(this.workspaceScopeId);
    await this.reloadHistoryInternal();
    this.emit({ type: "historyUpdated", payload: { history: [] } });
    this.emitStateSync();
  }

  public dispose(): void {
    this.disposed = true;
    if (this.activeScanToken) {
      this.activeScanToken.isCancellationRequested = true;
      this.activeScanToken = null;
    }
    for (const [, entry] of this.activeRequests) {
      entry.controller.abort();
    }
    this.activeRequests.clear();
    this.listeners.clear();
  }
}

export type { HttpMethod };
