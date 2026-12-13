import { randomUUID } from "node:crypto";
import {
  AiAnalysisTargetKind,
  AiDiagnosticInput,
  AiErrorCode,
  AiFailureAnalysisResult,
  AiManualResponseSnapshot,
  AiProvider,
  AiProviderStatus,
} from "../types/ai";
import {
  AuthenticationConfiguration,
  AuthSecretStatus,
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  HttpMethod,
  HttpResponse,
  OpenApiSecuritySchemeRef,
  RequestConfiguration,
  RequestExecutionError,
} from "../types/api";
import {
  DashboardSectionId,
  DiscoveryPhaseStatus,
  ExtensionViewState,
  HostToWebviewMessage,
  ManualAnalysisCandidateView,
  PublicAiActiveJobView,
  PublicAiAnalysisResultView,
  PublicAiExtensionState,
  PublicAiModelOption,
  PublicAiPreparedPreview,
  PublicAiPreparedTargetView,
  SecurityScanViewSummary,
  TestCaseViewItem,
  TestRunViewSummary,
  validateWebviewToHostMessage,
} from "../types/messages";
import {
  PersistedSecurityScanRecord,
  SecurityCheckCategory,
  SecurityFinding,
  SecurityScanSummary,
} from "../types/security";
import {
  GeneratedTestCase,
  TestGenerationDiagnostic,
  TestGenerationSummary,
  TestRunScope,
  TestRunSummary,
} from "../types/testing";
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
import { planSecurityChecks } from "./security-checks";
import {
  MAX_SECURITY_HTTP_REQUESTS,
  SecurityScanRunner,
} from "./security-runner";
import { calculateObservedSecurityScore } from "./security-score";
import {
  EndpointSignature,
  SecurityStorageService,
  buildEndpointSecurityFingerprint,
  reconstructSecurityFinding,
} from "./security-storage";
import { generateDeterministicTests } from "./test-generator";
import {
  AutomatedTestRunner,
  MAX_EXECUTABLE_CASES_PER_RUN,
} from "./test-runner";
import { TestStorageService } from "./test-storage";
import {
  AiConsentAuthority,
  AiFailureAnalyzer,
  DEFAULT_RETRY_BASE_MS,
  DEFAULT_RETRY_MAX_MS,
  MAX_AI_ANALYSIS_DEADLINE_MS,
} from "./ai-analyzer";
import { AiAnalysisCache } from "./ai-cache";
import { AiCredentialService, normalizeGeminiModelId } from "./ai-credentials";
import { GEMINI_API_HOSTNAME, GeminiAiProvider } from "./ai-provider";

const BASE_URL_STORAGE_KEY = "reqly.baseUrl";
const AUTH_STATUSES_STORAGE_KEY = "reqly.authStatuses";
const AI_SELECTED_MODEL_STORAGE_KEY = "reqly.ai.gemini.selectedModel";
const MAX_MANUAL_AI_SNAPSHOTS = 10;
const MAX_AI_SESSION_HISTORY_ITEMS = 15;
const MAX_AI_SESSION_HISTORY_BYTES = 256 * 1024;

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
  private readonly testRunner: AutomatedTestRunner;
  private readonly testStorage: TestStorageService;
  private readonly securityRunner: SecurityScanRunner;
  private readonly securityStorage: SecurityStorageService;
  private readonly listeners = new Set<(message: HostToWebviewMessage) => void>();

  private workspaceScopeId: string;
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

  // Phase 3F host-owned authoritative test & security state
  private hostGeneratedTests: GeneratedTestCase[] = [];
  private configuredTestInputsByEndpoint: Record<string, Record<string, string>> = {};
  private endpointAuthPolicies: Record<string, "required" | "public"> = {};
  private sensitiveEndpointIds = new Set<string>();
  private activeBackgroundJob: {
    kind: "automated-tests" | "security-scan";
    jobId: string;
    generation: number;
    origin: string;
    controller: AbortController;
  } | null = null;
  private jobGeneration = 0;

  // Phase 4E host-owned authoritative AI subsystem
  private readonly aiCredentialService: AiCredentialService;
  private readonly aiProvider: AiProvider;
  private readonly aiConsentAuthority: AiConsentAuthority;
  private readonly aiCache: AiAnalysisCache;
  private readonly aiAnalyzer: AiFailureAnalyzer;

  private readonly manualAnalysisSnapshots = new Map<
    string,
    {
      workspaceScope: string;
      endpointId?: string;
      snapshot: AiManualResponseSnapshot;
    }
  >();
  private readonly preparedTargetViews = new Map<
    string,
    {
      targetView: PublicAiPreparedTargetView;
      targetStillValid: () => boolean;
      forceRefresh?: boolean;
      runId?: string;
      scanId?: string;
    }
  >();
  private aiAvailableModels: PublicAiModelOption[] = [];
  private aiLastError: { code: AiErrorCode | string; message: string } | undefined;
  private aiActiveModelOp: {
    seq: number;
    kind: "discover" | "verify";
    controller: AbortController;
  } | null = null;
  private aiModelOpSequence = 0;
  private aiActiveJob: PublicAiActiveJobView | undefined;
  private aiSessionHistory: PublicAiAnalysisResultView[] = [];
  private aiSelectedSessionAnalysisId: string | undefined;
  private aiActivePreparedId: string | undefined;
  private aiConsentInFlight: {
    opToken: number;
    preparedId: string;
    targetKind: AiAnalysisTargetKind;
    invalidated: boolean;
    invalidatedReason?: string;
  } | null = null;
  private aiConsentOpSequence = 0;
  private aiActiveTargetKind: AiAnalysisTargetKind | undefined;
  private aiActiveTargetInvalidated = false;
  private aiHistoryEpoch = 0;

  constructor(
    private readonly deps: {
      env: HostEnvironmentAdapter;
      secretStore: SecretStore;
      historyStorage: HistoryStorageBackend;
      logger: HostControllerLogger;
      aiDeps?: {
        provider?: AiProvider;
        requireVerifiedModel?: boolean;
        deadlineMs?: number;
        retryBaseMs?: number;
        retryMaxMs?: number;
        nowFn?: () => number;
        sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
      };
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
    this.testRunner = new AutomatedTestRunner({
      httpExecutor: this.executor,
      securityContext,
      authResolver: this.authResolver,
    });
    this.testStorage = new TestStorageService(deps.historyStorage);
    this.securityRunner = new SecurityScanRunner({
      httpExecutor: this.executor,
      securityContext,
      authResolver: this.authResolver,
    });
    this.securityStorage = new SecurityStorageService(deps.historyStorage);

    // Phase 4E: Initialize single host-owned AI subsystem cleanly without any network calls
    this.aiCredentialService = new AiCredentialService(deps.secretStore, () => {
      this.handleAiCredentialStateInvalidated();
    });
    try {
      const savedModel = deps.env.getMetadata<unknown>(AI_SELECTED_MODEL_STORAGE_KEY);
      if (typeof savedModel === "string") {
        this.aiCredentialService.setSelectedModel("gemini", savedModel);
        this.aiCredentialService.invalidateVerification("gemini");
      }
    } catch {
      // Malformed non-secret metadata never breaks activation
    }

    const aiSecurityContext = {
      isWorkspaceTrusted: () => this.deps.env.isWorkspaceTrusted(),
    };
    this.aiProvider =
      deps.aiDeps?.provider ??
      new GeminiAiProvider({
        credentialService: this.aiCredentialService,
        securityContext: aiSecurityContext,
      });
    this.aiConsentAuthority = new AiConsentAuthority(deps.aiDeps?.nowFn);
    this.aiCache = new AiAnalysisCache({
      nowFn: deps.aiDeps?.nowFn,
    });
    this.aiAnalyzer = new AiFailureAnalyzer({
      provider: this.aiProvider,
      credentialService: this.aiCredentialService,
      consentAuthority: this.aiConsentAuthority,
      cache: this.aiCache,
      securityContext: aiSecurityContext,
      logger: deps.logger,
      requireVerifiedModel: deps.aiDeps?.requireVerifiedModel ?? true,
      deadlineMs: deps.aiDeps?.deadlineMs ?? MAX_AI_ANALYSIS_DEADLINE_MS,
      retryBaseMs: deps.aiDeps?.retryBaseMs ?? DEFAULT_RETRY_BASE_MS,
      retryMaxMs: deps.aiDeps?.retryMaxMs ?? DEFAULT_RETRY_MAX_MS,
      nowFn: deps.aiDeps?.nowFn,
      sleepFn: deps.aiDeps?.sleepFn,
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
      activeSection: "request-builder",
      generatedTests: [],
      testGenerationDiagnostics: [],
      configuredTestInputsByEndpoint: {},
      testRunHistory: [],
      securityScore: calculateObservedSecurityScore(null),
      securityScanHistory: [],
      endpointAuthPolicies: {},
      sensitiveEndpointIds: [],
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
      activeJob: this.state.activeJob ? { ...this.state.activeJob } : undefined,
      generatedTests: this.state.generatedTests ? [...this.state.generatedTests] : [],
      testGenerationDiagnostics: this.state.testGenerationDiagnostics
        ? [...this.state.testGenerationDiagnostics]
        : [],
      configuredTestInputsByEndpoint: { ...this.configuredTestInputsByEndpoint },
      testRunHistory: this.state.testRunHistory ? [...this.state.testRunHistory] : [],
      securityScanHistory: this.state.securityScanHistory
        ? [...this.state.securityScanHistory]
        : [],
      endpointAuthPolicies: { ...this.endpointAuthPolicies },
      sensitiveEndpointIds: Array.from(this.sensitiveEndpointIds),
      aiState: this.state.aiState
        ? {
            ...this.state.aiState,
            providerConfig: {
              ...this.state.aiState.providerConfig,
              availableModels: [...this.state.aiState.providerConfig.availableModels],
              lastError: this.state.aiState.providerConfig.lastError
                ? { ...this.state.aiState.providerConfig.lastError }
                : undefined,
            },
            preparedPreview: this.state.aiState.preparedPreview
              ? {
                  ...this.state.aiState.preparedPreview,
                  target: { ...this.state.aiState.preparedPreview.target },
                  evidenceCatalog: [...this.state.aiState.preparedPreview.evidenceCatalog],
                }
              : undefined,
            activeJob: this.state.aiState.activeJob
              ? { ...this.state.aiState.activeJob }
              : undefined,
            latestResult: this.state.aiState.latestResult
              ? { ...this.state.aiState.latestResult }
              : undefined,
            sessionHistory: [...this.state.aiState.sessionHistory],
            lastError: this.state.aiState.lastError
              ? { ...this.state.aiState.lastError }
              : undefined,
          }
        : undefined,
      latestManualAnalysisCandidate: this.state.latestManualAnalysisCandidate
        ? { ...this.state.latestManualAnalysisCandidate }
        : undefined,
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
        this.reloadTestHistoryInternal(),
        this.reloadSecurityStateInternal(),
        this.refreshAiStateProjection(),
      ]);
      this.syncGeneratedTestsProjection();
    } else {
      await this.refreshAiStateProjection();
      this.syncGeneratedTestsProjection();
    }
    return this.getStateSnapshot();
  }

  public async notifyWorkspaceContextChanged(): Promise<void> {
    const nextScope = this.deps.env.getWorkspaceScopeId();
    const workspaceChanged = nextScope !== this.workspaceScopeId;
    const wasTrusted = this.state.workspaceTrusted;
    this.refreshWorkspaceContext();

    if (workspaceChanged || (wasTrusted && !this.state.workspaceTrusted)) {
      this.jobGeneration += 1;
      this.cancelActiveBackgroundJobInternal(
        workspaceChanged
          ? "Workspace folders changed."
          : "Workspace trust was revoked."
      );
      this.cancelAiOperationsInternal(
        workspaceChanged
          ? "Workspace folders changed."
          : "Workspace trust was revoked."
      );
      for (const [, entry] of this.activeRequests) {
        entry.controller.abort();
      }
      this.activeRequests.clear();
      this.state = { ...this.state, activeRequestId: undefined, activeJob: undefined };
    }

    if (workspaceChanged) {
      this.workspaceScopeId = nextScope;
      this.hostGeneratedTests = [];
      this.configuredTestInputsByEndpoint = {};
      this.endpointAuthPolicies = {};
      this.sensitiveEndpointIds.clear();
      this.manualAnalysisSnapshots.clear();
      this.aiSessionHistory = [];
      this.aiSelectedSessionAnalysisId = undefined;
      this.aiLastError = undefined;
      this.state = {
        ...this.state,
        generatedTests: [],
        testGenerationSummary: undefined,
        testGenerationDiagnostics: [],
        configuredTestInputsByEndpoint: {},
        latestTestRun: undefined,
        selectedHistoricalTestRunId: undefined,
        latestSecurityScan: undefined,
        securityScore: calculateObservedSecurityScore(null),
        selectedHistoricalSecurityScanId: undefined,
        endpointAuthPolicies: {},
        sensitiveEndpointIds: [],
        latestManualAnalysisCandidate: undefined,
      };
      await Promise.all([
        this.reloadHistoryInternal(),
        this.reloadTestHistoryInternal(),
        this.reloadSecurityStateInternal(),
      ]);
    }

    await this.refreshAuthStatusesForOrigin();
    await this.refreshAiStateProjection();
    this.syncGeneratedTestsProjection();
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

      case "requestCurrentState":
        this.emitStateSync();
        return;

      case "openTestsView":
        this.state = { ...this.state, activeSection: "automated-tests" };
        hooks?.openDashboardPanel?.();
        this.emitStateSync();
        return;

      case "openSecurityView":
        this.state = { ...this.state, activeSection: "security" };
        hooks?.openDashboardPanel?.();
        this.emitStateSync();
        return;

      case "setDashboardSection":
        this.state = { ...this.state, activeSection: msg.payload.section };
        this.emitStateSync();
        return;

      case "selectHistoricalRun":
        await this.handleSelectHistoricalRun(msg.payload.kind, msg.payload.runId);
        return;

      case "generateTests":
        this.handleGenerateTests(msg.payload);
        return;

      case "configureTestInputs":
        this.handleConfigureTestInputs(msg.payload);
        return;

      case "runTests":
        await this.handleRunTests(msg.payload);
        return;

      case "cancelTestRun":
        this.handleCancelBackgroundJob("automated-tests");
        return;

      case "loadTestResults":
      case "loadTestHistory":
        await this.reloadTestHistoryInternal();
        this.emitStateSync();
        return;

      case "clearTestHistory":
        await this.handleClearTestHistory();
        return;

      case "runSecurityScan":
        await this.handleRunSecurityScan(msg.payload);
        return;

      case "cancelSecurityScan":
        this.handleCancelBackgroundJob("security-scan");
        return;

      case "loadSecuritySummary":
      case "loadSecurityHistory":
        await this.reloadSecurityStateInternal();
        this.emitStateSync();
        return;

      case "loadSecurityFindings":
        await this.handleLoadSecurityFindings(msg.payload?.scanId);
        return;

      case "clearSecurityHistory":
        await this.handleClearSecurityHistory();
        return;

      case "setEndpointSecurityPolicy":
        await this.handleSetEndpointSecurityPolicy(msg.payload);
        return;

      case "openAiAnalysisView":
        this.state = { ...this.state, activeSection: "ai-analysis" };
        hooks?.openDashboardPanel?.();
        await this.refreshAiStateProjection();
        this.emitStateSync();
        return;

      case "configureAiApiKey":
        await this.handleConfigureAiApiKey(msg.payload?.mode);
        return;

      case "clearAiApiKey":
        await this.handleClearAiApiKey();
        return;

      case "discoverAiModels":
        await this.handleDiscoverAiModels();
        return;

      case "selectAiModel":
        await this.handleSelectAiModel(msg.payload.model);
        return;

      case "verifyAiModel":
        await this.handleVerifyAiModel(msg.payload?.model);
        return;

      case "prepareAiAnalysis":
        await this.handlePrepareAiAnalysis(msg.payload, hooks);
        return;

      case "confirmAiAnalysis":
        await this.handleConfirmAiAnalysis(msg.payload);
        return;

      case "declineAiAnalysis":
        await this.handleDeclineAiAnalysis(msg.payload.preparedId);
        return;

      case "cancelAiAnalysis":
        this.handleCancelAiAnalysis();
        return;

      case "clearAiCache":
        await this.handleClearAiCache();
        return;

      case "selectAiSessionResult":
        await this.handleSelectAiSessionResult(msg.payload.analysisId);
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

      await this.reloadSecurityStateInternal();
      this.syncGeneratedTestsProjection();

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

    await this.reloadSecurityStateInternal();
    this.syncGeneratedTestsProjection();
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
    const previousOrigin = new URL(this.state.baseUrl).origin;
    const nextOrigin = new URL(normalized).origin;
    if (previousOrigin !== nextOrigin) {
      this.jobGeneration += 1;
      this.cancelActiveBackgroundJobInternal("Target origin changed.");
      this.cancelAiOperationsInternal("Target origin changed.");
      this.state = {
        ...this.state,
        activeJob: undefined,
        latestSecurityScan: undefined,
        selectedHistoricalSecurityScanId: undefined,
        securityScore: calculateObservedSecurityScore(null),
      };
    }

    await this.deps.env.setMetadata(BASE_URL_STORAGE_KEY, normalized);

    this.state = {
      ...this.state,
      baseUrl: normalized,
      requestConfig: {
        ...this.state.requestConfig,
        baseUrl: normalized,
      },
    };

    await Promise.all([
      this.refreshAuthStatusesForOrigin(),
      this.reloadSecurityStateInternal(),
      this.refreshAiStateProjection(),
    ]);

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

    this.syncGeneratedTestsProjection();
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
    this.syncGeneratedTestsProjection();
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
    this.syncGeneratedTestsProjection();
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
    this.syncGeneratedTestsProjection();
    this.emitStateSync();
  }

  private async handleExecuteRequest(
    requestId: string,
    rawConfig: RequestConfiguration
  ): Promise<void> {
    if (this.activeBackgroundJob) {
      const error: RequestExecutionError = {
        requestId,
        code: "CONCURRENCY_LIMIT",
        message: `Manual requests are temporarily blocked while a background ${
          this.activeBackgroundJob.kind === "automated-tests"
            ? "automated test run"
            : "security scan"
        } is active. Cancel or wait for it to finish.`,
        cancelled: false,
      };
      this.emit({ type: "requestFailed", payload: { error } });
      return;
    }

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
          let manualCandidate: ManualAnalysisCandidateView | undefined;
          if (result.response.status >= 400) {
            manualCandidate = this.recordManualAnalysisSnapshot({
              endpointId: snapshotConfig.endpointId,
              method: snapshotConfig.method,
              pathTemplate: snapshotConfig.path,
              status: result.response.status,
              latencyMs: result.response.latencyMs,
              sizeBytes: result.response.sizeBytes,
              contentType: result.response.contentType,
              truncated: Boolean(result.response.truncated),
              redirected: Boolean(result.response.redirected),
            });
          }
          this.state = {
            ...this.state,
            activeRequestId:
              this.state.activeRequestId === requestId
                ? undefined
                : this.state.activeRequestId,
            lastResponse: result.response,
            lastResponseEndpointId: snapshotConfig.endpointId,
            lastRequestError: undefined,
            latestManualAnalysisCandidate: manualCandidate,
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
          const manualCandidate = !result.error.cancelled
            ? this.recordManualAnalysisSnapshot({
                endpointId: snapshotConfig.endpointId,
                method: snapshotConfig.method,
                pathTemplate: snapshotConfig.path,
                status: 0,
                latencyMs: result.error.latencyMs ?? 0,
                sizeBytes: 0,
                contentType: undefined,
                truncated: false,
                transportErrorCode: result.error.code,
              })
            : undefined;
          this.state = {
            ...this.state,
            activeRequestId:
              this.state.activeRequestId === requestId
                ? undefined
                : this.state.activeRequestId,
            lastRequestError: result.error,
            latestManualAnalysisCandidate: manualCandidate,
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
    if (this.state.history.length === 0 && this.manualAnalysisSnapshots.size === 0) {
      return;
    }

    const confirmed = await this.deps.env.confirmModal({
      message: "Clear local request history for this workspace?",
      detail: `Removes ${this.state.history.length} sanitized history entry(ies) and any prepared manual response AI snapshots from extension storage.`,
      confirmLabel: "Clear History",
    });
    if (!confirmed) {
      return;
    }

    await this.historyService.clearHistory(this.workspaceScopeId);
    await this.reloadHistoryInternal();
    this.invalidateManualAiStateInternal();
    await this.refreshAiStateProjection();
    this.emit({ type: "historyUpdated", payload: { history: [] } });
    this.emitStateSync();
  }

  public notifyDashboardPanelDisposed(): void {
    if (this.disposed) {
      return;
    }
    if (this.aiConsentInFlight) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason =
        "AI Analysis dashboard panel was closed while confirmation was pending.";
    }
    this.aiAnalyzer.invalidateAllPrepared();
    this.preparedTargetViews.clear();
    this.aiActivePreparedId = undefined;
    if (this.state.aiState) {
      this.state = {
        ...this.state,
        aiState: {
          ...this.state.aiState,
          preparedPreview: undefined,
        },
      };
    }
    void this.refreshAiStateProjection().then(() => {
      if (!this.disposed) {
        this.emitStateSync();
      }
    });
  }

  public dispose(): void {
    this.disposed = true;
    this.jobGeneration += 1;
    this.aiConsentOpSequence += 1;
    if (this.aiConsentInFlight) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason = "Extension disposed.";
      this.aiConsentInFlight = null;
    }
    this.cancelActiveBackgroundJobInternal("Extension disposed.");
    this.cancelAiOperationsInternal("Extension disposed.");
    this.aiAnalyzer.dispose();
    this.aiConsentAuthority.clear();
    this.aiCache.clear();
    this.manualAnalysisSnapshots.clear();
    this.preparedTargetViews.clear();
    this.aiSessionHistory = [];
    this.aiAvailableModels = [];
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

  // ============================================================================
  // Phase 3F: Automated Testing & Security Coordination Helpers
  // ============================================================================

  private cancelActiveBackgroundJobInternal(reason: string): void {
    if (!this.activeBackgroundJob) return;
    this.deps.logger.info(
      `Cancelling active job (${this.activeBackgroundJob.kind}): ${reason}`
    );
    this.activeBackgroundJob.controller.abort();
    if (this.state.activeJob) {
      this.state = {
        ...this.state,
        activeJob: { ...this.state.activeJob, status: "cancelling" },
      };
    }
  }

  private handleCancelBackgroundJob(
    kind: "automated-tests" | "security-scan"
  ): void {
    if (!this.activeBackgroundJob || this.activeBackgroundJob.kind !== kind) {
      return;
    }
    this.cancelActiveBackgroundJobInternal("Requested by user.");
    this.emitStateSync();
  }

  private getCurrentEndpointSignatures(): Map<string, EndpointSignature> {
    const map = new Map<string, EndpointSignature>();
    for (const ep of this.state.endpoints) {
      map.set(ep.id, {
        endpointId: ep.id,
        method: ep.method,
        path: ep.path,
        fingerprint: buildEndpointSecurityFingerprint(
          ep,
          this.endpointAuthPolicies[ep.id]
        ),
      });
    }
    return map;
  }

  private isSupportedSingleScheme(scheme: OpenApiSecuritySchemeRef): boolean {
    if (scheme.type === "http") {
      const lower = scheme.scheme?.toLowerCase();
      return lower === "bearer" || lower === "basic";
    }
    if (scheme.type === "apiKey") {
      return scheme.in === "header" || scheme.in === "query";
    }
    return false;
  }

  private schemeMatchesSecretStatus(
    scheme: OpenApiSecuritySchemeRef,
    status: AuthSecretStatus
  ): boolean {
    if (!status.hasSecret) return false;
    if (scheme.type === "http") {
      const lower = scheme.scheme?.toLowerCase();
      if (lower === "bearer") return status.type === "bearer";
      if (lower === "basic") return status.type === "basic" && Boolean(status.username);
      return false;
    }
    if (scheme.type === "apiKey") {
      if (status.type !== "apiKey") return false;
      if (scheme.in !== status.location) return false;
      if (
        scheme.headerOrParamName &&
        status.headerName &&
        scheme.headerOrParamName.toLowerCase() !== status.headerName.toLowerCase()
      ) {
        return false;
      }
      return true;
    }
    return false;
  }

  private getAvailableOriginSecretStatuses(): AuthSecretStatus[] {
    const currentOrigin = new URL(this.state.baseUrl).origin;
    const validForOrigin = this.state.authSecretStatuses.filter(
      (s) => s.hasSecret && (!s.targetOrigin || s.targetOrigin === currentOrigin)
    );
    const activeAuth = this.state.requestConfig.auth;
    if (activeAuth.type !== "none") {
      const selected = validForOrigin.find(
        (s) => s.scopeKey === activeAuth.secretKeyId
      );
      if (selected) {
        return [selected];
      }
      // If requestConfig references a secret missing in this origin/SecretStorage, don't fake readiness
      return [];
    }
    return validForOrigin;
  }

  private evaluateTestCaseAuthReadiness(
    tc: GeneratedTestCase
  ): "not-required" | "configured" | "missing" | "unsupported" {
    if (!tc.request.useConfiguredAuth) {
      return "not-required";
    }

    const endpoint = this.state.endpoints.find((e) => e.id === tc.endpointId);
    const alternatives = endpoint?.openapiContract?.securityAlternatives ?? [];
    const hasGeneratedAuthMissing = tc.missingRequiredInputs.some(
      (m) => m.kind === "auth-credential"
    );

    if (alternatives.length > 0) {
      if (alternatives.some((group) => group.length === 0)) {
        return "not-required";
      }
      const anySingleSupported = alternatives.some(
        (group) => group.length === 1 && this.isSupportedSingleScheme(group[0])
      );
      if (!anySingleSupported) {
        return "unsupported";
      }
      const available = this.getAvailableOriginSecretStatuses();
      const matched = available.some((status) =>
        alternatives.some(
          (group) =>
            group.length === 1 && this.schemeMatchesSecretStatus(group[0], status)
        )
      );
      return matched ? "configured" : "missing";
    }

    if (!hasGeneratedAuthMissing) {
      return "not-required";
    }

    return this.getAvailableOriginSecretStatuses().length > 0
      ? "configured"
      : "missing";
  }

  private syncGeneratedTestsProjection(): void {
    if (this.hostGeneratedTests.length === 0) {
      return;
    }

    const validEndpointIds = new Set(this.state.endpoints.map((e) => e.id));
    if (validEndpointIds.size > 0) {
      this.hostGeneratedTests = this.hostGeneratedTests.filter((t) =>
        validEndpointIds.has(t.endpointId)
      );
    }

    const projected = this.hostGeneratedTests.map((t) => this.toTestCaseViewItem(t));
    const existing = this.state.testGenerationSummary;
    const byCategory = existing?.byCategory ?? {
      "valid-baseline": 0,
      "smoke-inferred": 0,
      "missing-required-query": 0,
      "missing-required-header": 0,
      "invalid-param-type": 0,
      "invalid-enum-value": 0,
      "missing-body-field": 0,
      "invalid-body-field-type": 0,
      "missing-auth": 0,
      "invalid-auth": 0,
      "boundary-numeric-violation": 0,
      "boundary-string-violation": 0,
    };

    const nextSummary: TestGenerationSummary = {
      totalEndpointsProcessed: new Set(projected.map((t) => t.endpointId)).size,
      totalTestsGenerated: projected.length,
      readyForExecutionCount: projected.filter((t) => t.readyForExecution).length,
      requiresConfigurationCount: projected.filter((t) => t.requiresConfiguration)
        .length,
      mutatingMethodTestCount: projected.filter((t) => t.mutatingMethod).length,
      confirmedConfidenceCount: projected.filter((t) => t.confidence === "confirmed")
        .length,
      inferredConfidenceCount: projected.filter((t) => t.confidence === "inferred")
        .length,
      truncated: existing?.truncated ?? false,
      byCategory,
    };

    this.state = {
      ...this.state,
      generatedTests: projected,
      testGenerationSummary: nextSummary,
    };
  }

  private toTestCaseViewItem(tc: GeneratedTestCase): TestCaseViewItem {
    const configured = this.configuredTestInputsByEndpoint[tc.endpointId];
    const authReadiness = this.evaluateTestCaseAuthReadiness(tc);
    const effectiveMissing =
      authReadiness === "configured"
        ? tc.missingRequiredInputs.filter((m) => m.kind !== "auth-credential")
        : tc.missingRequiredInputs;
    const effectiveRequiresConfig = effectiveMissing.length > 0;
    return {
      id: tc.id,
      endpointId: tc.endpointId,
      method: tc.method,
      pathTemplate: tc.path,
      name: tc.name,
      description: tc.description,
      category: tc.category,
      variant: tc.variant,
      confidence: tc.confidence,
      mutatingMethod: tc.mutatingMethod,
      requiresExecutionAuthorization: tc.requiresExecutionAuthorization,
      requiresConfiguration: effectiveRequiresConfig,
      readyForExecution: !effectiveRequiresConfig,
      authReadiness,
      missingRequiredInputs: effectiveMissing,
      unsupportedMetadata: tc.unsupportedMetadata,
      contractWarnings: tc.contractWarnings,
      hasConfiguredInputs: Boolean(
        configured && Object.keys(configured).length > 0
      ),
      assertions: tc.assertions.map((a) => ({
        id: a.id,
        type: a.type,
        provenance: a.provenance,
        strict: a.strict,
        description: a.description,
        partialValidation: a.partialValidation,
      })),
    };
  }

  private toTestRunViewSummary(
    run: TestRunSummary,
    isHistorical = false
  ): TestRunViewSummary {
    const validIds = new Set(this.state.endpoints.map((e) => e.id));
    const staleEndpointIds = Array.from(
      new Set(
        run.results
          .map((r) => r.endpointId)
          .filter((epId) => !validIds.has(epId))
      )
    );
    return {
      runId: run.runId,
      scope: run.scope,
      workspaceFolder: run.workspaceFolder,
      targetOrigin: run.targetOrigin,
      status: run.status,
      startedAt: run.startedAt,
      completedAt: run.completedAt,
      durationMs: run.durationMs,
      allowMutatingMethods: run.allowMutatingMethods,
      totalSelected: run.totalSelected,
      totalExecutableLimitReached: run.totalExecutableLimitReached,
      counts: { ...run.counts },
      diagnostics: [...run.diagnostics],
      results: [...run.results],
      isHistorical,
      staleEndpointIds,
    };
  }

  private toSecurityScanViewFromLive(
    scan: SecurityScanSummary
  ): SecurityScanViewSummary {
    const scoreSummary = calculateObservedSecurityScore(scan);
    return {
      scanId: scan.scanId,
      scope: scan.scope,
      workspaceFolder: scan.workspaceFolder,
      targetOrigin: scan.targetOrigin,
      status: scan.status,
      startedAt: scan.startedAt,
      completedAt: scan.completedAt,
      durationMs: scan.durationMs,
      allowMutatingMethods: scan.allowMutatingMethods,
      planTruncated: scan.planTruncated,
      budgetTruncated: scan.budgetTruncated,
      scopeUnknown: Boolean(scan.scopeUnknown),
      httpRequestsUsed: scan.httpRequestsUsed,
      httpRequestBudget: scan.httpRequestBudget,
      counts: scan.counts,
      results: scan.results.map((r) => ({
        planId: r.planId,
        checkId: r.checkId,
        category: r.category,
        endpointId: r.endpointId,
        method: r.method,
        pathTemplate: r.pathTemplate,
        outcome: r.outcome,
        executedNetworkRequest: r.executedNetworkRequest,
        conclusive: r.conclusive,
        severity: r.severity,
        confidence: r.confidence,
        evidenceCodes: [...r.evidenceCodes],
        httpStatus: r.httpStatus,
        transportErrorCode: r.transportErrorCode,
        durationMs: r.durationMs,
      })),
      findings: [...scan.findings],
      diagnostics: [...scan.diagnostics],
      scoreSummary,
      stale: false,
      isHistorical: false,
    };
  }

  private toSecurityScanViewFromPersisted(
    record: PersistedSecurityScanRecord,
    isHistorical = true
  ): SecurityScanViewSummary {
    const reconstructed: SecurityFinding[] = record.findings.map(
      reconstructSecurityFinding
    );
    return {
      scanId: record.scanId,
      scope: record.scope,
      workspaceFolder: record.workspaceFolder,
      targetOrigin: record.targetOrigin,
      status: record.status,
      startedAt: record.startedAt,
      completedAt: record.completedAt,
      durationMs: record.durationMs,
      allowMutatingMethods: record.allowMutatingMethods,
      planTruncated: record.planTruncated,
      budgetTruncated: record.budgetTruncated,
      scopeUnknown: record.scopeUnknown,
      httpRequestsUsed: record.httpRequestsUsed,
      httpRequestBudget: record.httpRequestBudget,
      counts: record.counts,
      results: [...record.results],
      findings: reconstructed,
      diagnostics: record.diagnosticCodes.map((code) => ({
        code,
        severity: "info",
        message: `Historical scan recorded diagnostic ${code}.`,
      })),
      scoreSummary: record.scoreSummary,
      stale: record.stale,
      isHistorical,
      findingsTruncated: record.findingsTruncated,
      checkResultsTruncated: record.checkResultsTruncated,
    };
  }

  private async reloadTestHistoryInternal(): Promise<void> {
    const validIds = new Set(this.state.endpoints.map((e) => e.id));
    const persisted = await this.testStorage.loadState(
      this.workspaceScopeId,
      validIds.size > 0 ? validIds : undefined
    );
    this.state = {
      ...this.state,
      testRunHistory: persisted.runs,
    };
  }

  private async reloadSecurityStateInternal(): Promise<void> {
    const currentOrigin = new URL(this.state.baseUrl).origin;
    const sigs =
      this.state.endpoints.length > 0
        ? this.getCurrentEndpointSignatures()
        : undefined;
    const [latest, history] = await Promise.all([
      this.securityStorage.loadLatestScanForTarget(
        this.workspaceScopeId,
        currentOrigin,
        undefined,
        sigs
      ),
      this.securityStorage.loadScanHistory(this.workspaceScopeId, {
        targetOrigin: currentOrigin,
        endpointSignatures: sigs,
      }),
    ]);

    const selectedScan = latest.scan;
    this.state = {
      ...this.state,
      securityScanHistory: history.scans,
      latestSecurityScan: selectedScan
        ? this.toSecurityScanViewFromPersisted(selectedScan, true)
        : undefined,
      securityScore: selectedScan
        ? selectedScan.scoreSummary
        : calculateObservedSecurityScore(null),
      selectedHistoricalSecurityScanId: selectedScan?.scanId,
    };
  }

  private resolveTargetEndpointsForScope(
    scope: "endpoint" | "selected" | "workspace",
    endpointId?: string,
    endpointIds?: string[]
  ): { ok: true; endpoints: DiscoveredEndpoint[] } | { ok: false; message: string } {
    if (this.state.endpoints.length === 0) {
      return {
        ok: false,
        message: "No endpoints discovered yet. Scan workspace or import an OpenAPI spec first.",
      };
    }

    if (scope === "endpoint") {
      const targetId = endpointId ?? this.state.selectedEndpointId;
      if (!targetId) {
        return { ok: false, message: "No endpoint is currently selected." };
      }
      const match = this.state.endpoints.find((e) => e.id === targetId);
      if (!match) {
        return {
          ok: false,
          message: `Endpoint "${targetId}" is stale or missing from discovered catalog.`,
        };
      }
      return { ok: true, endpoints: [match] };
    }

    if (scope === "selected") {
      if (!endpointIds || endpointIds.length === 0) {
        return {
          ok: false,
          message: "Select at least one endpoint for scoped execution.",
        };
      }
      const resolved: DiscoveredEndpoint[] = [];
      for (const id of endpointIds) {
        const match = this.state.endpoints.find((e) => e.id === id);
        if (!match) {
          return {
            ok: false,
            message: `Referenced endpoint "${id}" is not in the current catalog.`,
          };
        }
        resolved.push(match);
      }
      return { ok: true, endpoints: resolved };
    }

    return { ok: true, endpoints: [...this.state.endpoints] };
  }

  private handleGenerateTests(payload: {
    scope: "endpoint" | "selected" | "workspace";
    endpointIds?: string[];
  }): void {
    const resolved = this.resolveTargetEndpointsForScope(
      payload.scope,
      payload.scope === "endpoint" ? payload.endpointIds?.[0] : undefined,
      payload.endpointIds
    );
    if (!resolved.ok) {
      this.emit({
        type: "error",
        payload: { code: "INVALID_REQUEST", message: resolved.message },
      });
      return;
    }

    const genResult = generateDeterministicTests(resolved.endpoints, {
      configuredInputsByEndpoint: this.configuredTestInputsByEndpoint,
    });

    if (payload.scope === "workspace") {
      this.hostGeneratedTests = genResult.tests;
    } else {
      const targetEndpointIds = new Set(resolved.endpoints.map((e) => e.id));
      const preserved = this.hostGeneratedTests.filter(
        (t) => !targetEndpointIds.has(t.endpointId)
      );
      this.hostGeneratedTests = [...preserved, ...genResult.tests];
    }

    const projected = this.hostGeneratedTests.map((t) =>
      this.toTestCaseViewItem(t)
    );
    const summary: TestGenerationSummary = {
      totalEndpointsProcessed: resolved.endpoints.length,
      totalTestsGenerated: projected.length,
      readyForExecutionCount: projected.filter((t) => t.readyForExecution).length,
      requiresConfigurationCount: projected.filter((t) => t.requiresConfiguration)
        .length,
      mutatingMethodTestCount: projected.filter((t) => t.mutatingMethod).length,
      confirmedConfidenceCount: projected.filter((t) => t.confidence === "confirmed")
        .length,
      inferredConfidenceCount: projected.filter((t) => t.confidence === "inferred")
        .length,
      truncated: genResult.summary.truncated,
      byCategory: genResult.summary.byCategory,
    };

    this.state = {
      ...this.state,
      generatedTests: projected,
      testGenerationSummary: summary,
      testGenerationDiagnostics: genResult.diagnostics,
    };

    void this.testStorage.saveGeneratedReferences(
      this.workspaceScopeId,
      this.hostGeneratedTests,
      [
        {
          workspaceFolder: resolved.endpoints[0]?.workspaceFolder ?? "workspace",
          totalGenerated: this.hostGeneratedTests.length,
          generatedAt: genResult.generatedAt,
        },
      ]
    );

    this.emitStateSync();
  }

  private collectAuthFieldNamesForEndpoint(
    endpoint: DiscoveredEndpoint
  ): Set<string> {
    const names = new Set<string>();
    const contract = endpoint.openapiContract;
    if (contract) {
      for (const alt of contract.securityAlternatives) {
        for (const scheme of alt) {
          if (scheme.headerOrParamName) {
            names.add(scheme.headerOrParamName.trim().toLowerCase());
          }
          if (scheme.name) {
            names.add(scheme.name.trim().toLowerCase());
          }
        }
      }
      for (const param of contract.parameters) {
        if (
          param.location === "header" &&
          (param.name.toLowerCase() === "authorization" ||
            param.name.toLowerCase() === "cookie")
        ) {
          names.add(param.name.trim().toLowerCase());
        }
      }
    }
    if (this.state.requestConfig.auth.type === "apiKey") {
      names.add(this.state.requestConfig.auth.headerName.trim().toLowerCase());
    }
    return names;
  }

  private handleConfigureTestInputs(payload: {
    endpointId: string;
    inputs: Record<string, string>;
    regenerate?: boolean;
  }): void {
    const endpoint = this.state.endpoints.find((e) => e.id === payload.endpointId);
    if (!endpoint) {
      this.emit({
        type: "error",
        payload: {
          code: "INVALID_REQUEST",
          message: "Cannot configure inputs for an unknown or stale endpoint.",
        },
      });
      return;
    }

    const contractAuthFields = this.collectAuthFieldNamesForEndpoint(endpoint);
    for (const rawKey of Object.keys(payload.inputs)) {
      const normalized = rawKey.trim().toLowerCase();
      const shortName = normalized.includes(".")
        ? normalized.slice(normalized.lastIndexOf(".") + 1)
        : normalized;
      if (contractAuthFields.has(normalized) || contractAuthFields.has(shortName)) {
        this.emit({
          type: "error",
          payload: {
            code: "INVALID_REQUEST",
            message: `Input "${rawKey}" matches an authentication parameter on this endpoint. Configure credentials via SecretStorage prompts in the Authentication tab instead.`,
          },
        });
        return;
      }
    }

    this.configuredTestInputsByEndpoint = {
      ...this.configuredTestInputsByEndpoint,
      [payload.endpointId]: { ...payload.inputs },
    };

    this.state = {
      ...this.state,
      configuredTestInputsByEndpoint: { ...this.configuredTestInputsByEndpoint },
    };

    if (payload.regenerate !== false) {
      this.handleGenerateTests({
        scope: "endpoint",
        endpointIds: [payload.endpointId],
      });
      return;
    }

    this.emitStateSync();
  }

  private resolveAuthForBackgroundExecution(
    override?: AuthenticationConfiguration
  ): AuthenticationConfiguration | undefined {
    if (override && override.type !== "none") {
      return override;
    }
    if (this.state.requestConfig.auth.type !== "none") {
      return this.state.requestConfig.auth;
    }
    const firstActive = this.state.authSecretStatuses[0];
    if (!firstActive) return undefined;
    if (firstActive.type === "bearer") {
      return { type: "bearer", secretKeyId: firstActive.scopeKey };
    }
    if (firstActive.type === "basic" && firstActive.username) {
      return {
        type: "basic",
        username: firstActive.username,
        secretKeyId: firstActive.scopeKey,
      };
    }
    if (firstActive.type === "apiKey" && firstActive.headerName && firstActive.location) {
      return {
        type: "apiKey",
        headerName: firstActive.headerName,
        location: firstActive.location,
        secretKeyId: firstActive.scopeKey,
      };
    }
    return undefined;
  }

  private async handleRunTests(payload: {
    scope: TestRunScope;
    endpointId?: string;
    endpointIds?: string[];
    testIds?: string[];
    allowMutatingMethods?: boolean;
    configuredAuth?: AuthenticationConfiguration;
    maxLatencyMs?: number;
  }): Promise<void> {
    this.refreshWorkspaceContext();
    if (!this.state.workspaceTrusted) {
      this.emit({
        type: "error",
        payload: {
          code: "UNTRUSTED_WORKSPACE",
          message: "Automated test execution is disabled in untrusted workspaces.",
        },
      });
      return;
    }

    if (this.activeBackgroundJob || this.activeRequests.size > 0) {
      this.emit({
        type: "error",
        payload: {
          code: "CONCURRENT_RUN_BLOCKED",
          message:
            "Another HTTP request, test run, or security scan is already active.",
        },
      });
      return;
    }

    const baseCheck = validateLoopbackBaseUrl(this.state.baseUrl);
    if (!baseCheck.valid || !baseCheck.url) {
      this.emit({
        type: "error",
        payload: {
          code: "POLICY_VIOLATION",
          message: baseCheck.error || "Target base URL violates loopback policy.",
        },
      });
      return;
    }
    const targetOrigin = baseCheck.url.origin;

    // Select & validate test IDs against host catalog
    let selectedTests: GeneratedTestCase[];
    if (payload.scope === "single" || payload.scope === "selected") {
      const reqIds = payload.testIds ?? [];
      if (reqIds.length === 0) {
        this.emit({
          type: "error",
          payload: {
            code: "INVALID_REQUEST",
            message: "Select at least one generated test case to run.",
          },
        });
        return;
      }
      selectedTests = [];
      for (const tid of reqIds) {
        const match = this.hostGeneratedTests.find((t) => t.id === tid);
        if (!match) {
          this.emit({
            type: "error",
            payload: {
              code: "INVALID_REQUEST",
              message: `Test case "${tid}" does not belong to the active generated suite.`,
            },
          });
          return;
        }
        selectedTests.push(match);
      }
    } else if (payload.scope === "endpoint") {
      const targetEpId = payload.endpointId ?? this.state.selectedEndpointId;
      if (!targetEpId || !this.state.endpoints.some((e) => e.id === targetEpId)) {
        this.emit({
          type: "error",
          payload: {
            code: "INVALID_REQUEST",
            message: "Referenced endpoint is missing or stale in catalog.",
          },
        });
        return;
      }
      selectedTests = this.hostGeneratedTests.filter(
        (t) => t.endpointId === targetEpId
      );
    } else {
      selectedTests = [...this.hostGeneratedTests];
    }

    if (selectedTests.length === 0) {
      this.emit({
        type: "error",
        payload: {
          code: "INVALID_REQUEST",
          message: "No generated tests match the selected scope. Generate tests first.",
        },
      });
      return;
    }

    const allowMutating = Boolean(payload.allowMutatingMethods);
    const estimatedExecutable = selectedTests.filter(
      (t) => !t.mutatingMethod || allowMutating
    ).length;

    if (estimatedExecutable > MAX_EXECUTABLE_CASES_PER_RUN) {
      this.emit({
        type: "error",
        payload: {
          code: "SUITE_TOO_LARGE",
          message: `Selection contains ${estimatedExecutable} executable tests, exceeding the ${MAX_EXECUTABLE_CASES_PER_RUN}-test per-run safety cap. Select a single endpoint or smaller subset.`,
        },
      });
      return;
    }

    const generation = this.jobGeneration;
    const jobId = `job_test_${Date.now()}`;
    const abortController = new AbortController();
    this.activeBackgroundJob = {
      kind: "automated-tests",
      jobId,
      generation,
      origin: targetOrigin,
      controller: abortController,
    };

    const workspaceFolder = selectedTests[0].workspaceFolder;
    this.state = {
      ...this.state,
      activeJob: {
        kind: "automated-tests",
        jobId,
        status: "running",
        label: `Authorizing automated tests against ${targetOrigin}...`,
      },
    };
    this.emitStateSync();

    try {
      // Explicit target authorization confirmation while job ownership lock prevents overlap
      const mutatingNotice = allowMutating
        ? "Mutating HTTP methods (POST/PUT/PATCH/DELETE) ARE enabled — every mutating request will still require an individual native confirmation prompt."
        : "POST/PUT/PATCH/DELETE tests are excluded by default.";
      const authorized = await this.deps.env.confirmModal({
        message: `Authorize Automated API Tests against ${targetOrigin}?`,
        detail: `Scope: ${payload.scope} (${selectedTests.length} selected, ~${estimatedExecutable} requests).\n${mutatingNotice}\nNote: Even read-only HTTP methods (GET/HEAD/OPTIONS) may trigger side effects on non-compliant servers. Confirm this target is an authorized or disposable local environment.`,
        confirmLabel: "Run Authorized Tests",
      });
      if (
        !authorized ||
        this.disposed ||
        generation !== this.jobGeneration ||
        abortController.signal.aborted
      ) {
        return;
      }

      // Re-check trust and origin after async modal confirmation
      this.refreshWorkspaceContext();
      if (
        !this.state.workspaceTrusted ||
        this.activeRequests.size > 0 ||
        new URL(this.state.baseUrl).origin !== targetOrigin
      ) {
        return;
      }

      this.state = {
        ...this.state,
        activeJob: {
          kind: "automated-tests",
          jobId,
          status: "running",
          label: `Running ${selectedTests.length} automated test(s) against ${targetOrigin}`,
        },
      };
      this.emitStateSync();

      const configuredAuth = this.resolveAuthForBackgroundExecution(
        payload.configuredAuth
      );
      const summary = await this.testRunner.runSuite({
        tests: selectedTests,
        endpoints: this.state.endpoints,
        options: {
          scope: payload.scope,
          baseUrl: this.state.baseUrl,
          workspaceId: this.workspaceScopeId,
          workspaceFolder,
          allowMutatingMethods: allowMutating,
          configuredAuth,
          maxLatencyMs: payload.maxLatencyMs,
          signal: abortController.signal,
          onProgress: (progress) => {
            if (this.disposed || generation !== this.jobGeneration) return;
            if (this.state.activeJob?.jobId === jobId) {
              this.state = {
                ...this.state,
                activeJob: { ...this.state.activeJob, testProgress: progress },
              };
            }
            this.emit({
              type: "testProgressUpdated",
              payload: { progress },
            });
          },
        },
      });

      if (this.disposed || generation !== this.jobGeneration) {
        return;
      }

      await this.testStorage.saveTestRun(this.workspaceScopeId, summary);
      await this.reloadTestHistoryInternal();

      this.state = {
        ...this.state,
        activeJob: undefined,
        latestTestRun: this.toTestRunViewSummary(summary, false),
        selectedHistoricalTestRunId: summary.runId,
      };
      this.emitStateSync();
    } catch (err: unknown) {
      if (this.disposed || generation !== this.jobGeneration) return;
      this.state = { ...this.state, activeJob: undefined };
      this.emit({
        type: "error",
        payload: {
          code: "EXECUTION_ERROR",
          message: sanitizeErrorMessage(
            err instanceof Error ? err.message : "Automated test run failed."
          ),
        },
      });
      this.emitStateSync();
    } finally {
      if (this.activeBackgroundJob?.jobId === jobId) {
        this.activeBackgroundJob = null;
        if (this.state.activeJob?.jobId === jobId) {
          this.state = { ...this.state, activeJob: undefined };
          this.emitStateSync();
        }
      }
    }
  }

  private async handleRunSecurityScan(payload: {
    scope: "endpoint" | "selected" | "workspace";
    endpointId?: string;
    endpointIds?: string[];
    categories?: SecurityCheckCategory[];
    allowMutatingMethods?: boolean;
    configuredAuth?: AuthenticationConfiguration;
  }): Promise<void> {
    this.refreshWorkspaceContext();
    if (!this.state.workspaceTrusted) {
      this.emit({
        type: "error",
        payload: {
          code: "UNTRUSTED_WORKSPACE",
          message: "Security scans are disabled in untrusted workspaces.",
        },
      });
      return;
    }

    if (this.activeBackgroundJob || this.activeRequests.size > 0) {
      this.emit({
        type: "error",
        payload: {
          code: "CONCURRENT_RUN_BLOCKED",
          message:
            "Another HTTP request, test run, or security scan is already active.",
        },
      });
      return;
    }

    const resolved = this.resolveTargetEndpointsForScope(
      payload.scope,
      payload.endpointId,
      payload.endpointIds
    );
    if (!resolved.ok) {
      this.emit({
        type: "error",
        payload: { code: "INVALID_REQUEST", message: resolved.message },
      });
      return;
    }

    const baseCheck = validateLoopbackBaseUrl(this.state.baseUrl);
    if (!baseCheck.valid || !baseCheck.url) {
      this.emit({
        type: "error",
        payload: {
          code: "POLICY_VIOLATION",
          message: baseCheck.error || "Target base URL violates loopback policy.",
        },
      });
      return;
    }
    const targetOrigin = baseCheck.url.origin;
    const allowMutating = Boolean(payload.allowMutatingMethods);
    const workspaceFolder = resolved.endpoints[0].workspaceFolder;

    const sensitiveMap: Record<string, boolean> = {};
    for (const id of this.sensitiveEndpointIds) {
      sensitiveMap[id] = true;
    }

    // Dry-run deterministic plan without network I/O to report exact scope & estimated request count
    const planPreview = planSecurityChecks(resolved.endpoints, {
      scope: payload.scope,
      baseUrl: this.state.baseUrl,
      workspaceId: this.workspaceScopeId,
      workspaceFolder,
      categories: payload.categories,
      allowMutatingMethods: allowMutating,
      configuredInputsByEndpoint: this.configuredTestInputsByEndpoint,
      endpointAuthPolicies: this.endpointAuthPolicies,
    });
    const estimatedRequests = Math.min(
      planPreview.checks.filter((c) => c.applicability === "applicable").length,
      MAX_SECURITY_HTTP_REQUESTS
    );

    const generation = this.jobGeneration;
    const jobId = `job_sec_${Date.now()}`;
    const abortController = new AbortController();
    this.activeBackgroundJob = {
      kind: "security-scan",
      jobId,
      generation,
      origin: targetOrigin,
      controller: abortController,
    };

    this.state = {
      ...this.state,
      activeJob: {
        kind: "security-scan",
        jobId,
        status: "running",
        label: `Authorizing security scan against ${targetOrigin}...`,
      },
    };
    this.emitStateSync();

    try {
      const mutatingNotice = allowMutating
        ? "Mutating HTTP methods (POST/PUT/PATCH/DELETE) ARE enabled — every mutating request requires individual native confirmation."
        : "POST/PUT/PATCH/DELETE checks are excluded by default.";
      const authorized = await this.deps.env.confirmModal({
        message: `Authorize Security Scan against ${targetOrigin}?`,
        detail: `Scope: ${payload.scope} (${resolved.endpoints.length} endpoint(s), ~${estimatedRequests} max HTTP probe(s)).\n${mutatingNotice}\nNote: Even read-only HTTP methods may have server side effects. Confirm ${targetOrigin} is an authorized or disposable local test target.`,
        confirmLabel: "Run Authorized Scan",
      });
      if (
        !authorized ||
        this.disposed ||
        generation !== this.jobGeneration ||
        abortController.signal.aborted
      ) {
        return;
      }

      this.refreshWorkspaceContext();
      if (
        !this.state.workspaceTrusted ||
        this.activeRequests.size > 0 ||
        new URL(this.state.baseUrl).origin !== targetOrigin
      ) {
        return;
      }

      this.state = {
        ...this.state,
        activeJob: {
          kind: "security-scan",
          jobId,
          status: "running",
          label: `Scanning ${resolved.endpoints.length} endpoint(s) on ${targetOrigin}`,
        },
      };
      this.emitStateSync();

      const configuredAuth = this.resolveAuthForBackgroundExecution(
        payload.configuredAuth
      );
      const summary = await this.securityRunner.runScan({
        endpoints: resolved.endpoints,
        options: {
          scope: payload.scope,
          baseUrl: this.state.baseUrl,
          workspaceId: this.workspaceScopeId,
          workspaceFolder,
          categories: payload.categories,
          allowMutatingMethods: allowMutating,
          configuredInputsByEndpoint: this.configuredTestInputsByEndpoint,
          endpointAuthPolicies: this.endpointAuthPolicies,
          configuredAuth,
          sensitiveEndpoints: sensitiveMap,
          signal: abortController.signal,
          onProgress: (progress) => {
            if (this.disposed || generation !== this.jobGeneration) return;
            if (this.state.activeJob?.jobId === jobId) {
              this.state = {
                ...this.state,
                activeJob: { ...this.state.activeJob, securityProgress: progress },
              };
            }
            this.emit({
              type: "securityProgressUpdated",
              payload: { progress },
            });
          },
        },
      });

      if (this.disposed || generation !== this.jobGeneration) {
        return;
      }

      const liveView = this.toSecurityScanViewFromLive(summary);
      await this.securityStorage.saveScan(this.workspaceScopeId, summary);

      const sigs = this.getCurrentEndpointSignatures();
      const history = await this.securityStorage.loadScanHistory(
        this.workspaceScopeId,
        { targetOrigin, endpointSignatures: sigs }
      );

      this.state = {
        ...this.state,
        activeJob: undefined,
        latestSecurityScan: liveView,
        securityScore: liveView.scoreSummary,
        securityScanHistory: history.scans,
        selectedHistoricalSecurityScanId: summary.scanId,
      };
      this.emitStateSync();
    } catch (err: unknown) {
      if (this.disposed || generation !== this.jobGeneration) return;
      this.state = { ...this.state, activeJob: undefined };
      this.emit({
        type: "error",
        payload: {
          code: "EXECUTION_ERROR",
          message: sanitizeErrorMessage(
            err instanceof Error ? err.message : "Security scan failed."
          ),
        },
      });
      this.emitStateSync();
    } finally {
      if (this.activeBackgroundJob?.jobId === jobId) {
        this.activeBackgroundJob = null;
        if (this.state.activeJob?.jobId === jobId) {
          this.state = { ...this.state, activeJob: undefined };
          this.emitStateSync();
        }
      }
    }
  }

  private async handleSelectHistoricalRun(
    kind: "test" | "security",
    runId: string
  ): Promise<void> {
    if (kind === "test") {
      await this.reloadTestHistoryInternal();
      const record = (this.state.testRunHistory ?? []).find(
        (r) => r.runId === runId
      );
      if (!record) {
        this.emit({
          type: "error",
          payload: { code: "INVALID_REQUEST", message: `Historical test run "${runId}" not found.` },
        });
        return;
      }
      const validIds = new Set(this.state.endpoints.map((e) => e.id));
      const staleEndpointIds = Array.from(
        new Set(record.results.map((r) => r.endpointId).filter((id) => !validIds.has(id)))
      );
      const historicalView: TestRunViewSummary = {
        runId: record.runId,
        scope: record.scope,
        workspaceFolder: record.workspaceFolder,
        targetOrigin: record.targetOrigin,
        status: record.status,
        startedAt: record.startedAt,
        completedAt: record.completedAt,
        durationMs: record.durationMs,
        allowMutatingMethods: record.allowMutatingMethods,
        totalSelected: record.counts.total,
        totalExecutableLimitReached: record.totalExecutableLimitReached,
        counts: record.counts,
        diagnostics: record.diagnosticCodes.map((code) => ({
          code,
          severity: "info",
          message: `Historical diagnostic: ${code}`,
        })),
        results: record.results.map((r) => ({
          testCaseId: r.testCaseId,
          endpointId: r.endpointId,
          workspaceFolder: record.workspaceFolder,
          method: r.method,
          pathTemplate: r.pathTemplate,
          category: r.category,
          variant: r.variant,
          confidence: r.confidence,
          status: r.status,
          startedAt: record.startedAt,
          completedAt: record.completedAt,
          durationMs: r.durationMs,
          httpStatus: r.httpStatus,
          httpLatencyMs: r.httpLatencyMs,
          responseSizeBytes: r.responseSizeBytes,
          skipCode: r.skipCode,
          transportErrorCode: r.transportErrorCode,
          assertionSummary: r.assertionSummary,
          assertions: r.assertions.map((a) => ({
            assertionId: a.assertionId,
            type: a.type,
            provenance: a.provenance,
            strict: a.strict,
            outcome: a.outcome,
            message: `${a.type} (${a.provenance}): ${a.outcome}`,
            diagnostics: a.diagnosticCodes.map((code) => ({
              code,
              severity: a.outcome === "failed" ? "error" : "info",
              message: code,
            })),
          })),
          diagnostics: [],
        })),
        isHistorical: true,
        staleEndpointIds,
      };
      this.state = {
        ...this.state,
        selectedHistoricalTestRunId: record.runId,
        latestTestRun: historicalView,
      };
      this.emitStateSync();
      return;
    }

    const sigs =
      this.state.endpoints.length > 0
        ? this.getCurrentEndpointSignatures()
        : undefined;
    const currentOrigin = new URL(this.state.baseUrl).origin;
    const history = await this.securityStorage.loadScanHistory(
      this.workspaceScopeId,
      { targetOrigin: currentOrigin, endpointSignatures: sigs }
    );
    const scanRecord = history.scans.find((s) => s.scanId === runId);
    if (!scanRecord) {
      this.emit({
        type: "error",
        payload: { code: "INVALID_REQUEST", message: `Historical security scan "${runId}" not found.` },
      });
      return;
    }
    this.state = {
      ...this.state,
      securityScanHistory: history.scans,
      selectedHistoricalSecurityScanId: scanRecord.scanId,
      latestSecurityScan: this.toSecurityScanViewFromPersisted(scanRecord, true),
      securityScore: scanRecord.scoreSummary,
    };
    this.emitStateSync();
  }

  private async handleLoadSecurityFindings(scanId?: string): Promise<void> {
    if (scanId) {
      await this.handleSelectHistoricalRun("security", scanId);
      return;
    }
    await this.reloadSecurityStateInternal();
    this.syncGeneratedTestsProjection();
    this.emitStateSync();
  }

  private async handleClearTestHistory(): Promise<void> {
    if ((this.state.testRunHistory?.length ?? 0) === 0 && !this.state.latestTestRun) {
      return;
    }
    const confirmed = await this.deps.env.confirmModal({
      message: "Clear automated test run history for this workspace?",
      detail:
        "Removes persisted automated test run records and references. Manual API request history is unaffected.",
      confirmLabel: "Clear Test History",
    });
    if (!confirmed) return;

    await this.testStorage.clear(this.workspaceScopeId);
    this.state = {
      ...this.state,
      testRunHistory: [],
      latestTestRun: undefined,
      selectedHistoricalTestRunId: undefined,
    };
    this.emitStateSync();
  }

  private async handleClearSecurityHistory(): Promise<void> {
    if (
      (this.state.securityScanHistory?.length ?? 0) === 0 &&
      !this.state.latestSecurityScan
    ) {
      return;
    }
    const confirmed = await this.deps.env.confirmModal({
      message: "Clear local security scan history for this workspace?",
      detail:
        "Removes persisted sanitized security scan records and findings from extension storage.",
      confirmLabel: "Clear Security History",
    });
    if (!confirmed) return;

    await this.securityStorage.clearSecurityHistory(this.workspaceScopeId);
    this.state = {
      ...this.state,
      securityScanHistory: [],
      latestSecurityScan: undefined,
      selectedHistoricalSecurityScanId: undefined,
      securityScore: calculateObservedSecurityScore(null),
    };
    this.emitStateSync();
  }

  private async handleSetEndpointSecurityPolicy(payload: {
    endpointId: string;
    authPolicy?: "required" | "public" | "auto";
    sensitive?: boolean;
  }): Promise<void> {
    if (!this.state.endpoints.some((e) => e.id === payload.endpointId)) {
      this.emit({
        type: "error",
        payload: { code: "INVALID_REQUEST", message: "Unknown endpointId." },
      });
      return;
    }

    if (payload.authPolicy !== undefined) {
      const next = { ...this.endpointAuthPolicies };
      if (payload.authPolicy === "auto") {
        delete next[payload.endpointId];
      } else {
        next[payload.endpointId] = payload.authPolicy;
      }
      this.endpointAuthPolicies = next;
    }
    if (payload.sensitive !== undefined) {
      if (payload.sensitive) {
        this.sensitiveEndpointIds.add(payload.endpointId);
      } else {
        this.sensitiveEndpointIds.delete(payload.endpointId);
      }
    }

    this.state = {
      ...this.state,
      endpointAuthPolicies: { ...this.endpointAuthPolicies },
      sensitiveEndpointIds: Array.from(this.sensitiveEndpointIds),
    };
    await this.reloadSecurityStateInternal();
    this.syncGeneratedTestsProjection();
    this.emitStateSync();
  }

  // ============================================================================
  // Phase 4E: Grounded AI Integration, Configuration, Consent & Projections
  // ============================================================================

  private recordManualAnalysisSnapshot(params: {
    endpointId?: string;
    method: HttpMethod;
    pathTemplate: string;
    status: number;
    latencyMs: number;
    sizeBytes: number;
    contentType?: string;
    truncated: boolean;
    redirected?: boolean;
    transportErrorCode?: AiManualResponseSnapshot["transportErrorCode"];
  }): ManualAnalysisCandidateView {
    const snapshotId = randomUUID();
    const capturedAt = new Date().toISOString();
    const snapshot: AiManualResponseSnapshot = {
      snapshotId,
      capturedAt,
      method: params.method,
      pathTemplate: params.pathTemplate,
      status: params.status,
      latencyMs: params.latencyMs,
      sizeBytes: params.sizeBytes,
      contentType: params.contentType,
      truncated: params.truncated,
      redirected: params.redirected,
      transportErrorCode: params.transportErrorCode,
    };
    while (this.manualAnalysisSnapshots.size >= MAX_MANUAL_AI_SNAPSHOTS) {
      const oldest = this.manualAnalysisSnapshots.keys().next().value;
      if (oldest === undefined) break;
      this.manualAnalysisSnapshots.delete(oldest);
    }
    this.manualAnalysisSnapshots.set(snapshotId, {
      workspaceScope: this.workspaceScopeId,
      endpointId: params.endpointId,
      snapshot,
    });
    return {
      snapshotId,
      endpointId: params.endpointId,
      method: params.method,
      localPath: params.pathTemplate,
      status: params.status >= 100 ? params.status : null,
      transportErrorCode: params.transportErrorCode,
      capturedAt,
    };
  }

  private invalidateManualAiStateInternal(): void {
    this.manualAnalysisSnapshots.clear();
    if (this.aiConsentInFlight?.targetKind === "manual-response") {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason =
        "Manual request history was cleared before dispatch.";
    }
    const manualPreparedIds: string[] = [];
    for (const [preparedId, meta] of this.preparedTargetViews.entries()) {
      if (meta.targetView.targetKind === "manual-response") {
        manualPreparedIds.push(preparedId);
      }
    }
    for (const preparedId of manualPreparedIds) {
      this.aiAnalyzer.discardPreparedSnapshot(preparedId);
      this.preparedTargetViews.delete(preparedId);
      if (this.aiActivePreparedId === preparedId) {
        this.aiActivePreparedId = undefined;
      }
    }
    if (
      this.aiAnalyzer.isAnalysisActive() &&
      this.aiActiveTargetKind === "manual-response"
    ) {
      this.aiActiveTargetInvalidated = true;
      this.aiAnalyzer.cancelActiveAnalysis();
      this.aiActiveJob = undefined;
    }
    this.aiCache.invalidateByTargetKind("manual-response");
    this.state = {
      ...this.state,
      latestManualAnalysisCandidate: undefined,
    };
  }

  private handleAiCredentialStateInvalidated(): void {
    this.aiModelOpSequence += 1;
    if (this.aiActiveModelOp) {
      this.aiActiveModelOp.controller.abort();
      this.aiActiveModelOp = null;
    }
    if (this.aiConsentInFlight) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason =
        "Gemini credential or model configuration changed while confirmation was pending.";
    }
    if (this.aiAnalyzer.isAnalysisActive()) {
      this.aiActiveTargetInvalidated = true;
    }
    this.aiAnalyzer.cancelActiveAnalysis();
    this.aiAnalyzer.invalidateAllPrepared();
    this.preparedTargetViews.clear();
    this.aiActivePreparedId = undefined;
    this.aiActiveJob = undefined;
    const rev = this.aiCredentialService.getCredentialRevision("gemini");
    this.aiCache.invalidateForCredentialChange("gemini", rev);
  }

  private cancelAiOperationsInternal(reason: string): void {
    this.aiModelOpSequence += 1;
    if (this.aiActiveModelOp) {
      this.aiActiveModelOp.controller.abort();
      this.aiActiveModelOp = null;
    }
    if (this.aiConsentInFlight) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason = reason;
    }
    if (this.aiAnalyzer.isAnalysisActive()) {
      this.aiActiveTargetInvalidated = true;
      this.aiAnalyzer.cancelActiveAnalysis();
      this.deps.logger.info(`Cancelled active AI operation: ${reason}`);
    }
    this.aiAnalyzer.invalidateAllPrepared();
    this.preparedTargetViews.clear();
    this.aiActivePreparedId = undefined;
    this.aiActiveJob = undefined;
  }

  private toPublicAiResultView(
    internal: AiFailureAnalysisResult,
    targetLabel: string,
    refMeta?: { runId?: string; scanId?: string }
  ): PublicAiAnalysisResultView {
    return {
      analysisId: internal.analysisId,
      targetKind: internal.target.targetKind,
      targetId: internal.target.targetId,
      runId: refMeta?.runId,
      scanId: refMeta?.scanId,
      targetLabel,
      provider: internal.provider,
      model: internal.model,
      generatedAt: internal.generatedAt,
      digestFingerprint: internal.digestFingerprint,
      cached: internal.cached,
      advisoryNotice: internal.advisoryNotice,
      deterministicEvidence: internal.deterministicEvidence.map((e) => ({
        evidenceId: e.evidenceId,
        sourceKind: e.sourceKind,
        code: e.code,
        summary: e.summary,
      })),
      analysis: {
        summary: internal.analysis.summary,
        observedEvidence: internal.analysis.observedEvidence.map((o) => ({
          evidenceId: o.evidenceId,
          sourceKind: o.sourceKind,
          code: o.code,
          summary: o.summary,
        })),
        possibleCauses: [...internal.analysis.possibleCauses],
        category: internal.analysis.category,
        confidence: internal.analysis.confidence,
        recommendedFixes: [...internal.analysis.recommendedFixes],
        verificationSteps: [...internal.analysis.verificationSteps],
        limitations: [...internal.analysis.limitations],
        advisoryNotice: internal.analysis.advisoryNotice,
      },
      usage: internal.usage
        ? {
            promptTokenCount: internal.usage.promptTokenCount,
            candidatesTokenCount: internal.usage.candidatesTokenCount,
            totalTokenCount: internal.usage.totalTokenCount,
            latencyMs: internal.usage.latencyMs,
          }
        : undefined,
    };
  }

  private pushAiSessionHistory(view: PublicAiAnalysisResultView): void {
    const deduped = this.aiSessionHistory.filter(
      (item) => item.analysisId !== view.analysisId
    );
    const next = [view, ...deduped].slice(0, MAX_AI_SESSION_HISTORY_ITEMS);
    while (
      next.length > 1 &&
      Buffer.byteLength(JSON.stringify(next), "utf8") > MAX_AI_SESSION_HISTORY_BYTES
    ) {
      next.pop();
    }
    this.aiSessionHistory = next;
    this.aiSelectedSessionAnalysisId = view.analysisId;
  }

  private async buildPublicAiState(): Promise<PublicAiExtensionState> {
    let status: AiProviderStatus;
    try {
      status = await this.aiCredentialService.getProviderStatus("gemini");
    } catch {
      status = {
        provider: "gemini",
        hasApiKey: false,
        selectedModel: this.aiCredentialService.getSelectedModel("gemini"),
        modelStatus: "unverified",
        credentialRevision: "",
      };
    }

    let preparedPreview: PublicAiPreparedPreview | undefined;
    if (this.aiActivePreparedId) {
      const prepared = this.aiAnalyzer.getPreparedSnapshot(this.aiActivePreparedId);
      const targetMeta = this.preparedTargetViews.get(this.aiActivePreparedId);
      if (prepared && targetMeta) {
        preparedPreview = {
          preparedId: prepared.preparedId,
          provider: prepared.provider,
          model: prepared.model,
          destinationHost: GEMINI_API_HOSTNAME,
          target: { ...targetMeta.targetView },
          digestFingerprint: prepared.promptPackage.digestFingerprint,
          promptSchemaVersion: prepared.promptPackage.promptSchemaVersion,
          contextPreviewJson: prepared.promptPackage.contextPreview,
          evidenceCatalog: prepared.promptPackage.evidenceCatalog.map((e) => ({
            evidenceId: e.evidenceId,
            sourceKind: e.sourceKind,
            code: e.code,
            summary: e.summary,
          })),
          systemInstruction: prepared.promptPackage.systemInstruction,
          exactUserPrompt: prepared.promptPackage.userPrompt,
          totalPromptBytes: prepared.promptPackage.totalPromptBytes,
          truncated: prepared.promptPackage.truncated,
          forceRefresh: targetMeta.forceRefresh,
          createdAt: prepared.createdAt,
          expiresAt: prepared.expiresAt,
        };
      } else {
        this.preparedTargetViews.delete(this.aiActivePreparedId);
        this.aiActivePreparedId = undefined;
      }
    }

    const latestResult =
      this.aiSessionHistory.find(
        (item) => item.analysisId === this.aiSelectedSessionAnalysisId
      ) ?? this.aiSessionHistory[0];

    return {
      providerConfig: {
        provider: "gemini",
        hasApiKey: status.hasApiKey,
        selectedModel: status.selectedModel,
        modelStatus: status.modelStatus,
        availableModels: this.aiAvailableModels.map((m) => ({ ...m })),
        isDiscoveringModels: this.aiActiveModelOp?.kind === "discover",
        isVerifyingModel: this.aiActiveModelOp?.kind === "verify",
        lastVerifiedAt: status.lastVerifiedAt,
        lastError: this.aiLastError
          ? {
              code: this.aiLastError.code as AiErrorCode,
              message: this.aiLastError.message,
            }
          : undefined,
      },
      preparedPreview,
      activeJob: this.aiActiveJob ? { ...this.aiActiveJob } : undefined,
      latestResult,
      selectedSessionAnalysisId: this.aiSelectedSessionAnalysisId,
      sessionHistory: [...this.aiSessionHistory],
      lastError: this.aiLastError ? { ...this.aiLastError } : undefined,
    };
  }

  private async refreshAiStateProjection(): Promise<void> {
    const aiState = await this.buildPublicAiState();
    this.state = { ...this.state, aiState };
  }

  private async handleConfigureAiApiKey(
    mode?: "configure" | "replace"
  ): Promise<void> {
    const res = await this.aiCredentialService.configureApiKeyInteractive(
      this.deps.env,
      { provider: "gemini", mode }
    );
    if (res.status === "cancelled") {
      return;
    }
    if (res.status === "invalid") {
      this.aiLastError = { code: "AI_KEY_INVALID", message: res.reason };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    this.aiLastError = undefined;
    this.aiAvailableModels = [];
    this.deps.logger.info("Gemini BYOK API key updated in VS Code SecretStorage.");
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private async handleClearAiApiKey(): Promise<void> {
    const hasKey = await this.aiCredentialService.hasApiKey("gemini");
    if (!hasKey) {
      return;
    }
    const confirmed = await this.deps.env.confirmModal({
      message: "Remove stored Google Gemini API key from VS Code SecretStorage?",
      detail:
        "Existing model verification, prepared previews, and outstanding AI consent approvals will be invalidated immediately.",
      confirmLabel: "Remove Gemini Key",
    });
    if (!confirmed) {
      return;
    }
    await this.aiCredentialService.deleteApiKey("gemini");
    this.aiAvailableModels = [];
    this.aiLastError = undefined;
    this.aiCache.invalidateForCredentialChange("gemini");
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private async handleDiscoverAiModels(): Promise<void> {
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.aiLastError = {
        code: "AI_ACCESS_DENIED",
        message: "External AI model discovery is disabled in Restricted Mode.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }
    if (this.aiActiveModelOp || this.aiAnalyzer.isAnalysisActive() || this.aiConsentInFlight !== null) {
      this.aiLastError = {
        code: "AI_CONCURRENT_BLOCKED",
        message:
          "Another AI model operation, confirmation prompt, or failure analysis job is already running.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const opSeq = ++this.aiModelOpSequence;
    const controller = new AbortController();
    this.aiActiveModelOp = { seq: opSeq, kind: "discover", controller };
    this.aiLastError = undefined;

    try {
      const hasKey = await this.aiCredentialService.hasApiKey("gemini");
      if (this.disposed || opSeq !== this.aiModelOpSequence || controller.signal.aborted) {
        return;
      }
      if (!hasKey) {
        this.aiLastError = {
          code: "AI_KEY_MISSING",
          message: "Configure a Google Gemini API key before discovering available models.",
        };
        return;
      }

      await this.refreshAiStateProjection();
      this.emitStateSync();

      const res = await this.aiProvider.listModels({
        signal: controller.signal,
        maxModels: 50,
      });
      if (this.disposed || opSeq !== this.aiModelOpSequence || controller.signal.aborted) {
        return;
      }
      if (!this.deps.env.isWorkspaceTrusted()) {
        this.aiLastError = {
          code: "AI_ACCESS_DENIED",
          message: "Workspace trust is no longer granted; model discovery results were discarded.",
        };
        return;
      }
      if (!res.ok) {
        this.aiLastError = { code: res.error.code, message: res.error.message };
      } else {
        this.aiAvailableModels = res.models.map((m) => ({
          id: m.id,
          displayName: m.displayName,
          description: m.description,
          supportsGenerateContent: true,
          metadataVerifiedOnly: true,
        }));
      }
    } finally {
      if (this.aiActiveModelOp?.seq === opSeq) {
        this.aiActiveModelOp = null;
      }
      if (!this.disposed) {
        await this.refreshAiStateProjection();
        this.emitStateSync();
      }
    }
  }

  private async handleSelectAiModel(rawModel: string): Promise<void> {
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.aiLastError = {
        code: "AI_ACCESS_DENIED",
        message: "Gemini model selection is disabled in Restricted Mode.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const check = normalizeGeminiModelId(rawModel);
    if (!check.valid) {
      this.aiLastError = { code: "AI_MODEL_UNSUPPORTED", message: check.reason };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const previousModel = this.aiCredentialService.getSelectedModel("gemini");
    const setRes = this.aiCredentialService.setSelectedModel("gemini", check.modelId);
    if (!setRes.ok) {
      this.aiLastError = { code: "AI_MODEL_UNSUPPORTED", message: setRes.reason };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    if (previousModel !== setRes.model) {
      this.aiCache.invalidateForModel("gemini", previousModel);
      await this.deps.env.setMetadata(AI_SELECTED_MODEL_STORAGE_KEY, setRes.model);
    }
    this.aiLastError = undefined;
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private async handleVerifyAiModel(rawModel?: string): Promise<void> {
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.aiLastError = {
        code: "AI_ACCESS_DENIED",
        message: "External AI model verification requires a trusted workspace.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }
    if (this.aiActiveModelOp || this.aiAnalyzer.isAnalysisActive() || this.aiConsentInFlight !== null) {
      this.aiLastError = {
        code: "AI_CONCURRENT_BLOCKED",
        message:
          "Another AI model operation, confirmation prompt, or failure analysis job is already running.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const targetModel = rawModel
      ? rawModel
      : this.aiCredentialService.getSelectedModel("gemini");
    const normalized = normalizeGeminiModelId(targetModel);
    if (!normalized.valid) {
      this.aiLastError = { code: "AI_MODEL_UNSUPPORTED", message: normalized.reason };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const opSeq = ++this.aiModelOpSequence;
    const controller = new AbortController();
    this.aiActiveModelOp = { seq: opSeq, kind: "verify", controller };
    this.aiLastError = undefined;

    try {
      const hasKey = await this.aiCredentialService.hasApiKey("gemini");
      if (this.disposed || opSeq !== this.aiModelOpSequence || controller.signal.aborted) {
        return;
      }
      if (!hasKey) {
        this.aiLastError = {
          code: "AI_KEY_MISSING",
          message: "Configure a Google Gemini API key before verifying the model.",
        };
        return;
      }

      if (this.aiCredentialService.getSelectedModel("gemini") !== normalized.modelId) {
        const previousModel = this.aiCredentialService.getSelectedModel("gemini");
        const setRes = this.aiCredentialService.setSelectedModel("gemini", normalized.modelId);
        if (!setRes.ok) {
          this.aiLastError = { code: "AI_MODEL_UNSUPPORTED", message: setRes.reason };
          return;
        }
        if (previousModel !== setRes.model) {
          this.aiCache.invalidateForModel("gemini", previousModel);
          await this.deps.env.setMetadata(AI_SELECTED_MODEL_STORAGE_KEY, setRes.model);
        }
      }

      if (!this.deps.env.isWorkspaceTrusted()) {
        this.aiLastError = {
          code: "AI_ACCESS_DENIED",
          message: "External AI model verification requires a trusted workspace.",
        };
        return;
      }

      const revBefore = this.aiCredentialService.getCredentialRevision("gemini");
      await this.refreshAiStateProjection();
      this.emitStateSync();

      const result = await this.aiProvider.verifyModel(normalized.modelId, {
        signal: controller.signal,
      });
      if (
        this.disposed ||
        opSeq !== this.aiModelOpSequence ||
        controller.signal.aborted ||
        revBefore !== this.aiCredentialService.getCredentialRevision("gemini") ||
        this.aiCredentialService.getSelectedModel("gemini") !== normalized.modelId
      ) {
        // Stale verification response discarded without altering current model state
        return;
      }
      if (!this.deps.env.isWorkspaceTrusted()) {
        this.aiLastError = {
          code: "AI_ACCESS_DENIED",
          message: "Workspace trust is no longer granted; model verification results were discarded.",
        };
        return;
      }

      if (result.status !== "verified" || !result.modelMetadata) {
        this.aiLastError = result.error
          ? { code: result.error.code, message: result.error.message }
          : {
              code: "AI_MODEL_UNSUPPORTED",
              message: `Model "${normalized.modelId}" failed verification.`,
            };
      } else {
        const idx = this.aiAvailableModels.findIndex(
          (m) => m.id === result.modelMetadata!.id
        );
        const option: PublicAiModelOption = {
          id: result.modelMetadata.id,
          displayName: result.modelMetadata.displayName,
          description: result.modelMetadata.description,
          supportsGenerateContent: true,
          metadataVerifiedOnly: true,
        };
        if (idx >= 0) {
          this.aiAvailableModels[idx] = option;
        } else {
          this.aiAvailableModels = [option, ...this.aiAvailableModels].slice(0, 100);
        }
      }
    } finally {
      if (this.aiActiveModelOp?.seq === opSeq) {
        this.aiActiveModelOp = null;
      }
      if (!this.disposed) {
        await this.refreshAiStateProjection();
        this.emitStateSync();
      }
    }
  }

  private async resolveHostDiagnosticTarget(payload: {
    targetKind: AiAnalysisTargetKind;
    targetId: string;
    runId?: string;
    scanId?: string;
  }): Promise<
    | {
        ok: true;
        input: AiDiagnosticInput;
        targetView: PublicAiPreparedTargetView;
        targetStillValid: () => boolean;
      }
    | { ok: false; code: AiErrorCode; message: string }
  > {
    const scopeSnapshot = this.workspaceScopeId;
    const originSnapshot = new URL(this.state.baseUrl).origin;

    if (payload.targetKind === "failed-test") {
      const requestedRunId = payload.runId ?? this.state.latestTestRun?.runId;
      if (!requestedRunId) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "No automated test run identity matches the requested test result.",
        };
      }

      const currentOrigin = new URL(this.state.baseUrl).origin;
      let run: TestRunViewSummary | undefined =
        this.state.latestTestRun?.runId === requestedRunId
          ? this.state.latestTestRun
          : undefined;

      if (!run) {
        const validIds = new Set(this.state.endpoints.map((e) => e.id));
        const persistedState = await this.testStorage.loadState(
          this.workspaceScopeId,
          validIds.size > 0 ? validIds : undefined
        );
        const match = persistedState.runs.find(
          (r) => r.runId === requestedRunId && r.targetOrigin === currentOrigin
        );
        if (match) {
          run = {
            runId: match.runId,
            scope: match.scope,
            workspaceFolder: match.workspaceFolder,
            targetOrigin: match.targetOrigin,
            status: match.status,
            startedAt: match.startedAt,
            completedAt: match.completedAt,
            durationMs: match.durationMs,
            allowMutatingMethods: match.allowMutatingMethods,
            totalSelected: match.counts.total,
            totalExecutableLimitReached: match.totalExecutableLimitReached,
            counts: match.counts,
            diagnostics: [],
            results: match.results.map((r) => ({
              testCaseId: r.testCaseId,
              endpointId: r.endpointId,
              workspaceFolder: match.workspaceFolder,
              method: r.method,
              pathTemplate: r.pathTemplate,
              category: r.category,
              variant: r.variant,
              confidence: r.confidence,
              status: r.status,
              startedAt: match.startedAt,
              completedAt: match.completedAt,
              durationMs: r.durationMs,
              httpStatus: r.httpStatus,
              httpLatencyMs: r.httpLatencyMs,
              responseSizeBytes: r.responseSizeBytes,
              skipCode: r.skipCode,
              transportErrorCode: r.transportErrorCode,
              assertionSummary: r.assertionSummary,
              assertions: r.assertions.map((a) => ({
                assertionId: a.assertionId,
                type: a.type,
                provenance: a.provenance,
                strict: a.strict,
                outcome: a.outcome,
                message: `${a.type}: ${a.outcome}`,
                diagnostics: a.diagnosticCodes.map((code) => ({
                  code,
                  severity: a.outcome === "failed" ? "error" : "info",
                  message: code,
                })),
              })),
              diagnostics: [],
            })),
            isHistorical: true,
          };
        }
      }

      if (!run) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: `Automated test run "${requestedRunId}" could not be found in the active workspace.`,
        };
      }

      if (
        this.state.workspaceNames.length > 0 &&
        run.workspaceFolder &&
        run.workspaceFolder !== "workspace" &&
        !this.state.workspaceNames.includes(run.workspaceFolder)
      ) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "Test run belongs to a different workspace folder and was rejected.",
        };
      }

      const testResult = run.results.find((r) => r.testCaseId === payload.targetId);
      if (!testResult) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: `Test case "${payload.targetId}" does not exist in run "${requestedRunId}".`,
        };
      }

      if (
        testResult.status === "passed" ||
        testResult.status === "skipped" ||
        testResult.status === "cancelled"
      ) {
        return {
          ok: false,
          code: "AI_INVALID_CONTEXT",
          message: `Test outcome "${testResult.status}" is not an eligible failure for AI analysis.`,
        };
      }

      if (
        testResult.httpStatus === null &&
        testResult.assertions.length === 0 &&
        !testResult.transportErrorCode
      ) {
        return {
          ok: false,
          code: "AI_INVALID_CONTEXT",
          message:
            "This historical test record lacks sufficient diagnostic evidence (HTTP status, assertions, or transport error) for AI analysis.",
        };
      }

      const endpoint = this.state.endpoints.find((e) => e.id === testResult.endpointId);
      const runIdSnapshot = run.runId;
      return {
        ok: true,
        input: { kind: "failed-test", testResult, endpoint },
        targetView: {
          targetKind: "failed-test",
          targetId: testResult.testCaseId,
          method: testResult.method,
          localPathTemplate: testResult.pathTemplate,
          sourceSummary: `${run.isHistorical ? "Historical" : "Latest"} Test Run · ${testResult.category}`,
          observedStatus: testResult.httpStatus,
          outcomeSummary: `${testResult.status}${testResult.transportErrorCode ? ` (${testResult.transportErrorCode})` : ""}`,
        },
        targetStillValid: () => {
          if (this.workspaceScopeId !== scopeSnapshot) return false;
          if (new URL(this.state.baseUrl).origin !== originSnapshot) return false;
          const liveRun = this.state.latestTestRun;
          if (liveRun && liveRun.runId === runIdSnapshot) {
            return liveRun.results.some((r) => r.testCaseId === testResult.testCaseId);
          }
          return (
            this.state.testRunHistory?.some((r) => r.runId === runIdSnapshot) ?? false
          );
        },
      };
    }

    if (payload.targetKind === "security-finding") {
      const requestedScanId = payload.scanId ?? this.state.latestSecurityScan?.scanId;
      if (!requestedScanId) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "No security scan identity matches the selected finding.",
        };
      }

      const currentOrigin = new URL(this.state.baseUrl).origin;
      let scan: SecurityScanViewSummary | undefined =
        this.state.latestSecurityScan?.scanId === requestedScanId
          ? this.state.latestSecurityScan
          : undefined;

      if (!scan) {
        const persisted = await this.securityStorage.loadScanHistory(
          this.workspaceScopeId,
          { targetOrigin: currentOrigin }
        );
        const match = persisted.scans.find((s) => s.scanId === requestedScanId);
        if (match) {
          scan = this.toSecurityScanViewFromPersisted(match, true);
        }
      }

      if (!scan) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: `Security scan "${requestedScanId}" could not be found in the active workspace.`,
        };
      }

      if (
        this.state.workspaceNames.length > 0 &&
        scan.workspaceFolder &&
        scan.workspaceFolder !== "workspace" &&
        !this.state.workspaceNames.includes(scan.workspaceFolder)
      ) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "Security scan belongs to a different workspace folder and was rejected.",
        };
      }

      const finding = scan.findings.find((f) => f.findingId === payload.targetId);
      if (!finding) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: `Security finding "${payload.targetId}" does not exist in scan "${requestedScanId}".`,
        };
      }

      if (!finding.evidenceCode) {
        return {
          ok: false,
          code: "AI_INVALID_CONTEXT",
          message:
            "This security finding record lacks sufficient deterministic evidence for AI explanation.",
        };
      }

      const endpoint = this.state.endpoints.find((e) => e.id === finding.endpointId);
      const scanIdSnapshot = scan.scanId;
      return {
        ok: true,
        input: { kind: "security-finding", finding, endpoint },
        targetView: {
          targetKind: "security-finding",
          targetId: finding.findingId,
          method: finding.method,
          localPathTemplate: finding.endpointPath,
          sourceSummary: `${scan.isHistorical ? "Historical" : "Latest"} Security Scan · ${finding.category}`,
          observedStatus: finding.httpStatus,
          outcomeSummary: `${finding.severity} / ${finding.confidence} · ${finding.evidenceCode}`,
        },
        targetStillValid: () => {
          if (this.workspaceScopeId !== scopeSnapshot) return false;
          if (new URL(this.state.baseUrl).origin !== originSnapshot) return false;
          const liveScan = this.state.latestSecurityScan;
          if (liveScan && liveScan.scanId === scanIdSnapshot) {
            return liveScan.findings.some((f) => f.findingId === finding.findingId);
          }
          return (
            this.state.securityScanHistory?.some((s) => s.scanId === scanIdSnapshot) ??
            false
          );
        },
      };
    }

    if (payload.targetKind === "manual-response") {
      const entry = this.manualAnalysisSnapshots.get(payload.targetId);
      if (!entry || entry.workspaceScope !== this.workspaceScopeId) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message:
            "Manual response snapshot is missing, expired, or belongs to a different workspace.",
        };
      }
      const endpoint = entry.endpointId
        ? this.state.endpoints.find((e) => e.id === entry.endpointId)
        : undefined;
      return {
        ok: true,
        input: { kind: "manual-response", snapshot: entry.snapshot, endpoint },
        targetView: {
          targetKind: "manual-response",
          targetId: entry.snapshot.snapshotId,
          method: entry.snapshot.method,
          localPathTemplate: entry.snapshot.pathTemplate,
          sourceSummary: "Manual Request Snapshot (metadata-only)",
          observedStatus: entry.snapshot.status >= 100 ? entry.snapshot.status : null,
          outcomeSummary: entry.snapshot.transportErrorCode
            ? `Transport Error: ${entry.snapshot.transportErrorCode}`
            : `HTTP ${entry.snapshot.status}`,
        },
        targetStillValid: () =>
          this.workspaceScopeId === scopeSnapshot &&
          new URL(this.state.baseUrl).origin === originSnapshot &&
          this.manualAnalysisSnapshots.has(entry.snapshot.snapshotId),
      };
    }

    return {
      ok: false,
      code: "AI_INVALID_CONTEXT",
      message: "Unsupported AI analysis target kind.",
    };
  }

  private async handlePrepareAiAnalysis(
    payload: {
      targetKind: AiAnalysisTargetKind;
      targetId: string;
      runId?: string;
      scanId?: string;
      forceRefresh?: boolean;
    },
    hooks?: { openDashboardPanel?: () => void }
  ): Promise<void> {
    this.aiLastError = undefined;
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.aiLastError = {
        code: "AI_ACCESS_DENIED",
        message: "AI analysis preparation requires a trusted workspace.",
      };
      this.state = { ...this.state, activeSection: "ai-analysis" };
      hooks?.openDashboardPanel?.();
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const resolved = await this.resolveHostDiagnosticTarget(payload);
    if (!resolved.ok) {
      this.aiLastError = { code: resolved.code, message: resolved.message };
      this.state = { ...this.state, activeSection: "ai-analysis" };
      hooks?.openDashboardPanel?.();
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const prep = await this.aiAnalyzer.prepareAnalysis({
      workspaceScope: this.workspaceScopeId,
      input: resolved.input,
    });
    if (!prep.ok) {
      this.aiLastError = { code: prep.error.code, message: prep.error.message };
      this.state = { ...this.state, activeSection: "ai-analysis" };
      hooks?.openDashboardPanel?.();
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    while (this.preparedTargetViews.size >= 10) {
      const oldest = this.preparedTargetViews.keys().next().value;
      if (oldest === undefined) break;
      this.preparedTargetViews.delete(oldest);
    }
    this.preparedTargetViews.set(prep.prepared.preparedId, {
      targetView: resolved.targetView,
      targetStillValid: resolved.targetStillValid,
      forceRefresh: payload.forceRefresh,
      runId: payload.runId,
      scanId: payload.scanId,
    });
    this.aiActivePreparedId = prep.prepared.preparedId;

    this.state = { ...this.state, activeSection: "ai-analysis" };
    hooks?.openDashboardPanel?.();
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private async handleConfirmAiAnalysis(payload: {
    preparedId: string;
    forceRefresh?: boolean;
  }): Promise<void> {
    if (!this.deps.env.isWorkspaceTrusted()) {
      this.aiLastError = {
        code: "AI_ACCESS_DENIED",
        message: "External AI requests are blocked in Restricted Mode.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    if (
      this.aiConsentInFlight !== null ||
      this.aiAnalyzer.isAnalysisActive() ||
      this.aiActiveModelOp !== null
    ) {
      this.aiLastError = {
        code: "AI_CONCURRENT_BLOCKED",
        message:
          "Another AI confirmation, model operation, or failure analysis job is already running.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    const prepared = this.aiAnalyzer.getPreparedSnapshot(payload.preparedId);
    const targetMeta = this.preparedTargetViews.get(payload.preparedId);
    if (!prepared || !targetMeta) {
      this.aiActivePreparedId = undefined;
      this.aiLastError = {
        code: "AI_STALE_TARGET",
        message: "Prepared AI context is missing or expired. Re-select the failure and try again.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    if (!targetMeta.targetStillValid()) {
      this.aiAnalyzer.discardPreparedSnapshot(payload.preparedId);
      this.preparedTargetViews.delete(payload.preparedId);
      this.aiActivePreparedId = undefined;
      this.aiLastError = {
        code: "AI_STALE_TARGET",
        message: "The target test result or finding is no longer valid in the active workspace.",
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }

    // Acquire host-owned exclusive consent guard synchronously before any await
    const opToken = ++this.aiConsentOpSequence;
    const expected = {
      preparedId: prepared.preparedId,
      workspaceScope: prepared.workspaceScope,
      targetKind: prepared.target.targetKind,
      targetId: prepared.target.targetId,
      originSnapshot: new URL(this.state.baseUrl).origin,
      provider: prepared.provider,
      model: prepared.model,
      credentialRevision: prepared.credentialRevision,
      digestFingerprint: prepared.promptPackage.digestFingerprint,
      promptSchemaVersion: prepared.promptPackage.promptSchemaVersion,
    };
    this.aiConsentInFlight = {
      opToken,
      preparedId: prepared.preparedId,
      targetKind: prepared.target.targetKind,
      invalidated: false,
    };
    this.aiLastError = undefined;

    const cleanupPreparedAndEmit = async (
      error?: { code: AiErrorCode | string; message: string }
    ): Promise<void> => {
      if (this.aiConsentInFlight?.opToken === opToken) {
        this.aiConsentInFlight = null;
      }
      if (this.disposed) {
        return;
      }
      if (error) {
        this.aiLastError = error;
      }
      this.aiAnalyzer.discardPreparedSnapshot(payload.preparedId);
      this.preparedTargetViews.delete(payload.preparedId);
      if (this.aiActivePreparedId === payload.preparedId) {
        this.aiActivePreparedId = undefined;
      }
      await this.refreshAiStateProjection();
      this.emitStateSync();
    };

    const validateInvariants = (
      status: AiProviderStatus
    ): { ok: true; preparedCurrent: NonNullable<ReturnType<AiFailureAnalyzer["getPreparedSnapshot"]>> } | { ok: false; code: AiErrorCode; message: string } => {
      if (this.disposed || !this.deps.env.isWorkspaceTrusted()) {
        return {
          ok: false,
          code: "AI_ACCESS_DENIED",
          message: "Workspace trust was revoked before dispatch.",
        };
      }
      if (
        !this.aiConsentInFlight ||
        this.aiConsentInFlight.opToken !== opToken ||
        this.aiConsentInFlight.invalidated
      ) {
        return {
          ok: false,
          code: "AI_CONSENT_INVALID",
          message:
            this.aiConsentInFlight?.invalidatedReason ||
            "AI confirmation was cancelled or invalidated while waiting for approval.",
        };
      }
      if (this.aiAnalyzer.isAnalysisActive() || this.aiActiveModelOp !== null) {
        return {
          ok: false,
          code: "AI_CONCURRENT_BLOCKED",
          message: "Another AI analysis or model operation became active during confirmation.",
        };
      }
      const preparedCurrent = this.aiAnalyzer.getPreparedSnapshot(payload.preparedId);
      if (!preparedCurrent) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "Prepared AI context expired or was discarded during confirmation.",
        };
      }
      if (
        preparedCurrent.preparedId !== expected.preparedId ||
        preparedCurrent.workspaceScope !== this.workspaceScopeId ||
        preparedCurrent.workspaceScope !== expected.workspaceScope
      ) {
        return {
          ok: false,
          code: "AI_CONSENT_INVALID",
          message: "Workspace scope or prepared context changed during confirmation.",
        };
      }
      if (
        preparedCurrent.target.targetKind !== expected.targetKind ||
        preparedCurrent.target.targetId !== expected.targetId ||
        !targetMeta.targetStillValid() ||
        new URL(this.state.baseUrl).origin !== expected.originSnapshot
      ) {
        return {
          ok: false,
          code: "AI_STALE_TARGET",
          message: "Analysis target or target origin changed during confirmation.",
        };
      }
      if (
        preparedCurrent.provider !== "gemini" ||
        preparedCurrent.provider !== expected.provider ||
        preparedCurrent.promptPackage.digestFingerprint !== expected.digestFingerprint ||
        preparedCurrent.promptPackage.promptSchemaVersion !== expected.promptSchemaVersion
      ) {
        return {
          ok: false,
          code: "AI_CONSENT_INVALID",
          message: "Prepared diagnostic digest or prompt schema changed during confirmation.",
        };
      }
      if (!status.hasApiKey) {
        return {
          ok: false,
          code: "AI_KEY_MISSING",
          message: "Configure a Google Gemini API key before sending diagnostic context.",
        };
      }
      if (status.modelStatus !== "verified") {
        return {
          ok: false,
          code: "AI_MODEL_UNSUPPORTED",
          message:
            "Production AI analysis requires an explicitly verified Gemini model. Click Verify Model first.",
        };
      }
      if (
        status.selectedModel !== expected.model ||
        preparedCurrent.model !== expected.model ||
        status.credentialRevision !== expected.credentialRevision ||
        preparedCurrent.credentialRevision !== expected.credentialRevision
      ) {
        return {
          ok: false,
          code: "AI_CONSENT_INVALID",
          message: "Gemini credentials or selected model changed during confirmation.",
        };
      }
      return { ok: true, preparedCurrent };
    };

    try {
      const statusBefore = await this.aiCredentialService.getProviderStatus("gemini");
      if (!this.aiConsentInFlight || this.aiConsentInFlight.opToken !== opToken) {
        return;
      }
      if (!statusBefore.hasApiKey) {
        await cleanupPreparedAndEmit({
          code: "AI_KEY_MISSING",
          message: "Configure a Google Gemini API key before sending diagnostic context.",
        });
        return;
      }
      if (statusBefore.modelStatus !== "verified") {
        await cleanupPreparedAndEmit({
          code: "AI_MODEL_UNSUPPORTED",
          message:
            "Production AI analysis requires an explicitly verified Gemini model. Click Verify Model first.",
        });
        return;
      }
      const preModalCheck = validateInvariants(statusBefore);
      if (!preModalCheck.ok) {
        await cleanupPreparedAndEmit({
          code: preModalCheck.code,
          message: preModalCheck.message,
        });
        return;
      }

      const confirmed = await this.deps.env.confirmModal({
        message: `Send sanitized diagnostic context to Google Gemini (${statusBefore.selectedModel})?`,
        detail: [
          `Target: ${targetMeta.targetView.method} ${targetMeta.targetView.localPathTemplate} (${targetMeta.targetView.targetKind})`,
          `External destination: https://${GEMINI_API_HOSTNAME} (Google Gemini)`,
          `Digest fingerprint: ${prepared.promptPackage.digestFingerprint.slice(0, 16)}...`,
          "Excluded from diagnostic content: target API credentials, cookies, sensitive headers, query values, raw request/response bodies, workspace paths, and static route names.",
          "Gemini authentication: your Gemini API key is used only in the x-goog-api-key HTTPS header to authenticate this request to Google Gemini and is never included in prompts, webview state, logs, or AI history.",
          "Notice: Sending this request may consume Google Gemini API quota and is governed by your Gemini API provider terms.",
        ].join("\n"),
        confirmLabel: "Send to Google Gemini",
      });

      if (!confirmed) {
        await cleanupPreparedAndEmit();
        return;
      }

      if (this.disposed || !this.deps.env.isWorkspaceTrusted()) {
        await cleanupPreparedAndEmit({
          code: "AI_ACCESS_DENIED",
          message: "Workspace trust was revoked before dispatch.",
        });
        return;
      }

      const statusAfter = await this.aiCredentialService.getProviderStatus("gemini");
      const postConfirmCheck = validateInvariants(statusAfter);
      if (!postConfirmCheck.ok) {
        await cleanupPreparedAndEmit({
          code: postConfirmCheck.code,
          message: postConfirmCheck.message,
        });
        return;
      }

      const issued = this.aiConsentAuthority.issueApproval(postConfirmCheck.preparedCurrent);
      if (!issued.ok) {
        await cleanupPreparedAndEmit({
          code: issued.error.code,
          message: issued.error.message,
        });
        return;
      }

      const forceRefresh = Boolean(payload.forceRefresh ?? targetMeta.forceRefresh);
      const localTargetLabel = `${targetMeta.targetView.method} ${targetMeta.targetView.localPathTemplate}`;
      const startHistoryEpoch = this.aiHistoryEpoch;
      this.aiActiveTargetKind = postConfirmCheck.preparedCurrent.target.targetKind;
      this.aiActiveTargetInvalidated = false;

      const execRes = await this.aiAnalyzer.executeAnalysis({
        preparedId: payload.preparedId,
        approval: issued.approval,
        forceRefresh,
        currentTargetStillValid: targetMeta.targetStillValid,
        onProgress: (ev) => {
          if (
            this.disposed ||
            this.aiHistoryEpoch !== startHistoryEpoch ||
            this.aiActiveTargetInvalidated
          ) {
            return;
          }
          this.aiActiveJob = {
            jobId: ev.jobId,
            stage: ev.stage,
            message: ev.message,
            attempt: ev.attempt,
            maxAttempts: ev.maxAttempts,
          };
          this.emit({ type: "aiProgressUpdated", payload: { job: { ...this.aiActiveJob } } });
        },
      });

      this.aiActiveJob = undefined;

      if (this.disposed) {
        return;
      }

      if (this.aiHistoryEpoch !== startHistoryEpoch) {
        // AI session/cache was explicitly cleared while this request was in flight;
        // ensure late responses neither enter session history nor remain in cache.
        this.aiCache.clear();
        this.aiLastError = undefined;
      } else if (this.aiActiveTargetInvalidated) {
        this.aiLastError = {
          code: "AI_CANCELLED",
          message: "Active AI analysis was invalidated or cancelled.",
        };
      } else if (!execRes.ok) {
        this.aiLastError = { code: execRes.error.code, message: execRes.error.message };
      } else {
        this.aiLastError = undefined;
        const publicView = this.toPublicAiResultView(execRes.result, localTargetLabel, {
          runId: targetMeta.runId,
          scanId: targetMeta.scanId,
        });
        this.pushAiSessionHistory(publicView);
      }
    } finally {
      this.aiActiveTargetKind = undefined;
      this.aiActiveTargetInvalidated = false;
      this.aiActiveJob = undefined;
      if (this.aiConsentInFlight?.opToken === opToken) {
        this.aiConsentInFlight = null;
      }
      this.aiAnalyzer.discardPreparedSnapshot(payload.preparedId);
      this.preparedTargetViews.delete(payload.preparedId);
      if (this.aiActivePreparedId === payload.preparedId) {
        this.aiActivePreparedId = undefined;
      }
      if (!this.disposed) {
        await this.refreshAiStateProjection();
        this.emitStateSync();
      }
    }
  }

  private async handleDeclineAiAnalysis(preparedId: string): Promise<void> {
    if (this.aiConsentInFlight?.preparedId === preparedId) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason =
        "Prepared AI context was declined while confirmation was pending.";
    }
    this.aiAnalyzer.discardPreparedSnapshot(preparedId);
    this.preparedTargetViews.delete(preparedId);
    if (this.aiActivePreparedId === preparedId) {
      this.aiActivePreparedId = undefined;
    }
    this.aiLastError = undefined;
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private handleCancelAiAnalysis(): void {
    if (this.aiConsentInFlight) {
      this.aiConsentInFlight.invalidated = true;
      this.aiConsentInFlight.invalidatedReason = "AI analysis was cancelled by user.";
    }
    const cancelled = this.aiAnalyzer.cancelActiveAnalysis();
    if (cancelled && this.aiActiveJob) {
      this.aiActiveJob = {
        ...this.aiActiveJob,
        stage: "cancelled",
        message: "Cancelling active AI analysis...",
      };
      this.emit({ type: "aiProgressUpdated", payload: { job: { ...this.aiActiveJob } } });
      void this.refreshAiStateProjection().then(() => this.emitStateSync());
    }
  }

  private async handleClearAiCache(): Promise<void> {
    if (
      this.aiSessionHistory.length === 0 &&
      this.aiCache.getStats().entryCount === 0 &&
      !this.aiAnalyzer.isAnalysisActive()
    ) {
      return;
    }
    const confirmed = await this.deps.env.confirmModal({
      message: "Clear ephemeral AI analysis cache and session history?",
      detail:
        "Clears in-memory advisory results for this session. Local API test results and security scans remain untouched.",
      confirmLabel: "Clear AI Session History",
    });
    if (!confirmed) {
      return;
    }
    this.aiHistoryEpoch += 1;
    this.aiCache.clear();
    this.aiSessionHistory = [];
    this.aiSelectedSessionAnalysisId = undefined;
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }

  private async handleSelectAiSessionResult(analysisId: string): Promise<void> {
    const found = this.aiSessionHistory.find((item) => item.analysisId === analysisId);
    if (!found) {
      this.aiLastError = {
        code: "AI_STALE_TARGET",
        message: `Session AI result "${analysisId}" was not found.`,
      };
      await this.refreshAiStateProjection();
      this.emitStateSync();
      return;
    }
    this.aiSelectedSessionAnalysisId = found.analysisId;
    this.aiLastError = undefined;
    await this.refreshAiStateProjection();
    this.emitStateSync();
  }
}

export type { HttpMethod };
