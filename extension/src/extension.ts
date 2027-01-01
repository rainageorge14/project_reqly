import * as vscode from "vscode";
import { isPathWithinRoot } from "./services/discovery-fs";
import { WorkspaceScanTarget } from "./services/discovery-service";
import {
  HostEnvironmentAdapter,
  ReqlyHostController,
} from "./services/host-controller";
import { ReqlyOutputLogger } from "./services/logger";
import { SecretStorageService } from "./services/secret-storage";
import { WorkspaceStorageService } from "./services/workspace-storage";
import { ReqlyViewProvider } from "./views/ReqlyViewProvider";

let loggerInstance: ReqlyOutputLogger | undefined;
let hostControllerInstance: ReqlyHostController | undefined;

function buildHostEnvironmentAdapter(
  workspaceStorage: WorkspaceStorageService
): HostEnvironmentAdapter {
  const getWorkspaceTargets = (): WorkspaceScanTarget[] => {
    const folders = vscode.workspace.workspaceFolders ?? [];
    return folders.map((folder) => ({
      name: folder.name,
      rootPath: folder.uri.fsPath,
      scheme: folder.uri.scheme,
    }));
  };

  return {
    isWorkspaceTrusted: () => vscode.workspace.isTrusted,
    getWorkspaces: getWorkspaceTargets,
    getWorkspaceScopeId: () => {
      const folders = vscode.workspace.workspaceFolders ?? [];
      if (folders.length > 0) {
        return folders.map((f) => f.uri.toString()).join("|");
      }
      return vscode.workspace.name || "no-workspace";
    },
    async confirmModal(options) {
      const choice = await vscode.window.showWarningMessage(
        options.message,
        { modal: true, detail: options.detail },
        options.confirmLabel
      );
      return choice === options.confirmLabel;
    },
    async pickOpenApiFile() {
      const folders = vscode.workspace.workspaceFolders ?? [];
      const defaultUri = folders[0]?.uri;
      const uris = await vscode.window.showOpenDialog({
        canSelectFiles: true,
        canSelectFolders: false,
        canSelectMany: false,
        defaultUri,
        title: "Import OpenAPI 3.x Specification",
        filters: {
          "OpenAPI Specifications": ["json", "yaml", "yml"],
        },
      });
      if (!uris || uris.length === 0) {
        return undefined;
      }

      const picked = uris[0];
      if (picked.scheme !== "file") {
        void vscode.window.showErrorMessage(
          `Unsupported file scheme "${picked.scheme}". Select a local file.`
        );
        return undefined;
      }

      const matchingFolder = folders.find(
        (f) => f.uri.scheme === "file" && isPathWithinRoot(f.uri.fsPath, picked.fsPath)
      );

      return {
        filePath: picked.fsPath,
        workspaceFolder: matchingFolder?.name ?? folders[0]?.name,
        workspaceRootPath: matchingFolder?.uri.fsPath ?? folders[0]?.uri.fsPath,
      };
    },
    async promptForSecret(options) {
      return vscode.window.showInputBox({
        title: options.title,
        prompt: options.prompt,
        placeHolder: options.placeHolder,
        password: true,
        ignoreFocusOut: true,
      });
    },
    getMetadata: <T>(key: string) => workspaceStorage.getMetadata<T>(key),
    setMetadata: <T>(key: string, value: T) =>
      workspaceStorage.setMetadata<T>(key, value),
  };
}

export function activate(context: vscode.ExtensionContext): void {
  const logger = new ReqlyOutputLogger("Reqly Studio");
  loggerInstance = logger;

  const version =
    typeof context.extension.packageJSON?.version === "string"
      ? context.extension.packageJSON.version
      : "0.1.1";

  const secretStore = new SecretStorageService(context.secrets);
  const workspaceStorage = new WorkspaceStorageService(context);
  const envAdapter = buildHostEnvironmentAdapter(workspaceStorage);

  const hostController = new ReqlyHostController({
    env: envAdapter,
    secretStore,
    historyStorage: workspaceStorage,
    logger,
  });
  hostControllerInstance = hostController;

  const viewProvider = new ReqlyViewProvider(
    context.extensionUri,
    version,
    logger,
    hostController
  );

  const sidebarRegistration = vscode.window.registerWebviewViewProvider(
    ReqlyViewProvider.viewType,
    viewProvider,
    {
      webviewOptions: {
        retainContextWhenHidden: true,
      },
    }
  );

  const openDashboardCommand = vscode.commands.registerCommand(
    "reqly.openDashboard",
    () => {
      logger.info("Command executed: reqly.openDashboard");
      viewProvider.openDashboardPanel();
    }
  );

  const trustChangeListener = vscode.workspace.onDidGrantWorkspaceTrust(() => {
    logger.info("Workspace trust granted.");
    viewProvider.notifyWorkspaceContextChanged();
  });

  const foldersChangeListener = vscode.workspace.onDidChangeWorkspaceFolders(() => {
    logger.info("Workspace folders changed.");
    viewProvider.notifyWorkspaceContextChanged();
  });

  context.subscriptions.push(
    logger,
    { dispose: () => hostController.dispose() },
    viewProvider,
    sidebarRegistration,
    openDashboardCommand,
    trustChangeListener,
    foldersChangeListener
  );

  logger.info(
    `Reqly v${version} activated (VS Code ${vscode.version}, trusted=${vscode.workspace.isTrusted}).`
  );
}

export function deactivate(): void {
  hostControllerInstance?.dispose();
  hostControllerInstance = undefined;
  loggerInstance?.info("Reqly extension deactivated.");
  loggerInstance = undefined;
}
