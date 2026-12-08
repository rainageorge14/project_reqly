import * as vscode from "vscode";
import { ReqlyOutputLogger } from "./services/logger";
import { SecretStorageService } from "./services/secret-storage";
import { WorkspaceStorageService } from "./services/workspace-storage";
import { ReqlyViewProvider } from "./views/ReqlyViewProvider";

let loggerInstance: ReqlyOutputLogger | undefined;

export function activate(context: vscode.ExtensionContext): void {
  const logger = new ReqlyOutputLogger("Reqly");
  loggerInstance = logger;

  const version =
    typeof context.extension.packageJSON?.version === "string"
      ? context.extension.packageJSON.version
      : "0.1.0";

  // Foundation storage services initialized without reading .env or triggering network requests
  const _secrets = new SecretStorageService(context.secrets);
  const _workspaceStorage = new WorkspaceStorageService(context);
  void _secrets;
  void _workspaceStorage;

  const viewProvider = new ReqlyViewProvider(
    context.extensionUri,
    version,
    logger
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
    viewProvider.notifyWorkspaceTrustChanged();
  });

  context.subscriptions.push(
    logger,
    viewProvider,
    sidebarRegistration,
    openDashboardCommand,
    trustChangeListener
  );

  logger.info(
    `Reqly v${version} extension foundation activated (VS Code ${vscode.version}, trusted=${vscode.workspace.isTrusted}).`
  );
}

export function deactivate(): void {
  loggerInstance?.info("Reqly extension deactivated.");
  loggerInstance = undefined;
}
