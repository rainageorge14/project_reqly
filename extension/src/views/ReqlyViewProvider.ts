import * as crypto from "node:crypto";
import * as vscode from "vscode";
import { ReqlyHostController } from "../services/host-controller";
import { ReqlyOutputLogger } from "../services/logger";
import {
  HostToWebviewMessage,
  SurfaceKind,
} from "../types/messages";

/**
 * Provides the React-based Reqly interface both in the Activity Bar sidebar view
 * and as a full editor tab panel via `reqly.openDashboard`, backed by one
 * shared authoritative `ReqlyHostController`.
 */
export class ReqlyViewProvider
  implements vscode.WebviewViewProvider, vscode.Disposable
{
  public static readonly viewType = "reqly.dashboardView";
  public static readonly panelType = "reqly.dashboardPanel";

  private sidebarView: vscode.WebviewView | undefined;
  private dashboardPanel: vscode.WebviewPanel | undefined;
  private readonly disposables: vscode.Disposable[] = [];
  private readonly controllerUnsubscribe: () => void;

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly extensionVersion: string,
    private readonly logger: ReqlyOutputLogger,
    private readonly controller: ReqlyHostController
  ) {
    this.controllerUnsubscribe = this.controller.subscribe((message) => {
      if (this.sidebarView) {
        void this.sidebarView.webview.postMessage(message);
      }
      if (this.dashboardPanel) {
        void this.dashboardPanel.webview.postMessage(message);
      }
    });
  }

  public resolveWebviewView(
    webviewView: vscode.WebviewView,
    _context: vscode.WebviewViewResolveContext,
    _token: vscode.CancellationToken
  ): void {
    this.sidebarView = webviewView;
    const viewDisposables: vscode.Disposable[] = [];

    this.configureWebview(webviewView.webview, viewDisposables, "sidebar");

    webviewView.onDidDispose(
      () => {
        this.sidebarView = undefined;
        while (viewDisposables.length > 0) {
          viewDisposables.pop()?.dispose();
        }
      },
      null,
      this.disposables
    );
  }

  public openDashboardPanel(): void {
    if (this.dashboardPanel) {
      this.dashboardPanel.reveal(vscode.ViewColumn.One);
      void this.postInitState(this.dashboardPanel.webview, "panel");
      return;
    }

    const panel = vscode.window.createWebviewPanel(
      ReqlyViewProvider.panelType,
      "Reqly Studio",
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: this.getLocalResourceRoots(),
      }
    );

    panel.iconPath = vscode.Uri.joinPath(
      this.extensionUri,
      "media",
      "reqly-icon.png"
    );

    const panelDisposables: vscode.Disposable[] = [];
    this.dashboardPanel = panel;
    this.configureWebview(panel.webview, panelDisposables, "panel");

    panel.onDidDispose(
      () => {
        this.dashboardPanel = undefined;
        this.controller.notifyDashboardPanelDisposed();
        while (panelDisposables.length > 0) {
          panelDisposables.pop()?.dispose();
        }
      },
      null,
      this.disposables
    );
  }

  public notifyWorkspaceContextChanged(): void {
    void this.controller.notifyWorkspaceContextChanged().then(() => {
      if (this.sidebarView) {
        void this.postInitState(this.sidebarView.webview, "sidebar");
      }
      if (this.dashboardPanel) {
        void this.postInitState(this.dashboardPanel.webview, "panel");
      }
    });
  }

  private getLocalResourceRoots(): vscode.Uri[] {
    return [
      vscode.Uri.joinPath(this.extensionUri, "dist"),
      vscode.Uri.joinPath(this.extensionUri, "media"),
    ];
  }

  private configureWebview(
    webview: vscode.Webview,
    localDisposables: vscode.Disposable[],
    surface: SurfaceKind
  ): void {
    webview.options = {
      enableScripts: true,
      localResourceRoots: this.getLocalResourceRoots(),
    };

    webview.html = this.buildWebviewHtml(webview);

    const messageSubscription = webview.onDidReceiveMessage((raw: unknown) => {
      const msgType =
        raw && typeof raw === "object" && !Array.isArray(raw)
          ? (raw as { type?: unknown }).type
          : undefined;

      if (msgType === "ready") {
        void this.postInitState(webview, surface);
        return;
      }

      void this.controller
        .handleWebviewMessage(raw, {
          openDashboardPanel: () => this.openDashboardPanel(),
        })
        .then(() => {
          // Selecting an endpoint in the sidebar opens/reveals the main dashboard cleanly
          if (surface === "sidebar" && msgType === "selectEndpoint") {
            this.openDashboardPanel();
          }
        })
        .catch((err: unknown) => {
          this.logger.error(
            `Unhandled host message error: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        });
    });

    localDisposables.push(messageSubscription);
  }

  private async postInitState(
    webview: vscode.Webview,
    surface: SurfaceKind
  ): Promise<void> {
    const state = await this.controller.ensureInitialized();
    const iconUri = webview
      .asWebviewUri(
        vscode.Uri.joinPath(this.extensionUri, "media", "reqly-icon.png")
      )
      .toString();

    const message: HostToWebviewMessage = {
      type: "init",
      payload: {
        version: this.extensionVersion,
        surface,
        workspaceTrusted: vscode.workspace.isTrusted,
        iconUri,
        state,
      },
    };

    void webview.postMessage(message);
  }

  private buildWebviewHtml(webview: vscode.Webview): string {
    const scriptUri = webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, "dist", "webview.js")
    );
    const styleUri = webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, "dist", "styles.css")
    );
    const nonce = crypto.randomBytes(16).toString("base64");

    const csp = [
      "default-src 'none'",
      `img-src ${webview.cspSource}`,
      `style-src ${webview.cspSource}`,
      `script-src 'nonce-${nonce}'`,
      `font-src ${webview.cspSource}`,
    ].join("; ");

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="${csp};" />
  <link rel="stylesheet" href="${styleUri}" />
  <title>Reqly Studio</title>
</head>
<body>
  <div id="root"></div>
  <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
  }

  public dispose(): void {
    this.controllerUnsubscribe();
    this.dashboardPanel?.dispose();
    while (this.disposables.length > 0) {
      this.disposables.pop()?.dispose();
    }
  }
}
