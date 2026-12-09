import * as crypto from "node:crypto";
import * as vscode from "vscode";
import { ReqlyOutputLogger } from "../services/logger";
import {
  HostToWebviewMessage,
  SurfaceKind,
  validateWebviewToHostMessage,
} from "../types/messages";

/**
 * Provides the React-based Reqly dashboard both in the Activity Bar sidebar view
 * and as a full editor tab panel via the `reqly.openDashboard` command.
 */
export class ReqlyViewProvider implements vscode.WebviewViewProvider, vscode.Disposable {
  public static readonly viewType = "reqly.dashboardView";
  public static readonly panelType = "reqly.dashboardPanel";

  private sidebarView: vscode.WebviewView | undefined;
  private dashboardPanel: vscode.WebviewPanel | undefined;
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly extensionVersion: string,
    private readonly logger: ReqlyOutputLogger
  ) {}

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
      this.postInitState(this.dashboardPanel.webview, "panel");
      return;
    }

    const panel = vscode.window.createWebviewPanel(
      ReqlyViewProvider.panelType,
      "Reqly 2.0",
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
        while (panelDisposables.length > 0) {
          panelDisposables.pop()?.dispose();
        }
      },
      null,
      this.disposables
    );
  }

  public notifyWorkspaceTrustChanged(): void {
    if (this.sidebarView) {
      this.postInitState(this.sidebarView.webview, "sidebar");
    }
    if (this.dashboardPanel) {
      this.postInitState(this.dashboardPanel.webview, "panel");
    }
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
      const validation = validateWebviewToHostMessage(raw);
      if (!validation.valid) {
        this.logger.warn(
          `Rejected invalid webview message: ${validation.reason}`
        );
        return;
      }

      const msg = validation.message;
      if (msg.type === "ready") {
        this.postInitState(webview, surface);
      } else if (msg.type === "openDashboardPanel") {
        this.openDashboardPanel();
      } else {
        // Phase 2A preserves Day 1 scope: log unimplemented operations without executing them
        this.logger.warn(
          `Ignored unimplemented operation "${msg.type}" in Phase 2A foundation.`
        );
      }
    });

    localDisposables.push(messageSubscription);
  }

  private postInitState(webview: vscode.Webview, surface: SurfaceKind): void {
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
  <title>Reqly 2.0</title>
</head>
<body>
  <div id="root"></div>
  <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
  }

  public dispose(): void {
    this.dashboardPanel?.dispose();
    while (this.disposables.length > 0) {
      this.disposables.pop()?.dispose();
    }
  }
}
