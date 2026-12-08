import * as vscode from "vscode";

/**
 * Centralized output channel logger for the Reqly extension host.
 */
export class ReqlyOutputLogger implements vscode.Disposable {
  private readonly channel: vscode.OutputChannel;

  constructor(name: string = "Reqly") {
    this.channel = vscode.window.createOutputChannel(name);
  }

  public info(message: string): void {
    const timestamp = new Date().toISOString();
    this.channel.appendLine(`[${timestamp}] [INFO] ${message}`);
  }

  public warn(message: string): void {
    const timestamp = new Date().toISOString();
    this.channel.appendLine(`[${timestamp}] [WARN] ${message}`);
  }

  public error(message: string, err?: unknown): void {
    const timestamp = new Date().toISOString();
    const detail = err instanceof Error ? `: ${err.message}` : "";
    this.channel.appendLine(`[${timestamp}] [ERROR] ${message}${detail}`);
  }

  public show(preserveFocus: boolean = true): void {
    this.channel.show(preserveFocus);
  }

  public dispose(): void {
    this.channel.dispose();
  }
}
