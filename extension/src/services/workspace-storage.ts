import * as vscode from "vscode";

/**
 * Manages non-secret local persistence:
 * - workspaceState for lightweight workspace metadata
 * - extension-managed storageUri directory for larger JSON payloads
 */
export class WorkspaceStorageService {
  constructor(private readonly context: vscode.ExtensionContext) {}

  public getMetadata<T>(key: string): T | undefined {
    return this.context.workspaceState.get<T>(key);
  }

  public async setMetadata<T>(key: string, value: T): Promise<void> {
    await this.context.workspaceState.update(key, value);
  }

  public getStorageDirectoryUri(): vscode.Uri | undefined {
    return this.context.storageUri ?? this.context.globalStorageUri;
  }

  public async ensureStorageDirectory(): Promise<vscode.Uri> {
    const baseUri = this.getStorageDirectoryUri();
    if (!baseUri) {
      throw new Error("Extension storage URI is unavailable in this environment.");
    }
    await vscode.workspace.fs.createDirectory(baseUri);
    return baseUri;
  }

  public async writeJsonFile(relativeName: string, data: unknown): Promise<void> {
    const dirUri = await this.ensureStorageDirectory();
    const targetUri = vscode.Uri.joinPath(dirUri, relativeName);
    const bytes = new TextEncoder().encode(JSON.stringify(data, null, 2));
    await vscode.workspace.fs.writeFile(targetUri, bytes);
  }

  public async readJsonFile<T>(relativeName: string): Promise<T | undefined> {
    const dirUri = this.getStorageDirectoryUri();
    if (!dirUri) {
      return undefined;
    }
    const targetUri = vscode.Uri.joinPath(dirUri, relativeName);
    try {
      const bytes = await vscode.workspace.fs.readFile(targetUri);
      const raw = new TextDecoder().decode(bytes);
      return JSON.parse(raw) as T;
    } catch {
      return undefined;
    }
  }
}
