import * as vscode from "vscode";

const SECRET_KEY_PREFIX = "reqly.";

/**
 * Isolates credential storage inside VS Code's encrypted SecretStorage.
 * Secrets are strictly confined to the extension host and never sent to webviews.
 */
export class SecretStorageService {
  constructor(private readonly storage: vscode.SecretStorage) {}

  private qualifyKey(key: string): string {
    const trimmed = key.trim();
    if (!trimmed) {
      throw new Error("Secret key must be a non-empty string.");
    }
    return trimmed.startsWith(SECRET_KEY_PREFIX)
      ? trimmed
      : `${SECRET_KEY_PREFIX}${trimmed}`;
  }

  public async getSecret(key: string): Promise<string | undefined> {
    return this.storage.get(this.qualifyKey(key));
  }

  public async setSecret(key: string, value: string): Promise<void> {
    await this.storage.store(this.qualifyKey(key), value);
  }

  public async deleteSecret(key: string): Promise<void> {
    await this.storage.delete(this.qualifyKey(key));
  }
}
