import * as crypto from "node:crypto";
import { EndpointSource, HttpMethod } from "../types/api";

/**
 * Generates a compact, collision-resistant, protocol-safe endpoint identifier
 * (`ep_<METHOD>_<24-hex-sha256>`) independent of OS path length, Windows separators,
 * or special characters (`{}`, `[]`, `?`, spaces) in OpenAPI/Next.js paths.
 */
export function buildDeterministicEndpointId(input: {
  workspaceFolder: string;
  appRoot: string;
  source: EndpointSource;
  specId?: string;
  method: HttpMethod;
  path: string;
}): string {
  const normalizedMethod = input.method.toUpperCase();
  const canonicalPayload = [
    input.workspaceFolder,
    input.appRoot.replace(/\\/g, "/"),
    input.source,
    (input.specId ?? "").replace(/\\/g, "/"),
    normalizedMethod,
    input.path,
  ].join("\0");

  const digest = crypto
    .createHash("sha256")
    .update(canonicalPayload, "utf8")
    .digest("hex")
    .slice(0, 24);

  return `ep_${normalizedMethod}_${digest}`;
}
