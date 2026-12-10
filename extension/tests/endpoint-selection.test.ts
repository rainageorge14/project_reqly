import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { SecretStore } from "../src/services/auth-resolver";
import { discoverWorkspaceApis } from "../src/services/discovery-service";
import { buildDeterministicEndpointId } from "../src/services/endpoint-id";
import {
  HostEnvironmentAdapter,
  ReqlyHostController,
} from "../src/services/host-controller";
import { HistoryStorageBackend } from "../src/services/request-history";
import {
  HostToWebviewMessage,
  validateWebviewToHostMessage,
} from "../src/types/messages";

function createRealDiscoveryHarness(workspaceName: string, rootPath: string) {
  const metadata = new Map<string, unknown>();
  const secrets = new Map<string, string>();
  const files = new Map<string, unknown>();

  const secretStore: SecretStore = {
    async getSecret(k) {
      return secrets.get(k);
    },
    async setSecret(k, v) {
      secrets.set(k, v);
    },
    async deleteSecret(k) {
      secrets.delete(k);
    },
  };

  const historyStorage: HistoryStorageBackend = {
    async readJsonFile<T>(name: string) {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown) {
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };

  const env: HostEnvironmentAdapter = {
    isWorkspaceTrusted: () => true,
    getWorkspaces: () => [{ name: workspaceName, rootPath, scheme: "file" }],
    getWorkspaceScopeId: () => `file:///${workspaceName}`,
    async confirmModal() {
      return true;
    },
    async pickOpenApiFile() {
      return undefined;
    },
    async promptForSecret() {
      return undefined;
    },
    getMetadata: <T>(k: string) => metadata.get(k) as T | undefined,
    async setMetadata<T>(k: string, v: T) {
      metadata.set(k, v);
    },
  };

  const controller = new ReqlyHostController({
    env,
    secretStore,
    historyStorage,
    logger: { info() {}, warn() {}, error() {} },
  });

  const emitted: HostToWebviewMessage[] = [];
  controller.subscribe((m) => emitted.push(m));
  return { controller, emitted };
}

describe("Phase 2E Endpoint ID & Selection Regression Suite", () => {
  it("generates deterministic, protocol-safe endpoint IDs for long Windows workspace paths and long dynamic OpenAPI/Next.js paths", () => {
    const longWorkspace = "S115-0726-Error-404-FullStack-Next.js--MediApprove With Spaces";
    const longAppRoot = "packages\\services\\medi-approve-api\\nested-subdir\\app-root";
    const longPath =
      "/api/v2/organizations/{organizationId}/departments/{departmentId}/media-approvals/{approvalRequestId}/attachments/{...attachmentSlug}";

    const id1 = buildDeterministicEndpointId({
      workspaceFolder: longWorkspace,
      appRoot: longAppRoot,
      source: "openapi",
      specId: `openapi:${longAppRoot}:specs\\mediapprove-openapi.yaml`,
      method: "DELETE",
      path: longPath,
    });

    // Identical ID across Windows vs POSIX separators and repeated calls
    const id2 = buildDeterministicEndpointId({
      workspaceFolder: longWorkspace,
      appRoot: longAppRoot.replace(/\\/g, "/"),
      source: "openapi",
      specId: `openapi:${longAppRoot.replace(/\\/g, "/")}:specs/mediapprove-openapi.yaml`,
      method: "DELETE",
      path: longPath,
    });

    assert.equal(id1, id2);
    assert.ok(id1.length >= 1 && id1.length <= 128);
    assert.equal(
      validateWebviewToHostMessage({
        type: "selectEndpoint",
        payload: { endpointId: id1 },
      }).valid,
      true
    );

    // Preserves workspace, app, spec, method, and path isolation
    const diffWorkspace = buildDeterministicEndpointId({
      workspaceFolder: "Other-Workspace",
      appRoot: longAppRoot,
      source: "openapi",
      specId: `openapi:${longAppRoot}:specs\\mediapprove-openapi.yaml`,
      method: "DELETE",
      path: longPath,
    });
    const diffMethod = buildDeterministicEndpointId({
      workspaceFolder: longWorkspace,
      appRoot: longAppRoot,
      source: "openapi",
      specId: `openapi:${longAppRoot}:specs\\mediapprove-openapi.yaml`,
      method: "GET",
      path: longPath,
    });
    assert.notEqual(id1, diffWorkspace);
    assert.notEqual(id1, diffMethod);
  });

  it("performs end-to-end discovery and selection for MediApprove-style long workspace, OpenAPI {id}, and Next.js [id]/[...slug] routes", async () => {
    const tmpRoot = fs.mkdtempSync(
      path.join(os.tmpdir(), "S115-0726-Error-404-FullStack-Next.js--MediApprove-")
    );

    try {
      const longPath =
        "/api/v2/organizations/{organizationId}/media-assets/{mediaAssetId}/reviews/{reviewId}/history";
      fs.writeFileSync(
        path.join(tmpRoot, "openapi.json"),
        JSON.stringify({
          openapi: "3.0.3",
          info: { title: "MediApprove API", version: "1.0.0" },
          paths: {
            [longPath]: {
              post: {
                summary: "Record review decision",
                parameters: [
                  { name: "organizationId", in: "path", required: true, schema: { type: "string" } },
                  { name: "mediaAssetId", in: "path", required: true, schema: { type: "string" } },
                  { name: "reviewId", in: "path", required: true, schema: { type: "string" } },
                  { name: "notify", in: "query", required: false, schema: { type: "boolean" } },
                ],
                responses: { "201": { description: "Created" } },
              },
            },
          },
        }),
        "utf8"
      );

      const routeDir = path.join(
        tmpRoot,
        "src",
        "app",
        "api",
        "media",
        "[mediaId]",
        "[...assetPath]"
      );
      fs.mkdirSync(routeDir, { recursive: true });
      fs.writeFileSync(
        path.join(routeDir, "route.ts"),
        "export async function GET() { return Response.json({ ok: true }); }\n",
        "utf8"
      );

      const workspaceName = "S115-0726-Error-404-FullStack-Next.js--MediApprove";
      const { controller, emitted } = createRealDiscoveryHarness(
        workspaceName,
        tmpRoot
      );

      // Repeated scans produce identical endpoint IDs
      const scanA = await discoverWorkspaceApis({
        workspaces: [{ name: workspaceName, rootPath: tmpRoot }],
      });
      const scanB = await discoverWorkspaceApis({
        workspaces: [{ name: workspaceName, rootPath: tmpRoot }],
      });
      assert.deepEqual(
        scanA.endpoints.map((e) => e.id),
        scanB.endpoints.map((e) => e.id)
      );
      assert.equal(scanA.endpoints.length, 2);

      // Run host discovery through controller
      await controller.handleWebviewMessage({ type: "scanWorkspace" });
      const endpoints = controller.getStateSnapshot().endpoints;
      assert.equal(endpoints.length, 2);

      // Verify every discovered endpoint ID passes strict runtime message validation
      for (const ep of endpoints) {
        assert.ok(ep.id.length <= 128);
        assert.equal(ep.id.includes("{"), false);
        assert.equal(ep.id.includes(" "), false);
        const msgCheck = validateWebviewToHostMessage({
          type: "selectEndpoint",
          payload: { endpointId: ep.id },
        });
        assert.equal(
          msgCheck.valid,
          true,
          `Discovered ID failed validation: ${msgCheck.valid ? "" : msgCheck.reason}`
        );
      }

      // Trigger an intentional invalid selection first, then verify valid selection clears stale state cleanly
      await controller.handleWebviewMessage({
        type: "selectEndpoint",
        payload: { endpointId: "missing-stale-id" },
      });
      assert.ok(emitted.some((m) => m.type === "error"));
      const errCountBefore = emitted.filter((m) => m.type === "error").length;

      const openApiEp = endpoints.find((e) => e.primarySource === "openapi")!;
      await controller.handleWebviewMessage({
        type: "selectEndpoint",
        payload: { endpointId: openApiEp.id },
      });

      const errCountAfter = emitted.filter((m) => m.type === "error").length;
      assert.equal(errCountAfter, errCountBefore);

      const snap = controller.getStateSnapshot();
      assert.equal(snap.selectedEndpointId, openApiEp.id);
      assert.equal(snap.requestConfig.method, "POST");
      assert.equal(snap.requestConfig.path, longPath);
      assert.deepEqual(Object.keys(snap.requestConfig.pathParams), [
        "organizationId",
        "mediaAssetId",
        "reviewId",
      ]);
      assert.equal(snap.requestConfig.queryParams[0]?.key, "notify");
      // Must never auto-execute upon selection
      assert.equal(
        emitted.some((m) => m.type === "requestStarted"),
        false
      );

      // Also test selecting dynamic Next.js route with catch-all param
      const nextEp = endpoints.find(
        (e) => e.primarySource === "nextjs-app-router"
      )!;
      await controller.handleWebviewMessage({
        type: "selectEndpoint",
        payload: { endpointId: nextEp.id },
      });
      const nextSnap = controller.getStateSnapshot();
      assert.equal(nextSnap.selectedEndpointId, nextEp.id);
      assert.equal(nextSnap.requestConfig.method, "GET");
      assert.equal(
        nextSnap.requestConfig.path,
        "/api/media/{mediaId}/{...assetPath}"
      );

      controller.dispose();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("continues rejecting malformed, oversized, or braced endpoint identifiers in message validation", () => {
    for (const badId of [
      "",
      "ep with spaces",
      "ep/with/{braces}",
      "../escape",
      "x".repeat(129),
    ]) {
      assert.equal(
        validateWebviewToHostMessage({
          type: "selectEndpoint",
          payload: { endpointId: badId },
        }).valid,
        false
      );
    }
  });
});
