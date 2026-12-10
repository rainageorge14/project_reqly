import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  OPENAPI_MAX_ALIASES,
  OPENAPI_MAX_SIZE_BYTES,
  importOpenApiFromFile,
  isCandidateOpenApiFilename,
  parseOpenApiSpecificationContent,
} from "../src/services/openapi-discovery";
import type { DiscoveryFileSystem } from "../src/services/discovery-fs";

describe("OpenAPI Discovery Service", () => {
  it("detects candidate OpenAPI and Swagger filenames", () => {
    assert.equal(isCandidateOpenApiFilename("openapi.json"), true);
    assert.equal(isCandidateOpenApiFilename("openapi.yaml"), true);
    assert.equal(isCandidateOpenApiFilename("swagger.yml"), true);
    assert.equal(isCandidateOpenApiFilename("users-openapi.yaml"), true);
    assert.equal(isCandidateOpenApiFilename("billing-api-spec.json"), true);
    assert.equal(isCandidateOpenApiFilename("package.json"), false);
    assert.equal(isCandidateOpenApiFilename("tsconfig.json"), false);
  });

  it("parses valid OpenAPI 3.x JSON with parameters, request body, statuses, and servers", () => {
    const spec = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Orders API", version: "1.2.0" },
      servers: [
        { url: "https://api.production.example.com/v1", description: "Prod" },
        { url: "http://127.0.0.1:4000", description: "Local" },
      ],
      components: {
        securitySchemes: {
          bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
        },
        schemas: {
          CreateOrder: {
            type: "object",
            properties: {
              item: { type: "string", example: "book" },
            },
          },
        },
      },
      paths: {
        "/api/orders/{orderId}": {
          post: {
            summary: "Update order",
            tags: ["orders"],
            security: [{ bearerAuth: [] }],
            parameters: [
              {
                name: "orderId",
                in: "path",
                required: true,
                schema: { type: "string" },
              },
              {
                name: "dryRun",
                in: "query",
                required: false,
                schema: { type: "boolean" },
                example: "true",
              },
            ],
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/CreateOrder" },
                  example: { item: "book" },
                },
              },
            },
            responses: {
              "200": { description: "OK" },
              "400": { description: "Bad Request" },
            },
          },
        },
      },
    });

    const parsed = parseOpenApiSpecificationContent({
      content: spec,
      sourceFile: "openapi.json",
      workspaceFolder: "workspace-a",
      appRoot: ".",
    });

    assert.equal(parsed.success, true);
    if (!parsed.success) return;

    assert.equal(parsed.output.specTitle, "Orders API");
    assert.equal(parsed.output.endpoints.length, 1);
    const ep = parsed.output.endpoints[0];
    assert.equal(ep.method, "POST");
    assert.equal(ep.path, "/api/orders/{orderId}");
    assert.equal(ep.confidence, "confirmed");
    assert.equal(ep.runtimeVerified, false);
    assert.equal(ep.primarySource, "openapi");
    assert.deepEqual(ep.tags, ["orders"]);
    assert.deepEqual(ep.expectedStatuses, [200, 400]);
    assert.equal(ep.parameters.length, 2);
    assert.equal(ep.parameters[0].location, "path");
    assert.equal(ep.parameters[0].pathKind, "normal");
    assert.equal(ep.parameters[1].value, "true");
    assert.ok(ep.requestBodyTemplate?.exampleJson?.includes('"item": "book"'));

    // Security schemes extracted
    assert.equal(parsed.output.securitySchemes.length, 1);
    assert.equal(parsed.output.securitySchemes[0].name, "bearerAuth");
    assert.ok(ep.securityHints?.[0].includes("bearer"));

    // Non-loopback server URLs are informational only and flagged
    assert.equal(parsed.output.declaredServers.length, 2);
    assert.equal(parsed.output.declaredServers[0].approvedLoopback, false);
    assert.equal(parsed.output.declaredServers[1].approvedLoopback, true);
    assert.ok(
      parsed.output.diagnostics.some((d) =>
        d.message.includes("informational only")
      )
    );
  });

  it("parses valid OpenAPI 3.1 YAML with local references", () => {
    const yaml = `
openapi: "3.1.0"
info:
  title: Users YAML API
  version: "1.0.0"
components:
  schemas:
    User:
      type: object
      properties:
        id:
          type: string
paths:
  /api/users:
    get:
      summary: List users
      responses:
        "200":
          description: Ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
`;
    const parsed = parseOpenApiSpecificationContent({
      content: yaml,
      sourceFile: "openapi.yaml",
      workspaceFolder: "workspace-a",
      appRoot: ".",
    });

    assert.equal(parsed.success, true);
    if (!parsed.success) return;
    assert.equal(parsed.output.endpoints.length, 1);
    assert.equal(parsed.output.endpoints[0].method, "GET");
    assert.equal(parsed.output.endpoints[0].path, "/api/users");
  });

  it("rejects Swagger 2.0 specifications with clear diagnostic", () => {
    const swagger2 = JSON.stringify({
      swagger: "2.0",
      info: { title: "Legacy", version: "1.0" },
      paths: { "/users": { get: { responses: { "200": { description: "ok" } } } } },
    });

    const parsed = parseOpenApiSpecificationContent({
      content: swagger2,
      sourceFile: "swagger.json",
      workspaceFolder: "workspace-a",
      appRoot: ".",
    });

    assert.equal(parsed.success, false);
    if (parsed.success) return;
    assert.equal(parsed.diagnostics[0].code, "INVALID_SPEC");
    assert.ok(parsed.diagnostics[0].message.includes("Swagger 2.0"));
  });

  it("rejects malformed specs and specs missing paths", () => {
    const broken = parseOpenApiSpecificationContent({
      content: "{ not valid json :::",
      sourceFile: "openapi.json",
      workspaceFolder: "ws",
      appRoot: ".",
    });
    assert.equal(broken.success, false);

    const missingPaths = parseOpenApiSpecificationContent({
      content: JSON.stringify({ openapi: "3.0.0", info: { title: "NoPaths", version: "1.0" } }),
      sourceFile: "openapi.json",
      workspaceFolder: "ws",
      appRoot: ".",
    });
    assert.equal(missingPaths.success, false);
    if (!missingPaths.success) {
      assert.equal(missingPaths.diagnostics[0].code, "INVALID_SPEC");
    }
  });

  it("handles circular local $ref safely without crashing", () => {
    const spec = JSON.stringify({
      openapi: "3.0.0",
      info: { title: "Circular API", version: "1.0.0" },
      components: {
        schemas: {
          Node: {
            type: "object",
            properties: {
              value: { type: "string" },
              next: { $ref: "#/components/schemas/Node" },
            },
          },
        },
      },
      paths: {
        "/api/tree": {
          post: {
            requestBody: {
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Node" },
                },
              },
            },
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });

    const parsed = parseOpenApiSpecificationContent({
      content: spec,
      sourceFile: "openapi.json",
      workspaceFolder: "ws",
      appRoot: ".",
    });
    assert.equal(parsed.success, true);
    if (!parsed.success) return;
    assert.equal(parsed.output.endpoints.length, 1);
  });

  it("rejects remote $ref URLs without fetching them", () => {
    const spec = JSON.stringify({
      openapi: "3.0.0",
      info: { title: "Remote Ref API", version: "1.0.0" },
      paths: {
        "/api/external": {
          post: {
            requestBody: {
              content: {
                "application/json": {
                  schema: { $ref: "https://evil.example.com/schema.json#/User" },
                },
              },
            },
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });

    const parsed = parseOpenApiSpecificationContent({
      content: spec,
      sourceFile: "openapi.json",
      workspaceFolder: "ws",
      appRoot: ".",
    });

    assert.equal(parsed.success, true);
    if (!parsed.success) return;
    assert.ok(
      parsed.output.diagnostics.some(
        (d) =>
          d.code === "INVALID_SPEC" && d.message.toLowerCase().includes("remote")
      )
    );
  });

  it("rejects oversized OpenAPI files before reading full contents", async () => {
    let readCalled = false;
    const mockFs: DiscoveryFileSystem = {
      async lstat() {
        return {
          size: OPENAPI_MAX_SIZE_BYTES + 1,
          isFile: true,
          isDirectory: false,
          isSymbolicLink: false,
        };
      },
      async realpath(p) {
        return p;
      },
      async readdir() {
        return [];
      },
      async readTextFileBounded() {
        readCalled = true;
        return "{}";
      },
    };

    const result = await importOpenApiFromFile({
      filePath: "/ws/huge-openapi.json",
      sourceFile: "huge-openapi.json",
      workspaceFolder: "ws",
      appRoot: ".",
      fs: mockFs,
    });

    assert.equal(readCalled, false);
    assert.equal(result.success, false);
    if (!result.success) {
      assert.equal(result.diagnostics[0].code, "FILE_TOO_LARGE");
    }
  });

  it("rejects excessive YAML aliases and deeply nested documents", () => {
    const aliases = Array.from(
      { length: OPENAPI_MAX_ALIASES + 5 },
      (_, idx) => `  item${idx}: *base`
    ).join("\n");
    const aliasYaml = `openapi: "3.0.0"
info:
  title: Alias Bomb
  version: "1.0"
x-base: &base
  a: 1
x-list:
${aliases}
paths:
  /ping:
    get:
      responses:
        "200":
          description: ok
`;
    const aliasResult = parseOpenApiSpecificationContent({
      content: aliasYaml,
      sourceFile: "bomb.yaml",
      workspaceFolder: "ws",
      appRoot: ".",
    });
    assert.equal(aliasResult.success, false);
    if (!aliasResult.success) {
      assert.equal(aliasResult.diagnostics[0].code, "INVALID_SPEC");
    }

    // Build deep nested JSON (> 48 levels)
    let nested: Record<string, unknown> = { type: "string" };
    for (let i = 0; i < 60; i++) {
      nested = { child: nested };
    }
    const deepJson = JSON.stringify({
      openapi: "3.0.0",
      info: { title: "Deep", version: "1.0" },
      components: { schemas: { Deep: nested } },
      paths: { "/ping": { get: { responses: { "200": { description: "ok" } } } } },
    });
    const deepResult = parseOpenApiSpecificationContent({
      content: deepJson,
      sourceFile: "deep.json",
      workspaceFolder: "ws",
      appRoot: ".",
    });
    assert.equal(deepResult.success, false);
  });
});
