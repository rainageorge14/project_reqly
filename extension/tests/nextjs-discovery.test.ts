import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  NEXTJS_MAX_ROUTE_FILE_BYTES,
  classifyNextJsRoutePath,
  importNextJsRouteFromFile,
  parseNextJsRouteContent,
} from "../src/services/nextjs-discovery";
import type { DiscoveryFileSystem } from "../src/services/discovery-fs";

describe("Next.js App Router Discovery", () => {
  it("classifies static, dynamic, route groups, catch-all, and optional catch-all routes", () => {
    const rootApi = classifyNextJsRoutePath("app/api/route.ts");
    assert.equal(rootApi.kind, "supported");
    if (rootApi.kind === "supported") {
      assert.equal(rootApi.apiPath, "/api");
      assert.equal(rootApi.appRoot, ".");
    }

    const srcDynamic = classifyNextJsRoutePath("src/app/api/users/[id]/route.ts");
    assert.equal(srcDynamic.kind, "supported");
    if (srcDynamic.kind === "supported") {
      assert.equal(srcDynamic.apiPath, "/api/users/{id}");
      assert.equal(srcDynamic.parameters.length, 1);
      assert.equal(srcDynamic.parameters[0].pathKind, "normal");
      assert.equal(srcDynamic.parameters[0].required, true);
    }

    const groupRoute = classifyNextJsRoutePath(
      "apps/web/src/app/api/(v1)/(internal)/orders/route.js"
    );
    assert.equal(groupRoute.kind, "supported");
    if (groupRoute.kind === "supported") {
      assert.equal(groupRoute.appRoot, "apps/web");
      assert.equal(groupRoute.apiPath, "/api/orders");
    }

    const catchAll = classifyNextJsRoutePath("app/api/files/[...slug]/route.ts");
    assert.equal(catchAll.kind, "supported");
    if (catchAll.kind === "supported") {
      assert.equal(catchAll.apiPath, "/api/files/{...slug}");
      assert.equal(catchAll.parameters[0].pathKind, "catch-all");
      assert.equal(catchAll.parameters[0].required, true);
    }

    const optCatchAll = classifyNextJsRoutePath(
      "app/api/docs/[[...slug]]/route.ts"
    );
    assert.equal(optCatchAll.kind, "supported");
    if (optCatchAll.kind === "supported") {
      assert.equal(optCatchAll.apiPath, "/api/docs/{...slug?}");
      assert.equal(optCatchAll.parameters[0].pathKind, "optional-catch-all");
      assert.equal(optCatchAll.parameters[0].required, false);
    }
  });

  it("flags private folders, parallel slots, intercepting routes, Pages Router, and unsupported patterns", () => {
    const privateFolder = classifyNextJsRoutePath(
      "app/api/_internal/route.ts"
    );
    assert.equal(privateFolder.kind, "unsupported");

    const prePrivate = classifyNextJsRoutePath(
      "app/_hidden/api/users/route.ts"
    );
    assert.equal(prePrivate.kind, "unsupported");

    const parallelSlot = classifyNextJsRoutePath("app/@modal/api/users/route.ts");
    assert.equal(parallelSlot.kind, "unsupported");

    const intercepting = classifyNextJsRoutePath(
      "app/api/(.)users/route.ts"
    );
    assert.equal(intercepting.kind, "unsupported");

    const pagesRouter = classifyNextJsRoutePath("pages/api/users.ts");
    assert.equal(pagesRouter.kind, "unsupported");

    const badExt = classifyNextJsRoutePath("app/api/users/route.tsx");
    assert.equal(badExt.kind, "unsupported");

    const afterCatchAll = classifyNextJsRoutePath(
      "app/api/[...slug]/extra/route.ts"
    );
    assert.equal(afterCatchAll.kind, "unsupported");
  });

  it("detects function, variable, named, destructured exports, and re-exports with exact line numbers", () => {
    const code = `import { NextResponse } from "next/server";
export const runtime = "edge";

export async function GET() {
  return NextResponse.json({ ok: true });
}

export const POST = async () => NextResponse.json({ created: true }),
  PUT = async () => NextResponse.json({ updated: true });

function handleDelete() {
  return NextResponse.json({ deleted: true });
}

const handlers = { PATCH: () => NextResponse.json({}) };
export const { PATCH } = handlers;
export { handleDelete as DELETE };
export { OPTIONS } from "./shared";
export type { HEAD } from "./shared";
`;

    const parsed = parseNextJsRouteContent({
      content: code,
      sourceFile: "app/api/items/[itemId]/route.ts",
      workspaceFolder: "my-ws",
    });

    assert.equal(parsed.diagnostics.length, 0);
    const methods = parsed.endpoints.map((e) => e.method);
    assert.deepEqual(methods, ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

    const getEp = parsed.endpoints.find((e) => e.method === "GET")!;
    assert.equal(getEp.confidence, "inferred");
    assert.equal(getEp.runtimeVerified, false);
    assert.equal(getEp.primarySource, "nextjs-app-router");
    assert.equal(getEp.sources[0].lineNumber, 4);
    assert.equal(getEp.sources[0].sourceFile, "app/api/items/[itemId]/route.ts");

    const deleteEp = parsed.endpoints.find((e) => e.method === "DELETE")!;
    assert.equal(deleteEp.sources[0].lineNumber, 17);
  });

  it("ignores misleading HTTP method names inside comments and strings", () => {
    const code = `// export async function DELETE() {}
/*
  export const POST = () => {};
*/
const docs = "export function PUT() {}";
const tpl = \`export function PATCH() {}\`;

export async function GET() {
  return Response.json({ docs, tpl });
}
`;

    const parsed = parseNextJsRouteContent({
      content: code,
      sourceFile: "app/api/safe/route.ts",
      workspaceFolder: "ws",
    });

    assert.equal(parsed.endpoints.length, 1);
    assert.equal(parsed.endpoints[0].method, "GET");
    assert.equal(parsed.diagnostics.length, 0);
  });

  it("flags wildcard re-exports, CommonJS exports, default exports, and rest destructuring as ambiguous", () => {
    const code = `export * from "./handlers";
export * as ns from "./ns";
export default function handler() {}
export const { ...rest } = { GET: () => {} };
module.exports = { POST: () => {} };
exports.PUT = () => {};
`;

    const parsed = parseNextJsRouteContent({
      content: code,
      sourceFile: "app/api/ambiguous/route.js",
      workspaceFolder: "ws",
    });

    assert.equal(parsed.endpoints.length, 0);
    const codes = parsed.diagnostics.map((d) => d.code);
    assert.equal(codes.length, 6);
    assert.ok(codes.every((c) => c === "AMBIGUOUS_EXPORTS"));
  });

  it("rejects oversized Next.js route files before reading", async () => {
    let readCalled = false;
    const mockFs: DiscoveryFileSystem = {
      async lstat() {
        return {
          size: NEXTJS_MAX_ROUTE_FILE_BYTES + 1,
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
        return "";
      },
    };

    const res = await importNextJsRouteFromFile({
      filePath: "/ws/app/api/big/route.ts",
      sourceFile: "app/api/big/route.ts",
      workspaceFolder: "ws",
      fs: mockFs,
    });

    assert.equal(readCalled, false);
    assert.equal(res.success, false);
    if (!res.success) {
      assert.equal(res.diagnostics[0].code, "FILE_TOO_LARGE");
    }
  });
});
