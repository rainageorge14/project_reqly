import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";

function resolveExtensionRoot(): string {
  const candidates = [
    path.resolve(__dirname, ".."),
    process.cwd(),
    path.resolve(process.cwd(), "extension"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "package.json"))) {
      return candidate;
    }
  }
  throw new Error("Could not locate extension root containing package.json");
}

const extensionRoot = resolveExtensionRoot();

describe("Phase 5C — Extension Release Metadata & Branding Integrity", () => {
  it("declares valid release identity, MIT license, categories, keywords, and repository metadata", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(extensionRoot, "package.json"), "utf8")
    ) as Record<string, unknown>;

    assert.equal(pkg.name, "reqly-studio");
    assert.equal(pkg.displayName, "Reqly Studio — API Testing & Security");
    assert.equal(pkg.version, "0.1.1");
    assert.equal(pkg.publisher, "rainageorge");
    assert.equal(pkg.author, "Raina George");
    assert.equal((pkg.engines as Record<string, string>)?.vscode, "^1.90.0");
    assert.equal(pkg.license, "MIT");
    assert.equal("browser" in pkg, false, "Must not declare browser web extension entrypoint");

    assert.equal(typeof pkg.description, "string");
    const desc = String(pkg.description);
    assert.ok(desc.includes("Local-first"));
    assert.ok(desc.includes("consent-gated"));
    assert.ok(!/antigravity|cloud sync|guaranteed/i.test(desc));

    assert.deepEqual(pkg.categories, ["Testing", "AI"]);
    assert.deepEqual(pkg.keywords, [
      "api",
      "api-testing",
      "openapi",
      "rest",
      "security-testing",
      "nextjs",
      "developer-tools",
      "gemini",
      "api-discovery",
    ]);

    assert.deepEqual(pkg.repository, {
      type: "git",
      url: "https://github.com/rainageorge14/project_reqly.git",
      directory: "extension",
    });
    assert.equal(
      pkg.homepage,
      "https://github.com/rainageorge14/project_reqly#readme"
    );
    assert.deepEqual(pkg.bugs, {
      url: "https://github.com/rainageorge14/project_reqly/issues",
    });
  });

  it("declares accurate Workspace Trust and virtual workspace capabilities alongside valid branding assets", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(extensionRoot, "package.json"), "utf8")
    ) as {
      icon?: string;
      main?: string;
      capabilities?: {
        untrustedWorkspaces?: { supported?: unknown; description?: string };
        virtualWorkspaces?: { supported?: unknown; description?: string };
      };
      contributes?: {
        viewsContainers?: { activitybar?: Array<{ icon?: string }> };
      };
    };

    assert.equal(pkg.main, "./dist/extension.js");
    assert.equal(pkg.capabilities?.untrustedWorkspaces?.supported, "limited");
    assert.ok(
      typeof pkg.capabilities?.untrustedWorkspaces?.description === "string" &&
        pkg.capabilities.untrustedWorkspaces.description.length > 20
    );
    assert.equal(pkg.capabilities?.virtualWorkspaces?.supported, false);

    assert.equal(pkg.icon, "media/reqly-icon.png");
    const pngPath = path.join(extensionRoot, pkg.icon!);
    assert.equal(fs.existsSync(pngPath), true);
    const pngBuf = fs.readFileSync(pngPath);
    assert.equal(
      pngBuf.subarray(0, 8).toString("hex"),
      "89504e470d0a1a0a",
      "Extension icon must be a valid PNG"
    );
    assert.equal(pngBuf.readUInt32BE(16), 512, "Icon width must be 512px");
    assert.equal(pngBuf.readUInt32BE(20), 512, "Icon height must be 512px");
    assert.equal(pngBuf[25], 6, "Icon PNG must use RGBA color type (alpha transparency)");

    const activityIcon = pkg.contributes?.viewsContainers?.activitybar?.[0]?.icon;
    assert.equal(activityIcon, "media/reqly-activity.svg");
    const svgContent = fs.readFileSync(path.join(extensionRoot, activityIcon!), "utf8");
    assert.ok(svgContent.includes("<svg"));
    assert.ok(svgContent.includes('fill="currentColor"'));
  });

  it("includes extension-scoped MIT LICENSE covering extension/ and six shared lib/openapi files only", () => {
    const licensePath = path.join(extensionRoot, "LICENSE");
    assert.equal(fs.existsSync(licensePath), true, "extension/LICENSE must exist");
    const repoRoot = path.resolve(extensionRoot, "..");
    assert.equal(
      fs.existsSync(path.join(repoRoot, "LICENSE")),
      false,
      "Root repository LICENSE must not exist (extension-only scope)"
    );

    const licenseText = fs.readFileSync(licensePath, "utf8");
    assert.ok(licenseText.includes("MIT License"));
    assert.ok(licenseText.includes("Copyright (c) 2026 Raina George"));
    assert.ok(licenseText.includes("LICENSING SCOPE STATEMENT"));
    assert.ok(licenseText.includes("rainageorge.reqly-studio"));
    for (const sharedPath of [
      "lib/openapi/index.ts",
      "lib/openapi/normalizer.ts",
      "lib/openapi/parser.ts",
      "lib/openapi/resolver.ts",
      "lib/openapi/validator.ts",
      "lib/openapi/types.ts",
    ]) {
      assert.ok(
        licenseText.includes(sharedPath),
        `extension/LICENSE must enumerate ${sharedPath}`
      );
    }
  });

  it("includes THIRD_PARTY_NOTICES.txt for all five bundled runtime dependencies", () => {
    const noticesPath = path.join(extensionRoot, "THIRD_PARTY_NOTICES.txt");
    assert.equal(
      fs.existsSync(noticesPath),
      true,
      "extension/THIRD_PARTY_NOTICES.txt must exist"
    );
    const text = fs.readFileSync(noticesPath, "utf8");
    assert.ok(text.includes("rainageorge.reqly-studio v0.1.1"));
    for (const required of [
      "react (version 19.2.8)",
      "react-dom (version 19.2.8)",
      "scheduler (version 0.27.0",
      "yaml (version 2.9.1)",
      "typescript (version 5.9.3)",
      "Copyright (c) Meta Platforms, Inc. and affiliates.",
      "Copyright Eemeli Aro <eemeli@gmail.com>",
      "Apache License",
      "Version 2.0, January 2004",
      "TypeScript ThirdPartyNotices",
    ]) {
      assert.ok(text.includes(required), `THIRD_PARTY_NOTICES.txt missing "${required}"`);
    }
  });
});
