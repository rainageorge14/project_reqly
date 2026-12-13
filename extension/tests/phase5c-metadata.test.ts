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
  it("declares valid identity, categories, keywords, repository metadata, and excludes unapproved license", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(extensionRoot, "package.json"), "utf8")
    ) as Record<string, unknown>;

    assert.equal(pkg.name, "reqly");
    assert.equal(pkg.displayName, "Reqly — API Testing & Security");
    assert.equal(pkg.version, "0.1.0");
    assert.equal(pkg.publisher, "reqly-dev");
    assert.equal((pkg.engines as Record<string, string>)?.vscode, "^1.90.0");
    assert.equal("license" in pkg, false, "Must not declare an unapproved license");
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
});
