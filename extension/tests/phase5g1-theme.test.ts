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
    if (
      fs.existsSync(path.join(candidate, "package.json")) &&
      fs.existsSync(path.join(candidate, "webview", "styles.css"))
    ) {
      return candidate;
    }
  }
  throw new Error("Could not locate extension root.");
}

const extensionRoot = resolveExtensionRoot();

function hexToRelativeLuminance(hex: string): number {
  const clean = hex.replace(/^#/, "");
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const toLinear = (c: number) =>
    c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = hexToRelativeLuminance(fgHex);
  const l2 = hexToRelativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

describe("Phase 5G.1 — Light Theme Tokens, Accessibility Contrast & Dashboard Polish", () => {
  it("declares complete dark, light, and high-contrast tokens with explicit color-scheme and selection contrast rules", () => {
    const css = fs.readFileSync(
      path.join(extensionRoot, "webview", "styles.css"),
      "utf8"
    );

    assert.ok(css.includes("body.vscode-dark,\nbody.vscode-high-contrast {\n  color-scheme: dark;") || css.includes("body.vscode-dark,\r\nbody.vscode-high-contrast {\r\n  color-scheme: dark;"));
    assert.ok(css.includes("body.vscode-light,\nbody.vscode-high-contrast-light {\n  color-scheme: light;") || css.includes("body.vscode-light,\r\nbody.vscode-high-contrast-light {\r\n  color-scheme: light;"));

    for (const requiredSelector of [
      ".endpoint-row-selected .endpoint-file",
      ".endpoint-row-selected .source-multi",
      ".coverage-bar-fill",
      "--reqly-neutral-bg:",
      "--reqly-neutral-fg:",
      "--reqly-progress-bg:",
      "--reqly-scrollbar:",
      "scrollbar-color: var(--reqly-scrollbar) transparent;",
    ]) {
      assert.equal(
        css.includes(requiredSelector),
        true,
        `styles.css missing required selector/token: ${requiredSelector}`
      );
    }

    // Coverage fill must use semantic variable rather than hardcoded dark hex
    const fillMatch = css.match(/\.coverage-bar-fill\s*\{[^}]*\}/);
    assert.ok(fillMatch);
    assert.ok(fillMatch[0].includes("var(--reqly-progress-bg)"));
    assert.ok(!/#[0-9a-f]{3,6}/i.test(fillMatch[0]));
  });

  it("verifies all Light Theme semantic color fallback pairs meet WCAG AA (>= 4.5:1) contrast", () => {
    const lightPairs: Array<{ label: string; fg: string; bg: string }> = [
      { label: "Primary text on editor", fg: "#1f2328", bg: "#ffffff" },
      { label: "Primary text on sidebar", fg: "#1f2328", bg: "#f6f8fa" },
      { label: "Primary text on inset subtle card", fg: "#1f2328", bg: "#f8fafc" },
      { label: "Muted text on editor", fg: "#57606a", bg: "#ffffff" },
      { label: "Muted text on sidebar", fg: "#57606a", bg: "#f6f8fa" },
      { label: "Link on editor", fg: "#0969da", bg: "#ffffff" },
      { label: "Primary button text", fg: "#ffffff", bg: "#0969da" },
      { label: "Secondary button text", fg: "#1f2328", bg: "#f1f5f9" },
      { label: "Neutral badge", fg: "#334155", bg: "#f1f5f9" },
      { label: "OK / GET-POST green badge", fg: "#116329", bg: "#dafbe1" },
      { label: "Warn / PATCH amber badge", fg: "#7d4e00", bg: "#fff8c5" },
      { label: "Error / DELETE red badge", fg: "#b91c1c", bg: "#ffebe9" },
      { label: "Info / GET blue badge", fg: "#0550ae", bg: "#ddf4ff" },
      { label: "PUT orange badge", fg: "#9a3412", bg: "#ffedd5" },
      { label: "HEAD/OPTIONS purple badge", fg: "#6b21a8", bg: "#f3e8ff" },
    ];

    for (const pair of lightPairs) {
      const ratio = contrastRatio(pair.fg, pair.bg);
      assert.ok(
        ratio >= 4.5,
        `WCAG AA failure for ${pair.label} (${pair.fg} on ${pair.bg}): ${ratio.toFixed(2)}:1`
      );
    }
  });

  it("preserves withheld score safety cue and consistent checkbox/outcome styling in SecurityDashboard", () => {
    const secTsx = fs.readFileSync(
      path.join(extensionRoot, "webview", "components", "SecurityDashboard.tsx"),
      "utf8"
    );

    assert.ok(secTsx.includes("CHECK_OUTCOME_BADGE"));
    assert.ok(secTsx.includes('scoreSummary && scoreSummary.score !== null'));
    assert.ok(secTsx.includes('className="reqly-checkbox"'));
    assert.ok(secTsx.includes("Authorization (Dual-Identity): Untested / Deferred"));
  });
});
