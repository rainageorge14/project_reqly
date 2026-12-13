import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  describeResponseOutcome,
  formatResponseSize,
  getMethodColorClass,
} from "../webview/components/vscodeBridge";

describe("Phase 4F Webview Presentation Helpers", () => {
  it("formats response byte sizes cleanly across B, KB, and MB bounds", () => {
    assert.equal(formatResponseSize(-5), "0 B");
    assert.equal(formatResponseSize(Number.NaN), "0 B");
    assert.equal(formatResponseSize(0), "0 B");
    assert.equal(formatResponseSize(512), "512 B");
    assert.equal(formatResponseSize(1024), "1.0 KB");
    assert.equal(formatResponseSize(15_360), "15.0 KB");
    assert.equal(formatResponseSize(1_048_576), "1.00 MB");
  });

  it("distinguishes HTTP success, redirects, HTTP error responses, cancellations, and transport errors", () => {
    assert.equal(describeResponseOutcome({ status: 200 }).kind, "success");
    assert.equal(describeResponseOutcome({ status: 200 }).label, "Success");

    assert.equal(describeResponseOutcome({ status: 302, redirected: true }).kind, "redirect");
    assert.equal(describeResponseOutcome({ status: 307 }).kind, "redirect");

    assert.equal(describeResponseOutcome({ status: 404 }).kind, "http-error");
    assert.equal(describeResponseOutcome({ status: 500 }).label, "HTTP Error");

    assert.equal(describeResponseOutcome(undefined, { cancelled: true }).kind, "cancelled");
    assert.equal(describeResponseOutcome(undefined, { cancelled: true }).label, "Cancelled");

    assert.equal(describeResponseOutcome(undefined, { cancelled: false }).kind, "transport-error");
    assert.equal(describeResponseOutcome(undefined, { cancelled: false }).label, "Transport Error");
  });

  it("maps uppercase HTTP methods to lowercase badge CSS classes", () => {
    assert.equal(getMethodColorClass("GET"), "method-get");
    assert.equal(getMethodColorClass("POST"), "method-post");
    assert.equal(getMethodColorClass("PUT"), "method-put");
    assert.equal(getMethodColorClass("PATCH"), "method-patch");
    assert.equal(getMethodColorClass("DELETE"), "method-delete");
    assert.equal(getMethodColorClass("HEAD"), "method-head");
    assert.equal(getMethodColorClass("OPTIONS"), "method-options");
  });
});
