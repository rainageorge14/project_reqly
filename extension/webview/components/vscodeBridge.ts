import { HttpMethod, RequestConfiguration } from "../../src/types/api";
import { WebviewToHostMessage } from "../../src/types/messages";

interface VsCodeWebviewApi {
  postMessage(message: WebviewToHostMessage): void;
}

declare function acquireVsCodeApi(): VsCodeWebviewApi;

const vscodeApi: VsCodeWebviewApi | null =
  typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;

export function postToHost(message: WebviewToHostMessage): void {
  vscodeApi?.postMessage(message);
}

let reqCounter = 0;

export function createClientRequestId(): string {
  reqCounter += 1;
  return `req-${Date.now()}-${reqCounter}`;
}

export function getMethodColorClass(method: HttpMethod): string {
  switch (method) {
    case "GET":
      return "method-get";
    case "POST":
      return "method-post";
    case "PUT":
      return "method-put";
    case "PATCH":
      return "method-patch";
    case "DELETE":
      return "method-delete";
    case "HEAD":
      return "method-head";
    default:
    case "OPTIONS":
      return "method-options";
  }
}

export function formatResponseSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function describeResponseOutcome(
  response?: { status: number; redirected?: boolean },
  error?: { cancelled?: boolean }
): {
  kind: "success" | "redirect" | "http-error" | "cancelled" | "transport-error";
  label: string;
  badgeClass: string;
} {
  if (error) {
    return error.cancelled
      ? { kind: "cancelled", label: "Cancelled", badgeClass: "badge-warn" }
      : { kind: "transport-error", label: "Transport Error", badgeClass: "badge-error" };
  }
  if (!response) {
    return { kind: "transport-error", label: "No Response", badgeClass: "badge-neutral" };
  }
  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    return { kind: "redirect", label: "Redirect", badgeClass: "badge-warn" };
  }
  if (response.status >= 400) {
    return { kind: "http-error", label: "HTTP Error", badgeClass: "badge-error" };
  }
  return { kind: "success", label: "Success", badgeClass: "badge-ok" };
}

export function isLoopbackUrlSyntaxValid(rawUrl: string): {
  valid: boolean;
  reason?: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, reason: "Base URL cannot be empty." };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    return { valid: false, reason: "Base URL cannot contain whitespace or control characters." };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, reason: "Only http:// and https:// are permitted." };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, reason: "Embedded credentials are not permitted." };
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]") {
      return {
        valid: false,
        reason: "Only localhost, 127.0.0.1, or [::1] hosts are permitted.",
      };
    }
    if (parsed.search || parsed.hash) {
      return { valid: false, reason: "Base URL must not contain query or hash." };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: "Invalid URL format." };
  }
}

export function extractTemplatePlaceholders(pathTemplate: string): Array<{
  name: string;
  kind: "normal" | "catch-all" | "optional-catch-all";
  required: boolean;
}> {
  const seen = new Set<string>();
  const results: Array<{
    name: string;
    kind: "normal" | "catch-all" | "optional-catch-all";
    required: boolean;
  }> = [];

  for (const seg of pathTemplate.split("/")) {
    const opt = /^\{\.\.\.([A-Za-z0-9_.-]+)\?\}$/.exec(seg);
    if (opt && !seen.has(opt[1])) {
      seen.add(opt[1]);
      results.push({ name: opt[1], kind: "optional-catch-all", required: false });
      continue;
    }
    const catchAll = /^\{\.\.\.([A-Za-z0-9_.-]+)\}$/.exec(seg);
    if (catchAll && !seen.has(catchAll[1])) {
      seen.add(catchAll[1]);
      results.push({ name: catchAll[1], kind: "catch-all", required: true });
      continue;
    }
    const braceMatches = seg.matchAll(/\{([A-Za-z0-9_.-]+)\}/g);
    for (const m of braceMatches) {
      if (!seen.has(m[1])) {
        seen.add(m[1]);
        results.push({ name: m[1], kind: "normal", required: true });
      }
    }
    const colon = /^:([A-Za-z0-9_-]+)$/.exec(seg);
    if (colon && !seen.has(colon[1])) {
      seen.add(colon[1]);
      results.push({ name: colon[1], kind: "normal", required: true });
    }
  }

  return results;
}

export function computeResolvedUrlPreview(config: RequestConfiguration): {
  preview: string;
  missingRequiredParams: string[];
} {
  const missingRequiredParams: string[] = [];
  const baseTrimmed = config.baseUrl.replace(/\/+$/, "");

  const segments = config.path.split("/").flatMap((seg, idx) => {
    if (idx === 0 && seg === "") return [];
    const opt = /^\{\.\.\.([A-Za-z0-9_.-]+)\?\}$/.exec(seg);
    if (opt) {
      const val = config.pathParams[opt[1]]?.trim();
      if (!val) return [];
      return val
        .replace(/^\/+|\/+$/g, "")
        .split("/")
        .filter(Boolean)
        .map((p) => encodeURIComponent(p));
    }
    const catchAll = /^\{\.\.\.([A-Za-z0-9_.-]+)\}$/.exec(seg);
    if (catchAll) {
      const val = config.pathParams[catchAll[1]]?.trim();
      if (!val) {
        missingRequiredParams.push(catchAll[1]);
        return [`{...${catchAll[1]}}`];
      }
      return val
        .replace(/^\/+|\/+$/g, "")
        .split("/")
        .filter(Boolean)
        .map((p) => encodeURIComponent(p));
    }

    let nextSeg = seg;
    const braceRegex = /\{([A-Za-z0-9_.-]+)\}/g;
    for (const m of seg.matchAll(braceRegex)) {
      const name = m[1];
      const val = config.pathParams[name];
      if (!val) {
        missingRequiredParams.push(name);
      } else {
        nextSeg = nextSeg.replace(m[0], encodeURIComponent(val));
      }
    }
    if (nextSeg.startsWith(":")) {
      const name = nextSeg.slice(1);
      const val = config.pathParams[name];
      if (!val) {
        missingRequiredParams.push(name);
      } else {
        nextSeg = encodeURIComponent(val);
      }
    }
    return [nextSeg];
  });

  const enabledQuery = config.queryParams.filter((q) => q.enabled && q.key.trim());
  const qs =
    enabledQuery.length > 0
      ? `?${enabledQuery
          .map(
            (q) =>
              `${encodeURIComponent(q.key.trim())}=${encodeURIComponent(q.value)}`
          )
          .join("&")}`
      : "";

  return {
    preview: `${baseTrimmed}/${segments.join("/")}${qs}`,
    missingRequiredParams,
  };
}
