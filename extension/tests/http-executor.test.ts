import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import {
  AuthResolver,
  SecretStore,
} from "../src/services/auth-resolver";
import {
  ExecutionSecurityContext,
  LoopbackHttpExecutor,
  pinnedLoopbackLookup,
} from "../src/services/http-executor";
import {
  HistoryStorageBackend,
  RequestHistoryService,
} from "../src/services/request-history";
import { HttpMethod, RequestConfiguration } from "../src/types/api";

// --- Minimal Pure-Node Self-Signed X.509 v3 Certificate Generator (zero OpenSSL CLI dependency) ---

function derLength(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value: number): Buffer {
  return derTag(0x02, Buffer.from([value]));
}

function derOid(oidBytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(oidBytes));
}

function derBitString(content: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), content]));
}

function derOctetString(content: Buffer): Buffer {
  return derTag(0x04, content);
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
}

function createSelfSignedLocalhostCert(options?: {
  dnsNames?: string[];
  ipv4Addresses?: number[][];
}): { key: string; cert: string } {
  const dnsNames = options?.dnsNames ?? ["localhost"];
  const ipv4Addresses = options?.ipv4Addresses ?? [[127, 0, 0, 1]];
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });

  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const sha256RsaOid = derSeq(
    derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), // 1.2.840.113549.1.1.11
    derTag(0x05, Buffer.alloc(0)) // NULL
  );

  // CN
  const cnAttr = derSet(
    derSeq(
      derOid([0x55, 0x04, 0x03]), // 2.5.4.3 (CN)
      derTag(0x0c, Buffer.from(dnsNames[0] || "127.0.0.1", "utf8"))
    )
  );
  const name = derSeq(cnAttr);

  const now = new Date();
  const later = new Date(now.getTime() + 24 * 60 * 60 * 1000);
  const validity = derSeq(derUtcTime(now), derUtcTime(later));

  const sanEntries: Buffer[] = [
    ...dnsNames.map((d) => derTag(0x82, Buffer.from(d, "ascii"))),
    ...ipv4Addresses.map((ip) => derTag(0x87, Buffer.from(ip))),
  ];
  const sanValue = derOctetString(derSeq(...sanEntries));
  const sanExt = derSeq(derOid([0x55, 0x1d, 0x11]), sanValue);
  const extensions = derTag(0xa3, derSeq(sanExt));

  const tbs = derSeq(
    derTag(0xa0, derInt(2)), // v3
    derInt(1),
    sha256RsaOid,
    name,
    validity,
    name,
    spkiDer,
    extensions
  );

  const signature = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSeq(tbs, sha256RsaOid, derBitString(signature));
  const b64 = certDer.toString("base64").match(/.{1,64}/g)!.join("\n");

  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

// --- Test Fixtures ---

function createMemoryDeps(options?: {
  trusted?: boolean;
  confirmResult?: boolean | ((method: HttpMethod) => boolean);
  maxConcurrentRequests?: number;
  maxResponseBodyBytes?: number;
}) {
  const secrets = new Map<string, string>();
  const store: SecretStore = {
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

  const files = new Map<string, unknown>();
  const backend: HistoryStorageBackend = {
    async readJsonFile<T>(name: string) {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown) {
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };

  const prompts: Array<{ method: HttpMethod; sanitizedTarget: string }> = [];
  const securityContext: ExecutionSecurityContext = {
    isWorkspaceTrusted: () => options?.trusted ?? true,
    async confirmStateChangingRequest(prompt) {
      prompts.push({
        method: prompt.method,
        sanitizedTarget: prompt.sanitizedTarget,
      });
      if (typeof options?.confirmResult === "function") {
        return options.confirmResult(prompt.method);
      }
      return options?.confirmResult ?? true;
    },
  };

  const authResolver = new AuthResolver(store, "ws-test");
  const historyService = new RequestHistoryService(backend);
  const executor = new LoopbackHttpExecutor({
    securityContext,
    authResolver,
    historyService,
    maxConcurrentRequests: options?.maxConcurrentRequests,
    maxResponseBodyBytes: options?.maxResponseBodyBytes,
  });

  return { executor, authResolver, historyService, prompts, secrets, files };
}

function makeConfig(
  baseUrl: string,
  overrides?: Partial<RequestConfiguration>
): RequestConfiguration {
  return {
    method: "GET",
    baseUrl,
    path: "/api/test",
    pathParams: {},
    queryParams: [],
    headers: [],
    body: "",
    bodyContentType: "none",
    auth: { type: "none" },
    timeoutMs: 5_000,
    ...overrides,
  };
}

async function startHttpServer(
  handler: http.RequestListener,
  host = "127.0.0.1"
): Promise<{ url: string; close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, host, () => resolve()));
  const addr = server.address() as net.AddressInfo;
  const formattedHost = host.includes(":") ? `[${host}]` : host;
  return {
    url: `http://${formattedHost}:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      ),
  };
}

describe("Secure Local HTTP Executor", () => {
  it("executes GET requests for JSON, plain text, HTML inert text, 204, HEAD, 404, and 500", async () => {
    const srv = await startHttpServer((req, res) => {
      if (req.url === "/json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, host: req.headers.host }));
      } else if (req.url === "/text") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("plain hello");
      } else if (req.url === "/html") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end("<script>alert(1)</script>");
      } else if (req.url === "/empty") {
        res.writeHead(204);
        res.end();
      } else if (req.url === "/head") {
        res.writeHead(200, { "Content-Type": "application/json", "X-Head": "yes" });
        res.end();
      } else if (req.url === "/missing") {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not found" }));
      } else {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end("internal boom");
      }
    });

    const { executor } = createMemoryDeps();
    const localhostBase = srv.url.replace("127.0.0.1", "localhost");

    try {
      const jsonRes = await executor.execute({
        requestId: "r-json",
        workspaceId: "ws-test",
        config: makeConfig(localhostBase, { path: "/json" }),
      });
      assert.equal(jsonRes.ok, true);
      if (jsonRes.ok) {
        assert.equal(jsonRes.response.status, 200);
        assert.equal(jsonRes.response.isJson, true);
        assert.ok(jsonRes.response.formattedJson?.includes('"ok": true'));
        assert.ok(jsonRes.response.bodyText.includes("localhost:"));
      }

      const textRes = await executor.execute({
        requestId: "r-text",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/text" }),
      });
      assert.equal(textRes.ok, true);
      if (textRes.ok) {
        assert.equal(textRes.response.isJson, false);
        assert.equal(textRes.response.bodyText, "plain hello");
      }

      const htmlRes = await executor.execute({
        requestId: "r-html",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/html" }),
      });
      assert.equal(htmlRes.ok, true);
      if (htmlRes.ok) {
        assert.equal(htmlRes.response.bodyText, "<script>alert(1)</script>");
        assert.equal(htmlRes.response.isJson, false);
      }

      const emptyRes = await executor.execute({
        requestId: "r-204",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/empty" }),
      });
      assert.equal(emptyRes.ok, true);
      if (emptyRes.ok) {
        assert.equal(emptyRes.response.status, 204);
        assert.equal(emptyRes.response.bodyText, "");
      }

      const headRes = await executor.execute({
        requestId: "r-head",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { method: "HEAD", path: "/head" }),
      });
      assert.equal(headRes.ok, true);
      if (headRes.ok) {
        assert.equal(headRes.response.status, 200);
        assert.equal(headRes.response.headers["x-head"], "yes");
        assert.equal(headRes.response.bodyText, "");
      }

      const notFoundRes = await executor.execute({
        requestId: "r-404",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/missing" }),
      });
      assert.equal(notFoundRes.ok, true);
      if (notFoundRes.ok) assert.equal(notFoundRes.response.status, 404);

      const err500Res = await executor.execute({
        requestId: "r-500",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/boom" }),
      });
      assert.equal(err500Res.ok, true);
      if (err500Res.ok) assert.equal(err500Res.response.status, 500);

      assert.equal(executor.getActiveCount(), 0);
    } finally {
      await srv.close();
    }
  });

  it("requires confirmation for every POST, PUT, PATCH, DELETE and performs zero network I/O if declined", async () => {
    let serverHits = 0;
    const srv = await startHttpServer((req, res) => {
      serverHits += 1;
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ method: req.method, received: raw }));
      });
    });

    try {
      // 1. Declined POST must touch 0 sockets
      const declined = createMemoryDeps({ confirmResult: false });
      const resDeclined = await declined.executor.execute({
        requestId: "declined-post",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, {
          method: "POST",
          path: "/api/users/{id}",
          pathParams: { id: "secret-42" },
          bodyContentType: "application/json",
          body: '{"name":"Alice"}',
        }),
      });
      assert.equal(resDeclined.ok, false);
      if (!resDeclined.ok) {
        assert.equal(resDeclined.error.code, "USER_CANCELLED");
        assert.equal(resDeclined.error.cancelled, true);
      }
      assert.equal(serverHits, 0);
      assert.equal(declined.prompts.length, 1);
      // Confirmation prompt displays template path, NOT resolved param value
      assert.ok(declined.prompts[0].sanitizedTarget.endsWith("/api/users/{id}"));
      assert.equal(declined.prompts[0].sanitizedTarget.includes("secret-42"), false);

      // 2. Confirmed POST, PUT, PATCH, DELETE require separate confirmations every time (no bypass)
      const confirmed = createMemoryDeps({ confirmResult: true });
      for (const method of ["POST", "PUT", "PATCH", "DELETE"] as const) {
        const res = await confirmed.executor.execute({
          requestId: `conf-${method}`,
          workspaceId: "ws-test",
          config: makeConfig(srv.url, {
            method,
            bodyContentType: "application/json",
            body: '{"x":1}',
          }),
        });
        assert.equal(res.ok, true);
      }
      assert.equal(serverHits, 4);
      assert.equal(confirmed.prompts.length, 4);
    } finally {
      await srv.close();
    }
  });

  it("enforces workspace trust before opening sockets", async () => {
    let hits = 0;
    const srv = await startHttpServer((_req, res) => {
      hits += 1;
      res.end("ok");
    });

    try {
      const { executor } = createMemoryDeps({ trusted: false });
      const res = await executor.execute({
        requestId: "untrusted-1",
        workspaceId: "ws-test",
        config: makeConfig(srv.url),
      });
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.error.code, "UNTRUSTED_WORKSPACE");
      assert.equal(hits, 0);
    } finally {
      await srv.close();
    }
  });

  it("handles connection refused cleanly", async () => {
    // Bind ephemeral port then close immediately to guarantee unused local port
    const srv = await startHttpServer((_req, res) => res.end());
    const closedUrl = srv.url;
    await srv.close();

    const { executor } = createMemoryDeps();
    const res = await executor.execute({
      requestId: "refused-1",
      workspaceId: "ws-test",
      config: makeConfig(closedUrl),
    });

    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.error.code, "CONNECTION_REFUSED");
    }
    assert.equal(executor.getActiveCount(), 0);
  });

  it("enforces timeout before headers, timeout during streaming, and cancellation", async () => {
    const socketsToDestroy = new Set<net.Socket>();
    const srv = await startHttpServer((req, res) => {
      socketsToDestroy.add(req.socket);
      req.socket.on("close", () => socketsToDestroy.delete(req.socket));

      if (req.url === "/hang-headers") {
        // Never send headers
        return;
      }
      if (req.url === "/hang-stream") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.write("partial-");
        return;
      }
    });

    const { executor } = createMemoryDeps();

    try {
      const tBefore = await executor.execute({
        requestId: "t-headers",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/hang-headers", timeoutMs: 120 }),
      });
      assert.equal(tBefore.ok, false);
      if (!tBefore.ok) assert.equal(tBefore.error.code, "TIMEOUT");

      const tDuring = await executor.execute({
        requestId: "t-stream",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/hang-stream", timeoutMs: 120 }),
      });
      assert.equal(tDuring.ok, false);
      if (!tDuring.ok) assert.equal(tDuring.error.code, "TIMEOUT");

      const controller = new AbortController();
      setTimeout(() => controller.abort(), 50);
      const aborted = await executor.execute({
        requestId: "abort-1",
        workspaceId: "ws-test",
        signal: controller.signal,
        config: makeConfig(srv.url, { path: "/hang-stream", timeoutMs: 5_000 }),
      });
      assert.equal(aborted.ok, false);
      if (!aborted.ok) {
        assert.equal(aborted.error.code, "ABORTED");
        assert.equal(aborted.error.cancelled, true);
      }
      assert.equal(executor.getActiveCount(), 0);
    } finally {
      for (const s of socketsToDestroy) s.destroy();
      await srv.close();
    }
  });

  it("enforces response size limit and rejects unsupported gzip encoding", async () => {
    const srv = await startHttpServer((req, res) => {
      if (req.url === "/huge") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("A".repeat(2048));
      } else {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        });
        res.end("compressed-bytes");
      }
    });

    const { executor } = createMemoryDeps({ maxResponseBodyBytes: 512 });

    try {
      const tooBig = await executor.execute({
        requestId: "big-res",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/huge" }),
      });
      assert.equal(tooBig.ok, false);
      if (!tooBig.ok) assert.equal(tooBig.error.code, "RESPONSE_TOO_LARGE");

      const badEnc = await executor.execute({
        requestId: "gzip-res",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/gzip" }),
      });
      assert.equal(badEnc.ok, false);
      if (!badEnc.ok) assert.equal(badEnc.error.code, "UNSUPPORTED_ENCODING");
      assert.equal(executor.getActiveCount(), 0);
    } finally {
      await srv.close();
    }
  });

  it("does not follow external or internal 3xx redirects and never forwards credentials", async () => {
    let internalTargetHits = 0;
    const srv = await startHttpServer((req, res) => {
      if (req.url === "/redir-ext") {
        res.writeHead(302, { Location: "https://evil.example.com/steal" });
        res.end();
      } else if (req.url === "/redir-int") {
        res.writeHead(307, { Location: "/internal-target" });
        res.end();
      } else if (req.url === "/internal-target") {
        internalTargetHits += 1;
        res.writeHead(200);
        res.end("should never be hit");
      }
    });

    const { executor, authResolver } = createMemoryDeps();
    await authResolver.saveSecret("tok", "top-secret-bearer", srv.url);

    try {
      const extRedir = await executor.execute({
        requestId: "redir-1",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, {
          path: "/redir-ext",
          auth: { type: "bearer", secretKeyId: "tok" },
        }),
      });
      assert.equal(extRedir.ok, true);
      if (extRedir.ok) {
        assert.equal(extRedir.response.status, 302);
        assert.equal(extRedir.response.redirected, true);
        assert.equal(
          extRedir.response.redirectLocation,
          "https://evil.example.com/steal"
        );
      }

      const intRedir = await executor.execute({
        requestId: "redir-2",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/redir-int" }),
      });
      assert.equal(intRedir.ok, true);
      if (intRedir.ok) {
        assert.equal(intRedir.response.status, 307);
        assert.equal(intRedir.response.redirected, true);
      }
      assert.equal(internalTargetHits, 0);
    } finally {
      await srv.close();
    }
  });

  it("pins localhost resolution and blocks DNS poisoning / non-loopback peer IPs at transport level", async () => {
    // 1. Direct lookup unit check rejects non-loopback domains
    await new Promise<void>((resolve) => {
      pinnedLoopbackLookup("evil.example.com", { all: true }, (err) => {
        assert.ok(err);
        assert.ok(err.message.includes("Blocked external DNS lookup"));
        resolve();
      });
    });

    // 2. Simulated DNS rebinding override trying to point localhost -> 169.254.169.254
    const { executor } = createMemoryDeps();
    const res = await executor.execute({
      requestId: "dns-rebind-1",
      workspaceId: "ws-test",
      config: makeConfig("http://localhost:3000", { path: "/api/test" }),
      customLookupOverride: (_host, opts, cb) => {
        if (typeof opts === "object" && opts !== null && opts.all) {
          cb(null, [{ address: "169.254.169.254", family: 4 }]);
        } else {
          cb(null, "169.254.169.254", 4);
        }
      },
    });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.error.code, "POLICY_VIOLATION");
    }
  });

  it("enforces TLS certificate verification on local HTTPS servers", async () => {
    const certPair = createSelfSignedLocalhostCert();
    const httpsSrv = https.createServer(
      { key: certPair.key, cert: certPair.cert },
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ tls: "verified" }));
      }
    );
    await new Promise<void>((resolve) => httpsSrv.listen(0, "127.0.0.1", () => resolve()));
    const { port } = httpsSrv.address() as net.AddressInfo;

    const { executor } = createMemoryDeps();
    const httpsLocalhost = `https://localhost:${port}`;

    try {
      // Untrusted self-signed cert MUST fail when no trustedCa is provided (rejectUnauthorized is never disabled)
      const untrustedRes = await executor.execute({
        requestId: "tls-untrusted",
        workspaceId: "ws-test",
        config: makeConfig(httpsLocalhost, { path: "/secure" }),
      });
      assert.equal(untrustedRes.ok, false);
      if (!untrustedRes.ok) {
        assert.equal(untrustedRes.error.code, "TLS_ERROR");
      }

      // With explicit CA matching our self-signed cert, full TLS + SAN verification succeeds
      const trustedRes = await executor.execute({
        requestId: "tls-trusted",
        workspaceId: "ws-test",
        config: makeConfig(httpsLocalhost, { path: "/secure" }),
        trustedCa: certPair.cert,
      });
      assert.equal(trustedRes.ok, true);
      if (trustedRes.ok) {
        assert.equal(trustedRes.response.status, 200);
        assert.ok(trustedRes.response.bodyText.includes("verified"));
      }
    } finally {
      await new Promise<void>((resolve, reject) =>
        httpsSrv.close((e) => (e ? reject(e) : resolve()))
      );
    }
  });

  it("rejects trusted TLS certificate issued for an unrelated hostname", async () => {
    const wrongHostPair = createSelfSignedLocalhostCert({
      dnsNames: ["evil.example.com"],
      ipv4Addresses: [],
    });
    const wrongSrv = https.createServer(
      { key: wrongHostPair.key, cert: wrongHostPair.cert },
      (_req, res) => res.end("wrong")
    );
    await new Promise<void>((resolve) => wrongSrv.listen(0, "127.0.0.1", () => resolve()));

    const { executor } = createMemoryDeps();
    try {
      const wrongPort = (wrongSrv.address() as net.AddressInfo).port;
      const mismatchHostRes = await executor.execute({
        requestId: "tls-wrong-host",
        workspaceId: "ws-test",
        config: makeConfig(`https://localhost:${wrongPort}`, { path: "/secure" }),
        trustedCa: wrongHostPair.cert,
      });
      assert.equal(mismatchHostRes.ok, false);
      if (!mismatchHostRes.ok) {
        assert.equal(mismatchHostRes.error.code, "TLS_ERROR");
      }
    } finally {
      await new Promise<void>((resolve, reject) =>
        wrongSrv.close((e) => (e ? reject(e) : resolve()))
      );
    }
  });

  it("rejects DNS:localhost TLS certificate when connecting via IP 127.0.0.1", async () => {
    const dnsOnlyPair = createSelfSignedLocalhostCert({
      dnsNames: ["localhost"],
      ipv4Addresses: [],
    });
    const dnsOnlySrv = https.createServer(
      { key: dnsOnlyPair.key, cert: dnsOnlyPair.cert },
      (_req, res) => res.end("dns-only")
    );
    await new Promise<void>((resolve) => dnsOnlySrv.listen(0, "127.0.0.1", () => resolve()));

    const { executor } = createMemoryDeps();
    try {
      const dnsOnlyPort = (dnsOnlySrv.address() as net.AddressInfo).port;
      const ipMismatchRes = await executor.execute({
        requestId: "tls-ip-mismatch",
        workspaceId: "ws-test",
        config: makeConfig(`https://127.0.0.1:${dnsOnlyPort}`, { path: "/secure" }),
        trustedCa: dnsOnlyPair.cert,
      });
      assert.equal(ipMismatchRes.ok, false);
      if (!ipMismatchRes.ok) {
        assert.equal(ipMismatchRes.error.code, "TLS_ERROR");
      }
    } finally {
      await new Promise<void>((resolve, reject) =>
        dnsOnlySrv.close((e) => (e ? reject(e) : resolve()))
      );
    }
  });

  it("re-verifies workspace trust immediately before dispatch after async confirmation", async () => {
    let serverHits = 0;
    const srv = await startHttpServer((_req, res) => {
      serverHits += 1;
      res.end("should-not-execute");
    });

    let trusted = true;
    const store: SecretStore = {
      async getSecret() {
        return undefined;
      },
      async setSecret() {},
      async deleteSecret() {},
    };
    const authResolver = new AuthResolver(store, "ws-trust-race");
    const executor = new LoopbackHttpExecutor({
      authResolver,
      securityContext: {
        isWorkspaceTrusted: () => trusted,
        async confirmStateChangingRequest() {
          // Simulate workspace trust being revoked while modal prompt was open
          trusted = false;
          return true;
        },
      },
    });

    try {
      const res = await executor.execute({
        requestId: "trust-after-confirm",
        workspaceId: "ws-trust-race",
        config: makeConfig(srv.url, {
          method: "POST",
          bodyContentType: "application/json",
          body: '{"a":1}',
        }),
      });
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.error.code, "UNTRUSTED_WORKSPACE");
      }
      assert.equal(serverHits, 0);
    } finally {
      await srv.close();
    }
  });

  it("prevents server-controlled status messages from persisting secrets in history", async () => {
    const srv = await startHttpServer((_req, res) => {
      res.writeHead(401, "Unauthorized Bearer secretTok123 cookie=sess_xyz", {
        "Content-Type": "text/plain",
      });
      res.end("denied");
    });

    const { executor, historyService } = createMemoryDeps();
    try {
      const res = await executor.execute({
        requestId: "srv-status-leak",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/api/secret/item-42" }),
      });
      assert.equal(res.ok, true);

      const entries = await historyService.loadHistory("ws-test");
      assert.equal(entries.length, 1);
      assert.equal(entries[0].status, 401);
      assert.equal(entries[0].statusText, "Unauthorized");
      assert.equal(entries[0].statusText.includes("secretTok123"), false);
      assert.equal(entries[0].statusText.includes("sess_xyz"), false);
      assert.equal(entries[0].url.endsWith("/[Manual request]"), true);
    } finally {
      await srv.close();
    }
  });

  it("enforces concurrency limit (max 3) and injects host-only auth without saving secrets in history", async () => {
    const activeResponses: http.ServerResponse[] = [];
    const seenHeaders: Array<http.IncomingHttpHeaders> = [];

    const srv = await startHttpServer((req, res) => {
      seenHeaders.push(req.headers);
      if (req.url === "/slow") {
        activeResponses.push(res);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ url: req.url }));
    });

    const { executor, authResolver, historyService, files } = createMemoryDeps({
      maxConcurrentRequests: 3,
    });
    await authResolver.saveSecret("apiTok", "top-secret-header-value-888", srv.url);

    try {
      // Launch 3 slow concurrent requests filling concurrency slots
      const slowPromises = [1, 2, 3].map((i) =>
        executor.execute({
          requestId: `slow-${i}`,
          workspaceId: "ws-test",
          config: makeConfig(srv.url, { path: "/slow", timeoutMs: 5_000 }),
        })
      );

      // Give event loop a tick for the 3 dispatches to enter sockets
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(executor.getActiveCount(), 3);

      // 4th concurrent request must be rejected cleanly with CONCURRENCY_LIMIT
      const fourth = await executor.execute({
        requestId: "fourth-overflow",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, { path: "/fast" }),
      });
      assert.equal(fourth.ok, false);
      if (!fourth.ok) {
        assert.equal(fourth.error.code, "CONCURRENCY_LIMIT");
      }

      // Release the 3 slow responses
      for (const r of activeResponses) {
        r.writeHead(200);
        r.end("done");
      }
      const slowResults = await Promise.all(slowPromises);
      assert.ok(slowResults.every((r) => r.ok));
      assert.equal(executor.getActiveCount(), 0);

      // Verify auth injection + sanitized history storage
      const authedRes = await executor.execute({
        requestId: "auth-req",
        workspaceId: "ws-test",
        config: makeConfig(srv.url, {
          path: "/api/me",
          auth: { type: "bearer", secretKeyId: "apiTok" },
        }),
      });
      assert.equal(authedRes.ok, true);
      const lastReqHeaders = seenHeaders[seenHeaders.length - 1];
      assert.equal(lastReqHeaders.authorization, "Bearer top-secret-header-value-888");

      const serializedHistory = JSON.stringify(Array.from(files.values()));
      assert.equal(serializedHistory.includes("top-secret-header-value-888"), false);
      const entries = await historyService.loadHistory("ws-test");
      assert.ok(entries.some((e) => e.id === "auth-req" && e.redactedSummary.hadAuth));
    } finally {
      await srv.close();
    }
  });
});
