import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CloudflareAuthUnavailableError,
  createCloudflareClient,
  isNoBodyRoute,
  isNullOrAbsentResultRoute,
  NO_BODY_ROUTE_PATTERNS,
  NULL_OR_ABSENT_RESULT_ROUTE_PATTERNS,
  orNullOnNotFound,
  scopeTo,
  type Api,
  type OperationOf,
} from "../src/cloudflare-client.js";
import { CloudflareUpstreamError } from "../src/metadata/remediation.js";
import { CF_SLICES } from "../src/metadata/generated/cf-catalog.js";
describe("cloudflare-client (OpenAPI typed HTTP client)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  it("preserves Cloudflare v4 envelope responses and injects Bearer auth", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      expect(req.url).toBe(
        "https://api.cloudflare.com/client/v4/accounts/acct-1/workers/scripts/edge/settings",
      );
      expect(req.headers.get("authorization")).toBe("Bearer test-token");
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          messages: [],
          result: {
            compatibility_date: "2026-01-01",
            compatibility_flags: ["nodejs_compat"],
            bindings: [{ name: "API_KEY", type: "secret_text" }],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = scopeTo(createCloudflareClient("test-token"), {
      "/accounts/{account_id}/workers/scripts/{script_name}/settings": {
        account_id: "acct-1",
        script_name: "edge",
      },
    });
    const { data } = await client.get(
      "/accounts/{account_id}/workers/scripts/{script_name}/settings",
    );
    expect(data.success).toBe(true);
    expect(data.result.compatibility_date).toBe("2026-01-01");
    expect(data.result.compatibility_flags).toEqual(["nodejs_compat"]);
    expect(data.result.bindings).toEqual([{ name: "API_KEY", type: "secret_text" }]);

    // Compile-time check that OperationOf resolves the emitted OpenAPI shape
    const _opCheck: OperationOf<
      Api,
      "get",
      "/accounts/{account_id}/workers/scripts/{script_name}/settings"
    >["response"] = data;
    expect(_opCheck.result.compatibility_date).toBe("2026-01-01");
  });

  it("preserves result_info on paginated collection responses", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      expect(req.url).toBe("https://api.cloudflare.com/client/v4/accounts?page=1&per_page=50");
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          messages: [],
          result: [{ id: "acct-1", name: "Primary" }],
          result_info: { page: 1, per_page: 50, total_count: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token");
    const { data } = await client.get("/accounts", { query: { page: 1, per_page: 50 } });
    expect(data.result).toEqual([{ id: "acct-1", name: "Primary" }]);
    expect(data.result_info?.total_count).toBe(1);
  });
  it("preserves HTTP status, Cloudflare error code, Layer-2 remediation, and Retry-After without leaking raw messages", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10023, message: "SECRET-RAW-UPSTREAM-DETAIL-DO-NOT-LEAK" }],
            result: null,
          }),
          { status: 403, headers: { "content-type": "application/json" } },
        ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token", {
      slice: CF_SLICES["worker-script"],
      boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
    });
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
      });
      expect.unreachable("expected CloudflareUpstreamError");
    } catch (err) {
      expect(err).toBeInstanceOf(CloudflareUpstreamError);
      const cfErr = err as CloudflareUpstreamError;
      expect(cfErr.classification.httpStatus).toBe(403);
      expect(cfErr.classification.codes).toContain(10023);
      expect(cfErr.classification.kind).toBe("missing_permission");
      expect(cfErr.toAgentErrorMessage()).not.toContain("SECRET-RAW-UPSTREAM-DETAIL-DO-NOT-LEAK");
      expect(cfErr.toAgentErrorMessage()).toContain("dash.cloudflare.com");
    }

    // Verify Retry-After propagation on HTTP 429 rate-limited responses
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({ success: false, errors: [{ code: 971, message: "Rate limited" }] }),
            { status: 429, headers: { "content-type": "application/json", "retry-after": "30" } },
          ),
      ),
    );
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
      });
      expect.unreachable("expected CloudflareUpstreamError on 429");
    } catch (err) {
      expect(err).toBeInstanceOf(CloudflareUpstreamError);
      const cfErr = err as CloudflareUpstreamError;
      expect(cfErr.classification.httpStatus).toBe(429);
      expect(cfErr.classification.retryAfterSeconds).toBe(30);
      expect(cfErr.classification.retryable).toBe(true);
    }
  });

  it("rejects non-true success, non-object JSON, invalid JSON, empty bodies, and missing result on 200 responses", async () => {
    const SECRET = "RAW-SECRET-200-ERROR-9109";

    // 1. success: false with HTTP 200
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 9109, message: SECRET }],
              result: null,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const client = createCloudflareClient("test-token");
    await expect(
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "edge" },
      }),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);

    // 2. Non-boolean / missing success ("success": "true" or {})
    for (const payload of [
      { success: "true", result: { id: "acct-1" } },
      { result: { id: "acct-1" } },
      ["not", "an", "object"],
      "plain-string",
    ]) {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          async () =>
            new Response(JSON.stringify(payload), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
        ),
      );
      await expect(
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
          path: { account_id: "acct-1", script_name: "edge" },
        }),
      ).rejects.toBeInstanceOf(CloudflareUpstreamError);
    }

    // 3. Invalid JSON on 200 must throw CloudflareUpstreamError without leaking raw text
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(`<html>${SECRET}</html>`, {
            status: 200,
            headers: { "content-type": "text/html" },
          }),
      ),
    );
    let invalidJsonErr: unknown;
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "edge" },
      });
    } catch (err) {
      invalidJsonErr = err;
    }
    expect(invalidJsonErr).toBeInstanceOf(CloudflareUpstreamError);
    expect((invalidJsonErr as CloudflareUpstreamError).toAgentErrorMessage()).not.toContain(SECRET);
    expect(
      JSON.stringify((invalidJsonErr as CloudflareUpstreamError).classification),
    ).not.toContain(SECRET);

    // 4. Empty 200 and 204 bodies are rejected when the route is not in NO_BODY_ROUTE_PATTERNS
    for (const status of [200, 204]) {
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => new Response(null, { status })),
      );
      await expect(
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
          path: { account_id: "acct-1", script_name: "edge" },
        }),
      ).rejects.toBeInstanceOf(CloudflareUpstreamError);
    }

    // 5. Missing or null result on a route that requires result is rejected
    for (const payload of [{ success: true }, { success: true, result: null }]) {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          async () =>
            new Response(JSON.stringify(payload), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
        ),
      );
      await expect(
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
          path: { account_id: "acct-1", script_name: "edge" },
        }),
      ).rejects.toBeInstanceOf(CloudflareUpstreamError);
    }

    // 6. Null or absent result is accepted on DELETE routes declared in NULL_OR_ABSENT_RESULT_ROUTE_PATTERNS
    const writeClient = createCloudflareClient("test-token", undefined, { mode: "write" });
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ success: true, errors: [], messages: [], result: null }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    const delSecret = await writeClient.delete(
      "/accounts/{account_id}/workers/scripts/{script_name}/secrets/{secret_name}",
      { path: { account_id: "acct-1", script_name: "edge", secret_name: "API_KEY" } },
    );
    expect(delSecret.data.success).toBe(true);
    expect(delSecret.data.result).toBeNull();

    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ success: true, errors: [], messages: [] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    const delWorker = await writeClient.delete(
      "/accounts/{account_id}/workers/workers/{worker_id}",
      {
        path: { account_id: "acct-1", worker_id: "edge" },
      },
    );
    expect(delWorker.data.success).toBe(true);
  });

  it("types GET and PUT /secrets responses as metadata-only while keeping text on PUT request body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              success: true,
              errors: [],
              messages: [],
              result: { name: "API_KEY", type: "secret_text" },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const writeClient = createCloudflareClient("test-token", undefined, { mode: "write" });
    const putResp = await writeClient.put(
      "/accounts/{account_id}/workers/scripts/{script_name}/secrets",
      {
        path: { account_id: "acct-1", script_name: "edge" },
        body: { name: "API_KEY", type: "secret_text", text: "super-secret-value" },
      },
    );
    expect(putResp.data.result).toEqual({ name: "API_KEY", type: "secret_text" });

    // Compile-time check: secret metadata response omits write-only "text"
    type PutSecretResult = NonNullable<
      OperationOf<
        Api,
        "put",
        "/accounts/{account_id}/workers/scripts/{script_name}/secrets"
      >["response"]["result"]
    >;
    type GetSecretItem = NonNullable<
      OperationOf<
        Api,
        "get",
        "/accounts/{account_id}/workers/scripts/{script_name}/secrets"
      >["response"]["result"]
    >[number];
    type AssertPutNoText = "text" extends keyof PutSecretResult ? never : true;
    type AssertGetNoText = "text" extends keyof GetSecretItem ? never : true;
    const _noPutText: AssertPutNoText = true;
    const _noGetText: AssertGetNoText = true;
    expect(_noPutText).toBe(true);
    expect(_noGetText).toBe(true);
  });

  it("returns null from orNullOnNotFound on 404 and rethrows other errors", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.url.endsWith("/missing")) {
        return new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10007, message: "not found" }],
            result: null,
          }),
          { status: 404, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          success: false,
          errors: [{ code: 10000, message: "denied" }],
          result: null,
        }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token");
    const missing = await orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/versions/{version_id}", {
        path: { account_id: "acct-1", script_name: "edge", version_id: "missing" },
      }),
    );
    expect(missing).toBeNull();

    await expect(
      orNullOnNotFound(() =>
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/versions/{version_id}", {
          path: { account_id: "acct-1", script_name: "edge", version_id: "denied" },
        }),
      ),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);
  });
  it("keeps NULL_OR_ABSENT_RESULT_ROUTE_PATTERNS in compile-time and runtime sync with src/openapi/index.d.ts", () => {
    // Compile-time bidirectional drift check against the emitted OpenAPI `Api` type:
    // every route whose emitted `response` omits `result` or allows `result: null` MUST be listed in
    type OpNullOrAbsentPath<Op> = Op extends { path: infer P extends string; response: infer R }
      ? "result" extends keyof R
        ? null extends R["result"]
          ? P
          : never
        : P
      : never;
    type NullOrAbsentResultOp<M extends keyof Api> =
      OpNullOrAbsentPath<Api[M][number]> extends infer P extends string
        ? `${Uppercase<M & string>} ${P}`
        : never;
    type ExpectedNullOrAbsentRoutes =
      | NullOrAbsentResultOp<"get">
      | NullOrAbsentResultOp<"post">
      | NullOrAbsentResultOp<"put">
      | NullOrAbsentResultOp<"delete">;
    type RouteKey<E> = E extends {
      readonly method: infer M extends string;
      readonly template: infer T extends string;
    }
      ? `${M} ${T}`
      : never;
    type ActualNullOrAbsentRoutes = RouteKey<(typeof NULL_OR_ABSENT_RESULT_ROUTE_PATTERNS)[number]>;
    type MissingFromPatterns = Exclude<ExpectedNullOrAbsentRoutes, ActualNullOrAbsentRoutes>;
    type ExtraInPatterns = Exclude<ActualNullOrAbsentRoutes, ExpectedNullOrAbsentRoutes>;
    const _assertNoMissing: MissingFromPatterns extends never ? true : never = true;
    const _assertNoExtra: ExtraInPatterns extends never ? true : never = true;
    expect(_assertNoMissing).toBe(true);
    expect(_assertNoExtra).toBe(true);

    // Runtime check: every declared route template matches its own compiled RegExp
    for (const entry of NULL_OR_ABSENT_RESULT_ROUTE_PATTERNS) {
      const samplePath = entry.template.replace(/\{[^}]+\}/g, "sample-id-1");
      expect(isNullOrAbsentResultRoute(entry.method, samplePath)).toBe(true);
    }
    expect(isNullOrAbsentResultRoute("GET", "/accounts/acct-1/workers/scripts/edge/settings")).toBe(
      false,
    );
    expect(
      isNullOrAbsentResultRoute("POST", "/accounts/acct-1/workers/scripts/edge/deployments"),
    ).toBe(false);
    expect(NO_BODY_ROUTE_PATTERNS).toHaveLength(1);
    expect(isNoBodyRoute("DELETE", "/accounts/acct-1/workers/scripts/edge")).toBe(true);
    expect(isNoBodyRoute("DELETE", "/accounts/acct-1/workers/scripts/edge/secrets/API_KEY")).toBe(
      false,
    );
  });

  it("accepts empty 200 and 204 responses on DELETE /workers/scripts/{script_name}", async () => {
    const writeClient = createCloudflareClient("test-token", undefined, { mode: "write" });
    for (const status of [200, 204]) {
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => new Response(null, { status })),
      );
      const { data } = await writeClient.delete(
        "/accounts/{account_id}/workers/scripts/{script_name}",
        {
          path: { account_id: "acct-1", script_name: "edge" },
        },
      );
      expect(data.success).toBe(true);
      expect(data.result).toBeNull();
    }
  });

  it("marks HTTP 200 success:false envelopes as explicitEnvelopeFailure", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 9109, message: "Unauthorized to access requested resource" }],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const client = createCloudflareClient("test-token");
    let caught: unknown;
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "edge" },
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(CloudflareUpstreamError);
    expect((caught as CloudflareUpstreamError).explicitEnvelopeFailure).toBe(true);
  });

  it("wraps credential lookup rejections in CloudflareAuthUnavailableError", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const client = createCloudflareClient(async () => {
      throw new Error("OAuth refresh token store temporarily unavailable");
    });

    await expect(client.get("/user")).rejects.toBeInstanceOf(CloudflareAuthUnavailableError);
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it("forces a single token refresh and retries on HTTP 401", async () => {
    const seenAuth: string[] = [];
    const tokenCalls: Array<{ forceRefresh?: boolean; staleToken?: string } | undefined> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const headers = new Headers(
          init?.headers ?? (input instanceof Request ? input.headers : undefined),
        );
        const auth = headers.get("Authorization") ?? "";
        seenAuth.push(auth);
        if (auth === "Bearer stale-token") {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 10000, message: "Authentication error" }],
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            success: true,
            result: { compatibility_date: "2026-04-01", bindings: [] },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );

    const client = scopeTo(
      createCloudflareClient(
        async (opts) => {
          tokenCalls.push(opts);
          return opts?.forceRefresh ? "fresh-token" : "stale-token";
        },
        {
          slice: CF_SLICES["worker-script"],
          boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
        },
      ),
      {
        "/accounts/{account_id}/workers/scripts/{script_name}/settings": {
          account_id: "0123456789abcdef0123456789abcdef",
          script_name: "edge",
        },
      },
    );

    const { data } = await client.get(
      "/accounts/{account_id}/workers/scripts/{script_name}/settings",
    );
    expect(data.result.compatibility_date).toBe("2026-04-01");
    expect(seenAuth).toEqual(["Bearer stale-token", "Bearer fresh-token"]);
    expect(tokenCalls).toEqual([
      { forceRefresh: false },
      { forceRefresh: true, staleToken: "stale-token" },
    ]);
  });

  it("enforces redirect: manual and aborts hung requests via AbortSignal.timeout even with Request.signal present", async () => {
    let seenRedirect: RequestInit["redirect"];
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        seenRedirect = req.redirect;
        return new Promise<Response>((_resolve, reject) => {
          req.signal.addEventListener("abort", () => {
            reject(req.signal.reason ?? new DOMException("Aborted", "AbortError"));
          });
        });
      }),
    );

    const client = createCloudflareClient("test-token", undefined, { timeoutMs: 25 });
    await expect(client.get("/user")).rejects.toThrow();
    expect(seenRedirect).toBe("manual");
  });

  it("enforces read-only mode by default and allows mutations only in write mode", async () => {
    const fetchMock = vi.fn(async () =>
      Response.json({
        success: true,
        errors: [],
        messages: [],
        result: { enabled: true, previews_enabled: false },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const readClient = createCloudflareClient("test-token");
    await expect(
      readClient.post("/accounts/{account_id}/workers/scripts/{script_name}/subdomain", {
        path: { account_id: "acct-1", script_name: "edge" },
        body: { enabled: true },
      }),
    ).rejects.toThrow(/Read-only Cloudflare API client refused POST/);
    expect(fetchMock).not.toHaveBeenCalled();

    const writeClient = createCloudflareClient("test-token", undefined, { mode: "write" });
    const { data } = await writeClient.post(
      "/accounts/{account_id}/workers/scripts/{script_name}/subdomain",
      {
        path: { account_id: "acct-1", script_name: "edge" },
        body: { enabled: true },
      },
    );
    expect(data.result.enabled).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("suppresses logger.warn on expected 404 probes when suppressNotFoundWarn is true while logging non-404 failures", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url.endsWith("/settings")) {
          return Response.json(
            { success: false, errors: [{ code: 10007, message: "not found" }], result: null },
            { status: 404 },
          );
        }
        return Response.json(
          { success: false, errors: [{ code: 10000, message: "denied" }], result: null },
          { status: 403 },
        );
      }),
    );

    const quietClient = createCloudflareClient("test-token", undefined, {
      suppressNotFoundWarn: true,
    });
    const missing = await orNullOnNotFound(() =>
      quietClient.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "zero-ver" },
      }),
    );
    expect(missing).toBeNull();
    expect(warnSpy).not.toHaveBeenCalled();

    await expect(
      quietClient.get("/accounts/{account_id}/workers/scripts/{script_name}/subdomain", {
        path: { account_id: "acct-1", script_name: "zero-ver" },
      }),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    warnSpy.mockRestore();
  });
  it("returns validated raw JSON text without re-serializing via JSON.stringify", async () => {
    const rawJson =
      '{\n  "success": true,\n  "errors": [],\n  "messages": [],\n  "result": { "id": "user-1", "email": "dev@example.com" }\n}';
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(rawJson, { status: 200, headers: { "content-type": "application/json" } }),
      ),
    );
    const stringifySpy = vi.spyOn(JSON, "stringify");
    try {
      const client = createCloudflareClient("test-token");
      const { data } = await client.get("/user");
      expect(data.result).toEqual({ id: "user-1", email: "dev@example.com" });
      expect(stringifySpy).not.toHaveBeenCalled();
    } finally {
      stringifySpy.mockRestore();
    }
  });
});
