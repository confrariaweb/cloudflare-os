// Shared Cloudflare Platform REST client and observer resource probes.
// Every HTTP failure and `success: false` envelope flows through `classifyCloudflareUpstreamError`
// so raw upstream messages are never leaked to agents or logs.

import {
  ResponseTooLargeError,
  readBytesCapped,
  readTextCapped,
} from "@gadgets/gatekeeper-kit/response-body";
import { GLOBAL_SUBRESOURCE_ID, parseSubresourceId } from "@gadgets/gatekeeper-kit/subresource-ids";
import type {
  GatekeeperExecutionOutcomeSpec,
  SliceMetadataSpec,
} from "./metadata/overlay-policy.js";
import {
  base64ToUint8Array,
  classifyPreDispatchToActionError,
  inferContentTypeFromFilename,
  isBinaryBlobPart,
  normalizeMediaType,
  previewTextForApproval,
  runMutationWithOutcome,
  uint8ArrayToBase64,
  type MutationErrorAdapter,
} from "./transport-policy.js";
import { VENDOR_ID } from "./vendor.js";
import { obsContext } from "./observability.js";
import {
  CF_API_BASE,
  CloudflareAuthUnavailableError,
  CloudflarePreDispatchAbortError,
  createCloudflareClient,
  type AccessTokenOptions,
} from "./cloudflare-client.js";
import {
  CloudflareUpstreamError,
  classifyCloudflareUpstreamError,
} from "./metadata/remediation.js";
import { CF_OPERATIONS, CF_SLICES } from "./metadata/generated/cf-catalog.js";
import type { WorkerScriptContent, WorkerScriptContentModule } from "./worker-script-types.js";

export { base64ToUint8Array, previewTextForApproval, uint8ArrayToBase64 };
export {
  CF_API_BASE,
  CloudflareAuthUnavailableError,
  CloudflarePreDispatchAbortError,
  type AccessTokenOptions,
};

const UPLOAD_BLOB_SPEC =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!
    .blobTransport!;
const DOWNLOAD_BLOB_SPEC =
  CF_OPERATIONS["GET /accounts/{account_id}/workers/scripts/{script_name}"]!.blobTransport!;
const DEFAULT_NON_IDEMPOTENT_OUTCOME_SPEC =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!
    .executionOutcome!;
const DEFAULT_SCRIPT_FETCH_TIMEOUT_MS = DOWNLOAD_BLOB_SPEC.timeoutMs;
const CANONICAL_ACCOUNT_ID_PATTERN = /^[a-f\d]{32}$/;

const logger = obsContext.createLogger({
  component: "gatekeeper.cloudflare.platform",
  vendorId: VENDOR_ID,
});

/**
 * Wraps credential lookup failures in `CloudflareAuthUnavailableError` so temporary OAuth
 * outages remain retryable pre-dispatch instead of looking like an unknown post-dispatch outcome.
 */
async function resolvePlatformToken(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  options?: AccessTokenOptions,
): Promise<string> {
  try {
    return await getToken(options);
  } catch (err) {
    if (err instanceof CloudflareAuthUnavailableError) throw err;
    throw new CloudflareAuthUnavailableError(
      "Cloudflare access token is unavailable before request dispatch.",
      { cause: err },
    );
  }
}

interface CfApiEnvelope<T> {
  success: boolean;
  result?: T;
  result_info?: {
    page?: number;
    per_page?: number;
    total_pages?: number;
    count?: number;
    cursor?: string;
  };
  errors?: Array<{ code?: number; message?: string; error_chain?: unknown }>;
}

export interface CfApiFetchOptions {
  body?: BodyInit;
  headers?: Record<string, string>;
  slice?: SliceMetadataSpec;
  boundValues?: Readonly<Record<string, string>>;
  rawText?: boolean;
  /** Request deadline in milliseconds (defaults to 60s for multipart uploads). */
  timeoutMs?: number;
  /** Optional caller abort signal combined with the request timeout. */
  signal?: AbortSignal;
  /** When true, returns `null` on HTTP 404 instead of throwing `CloudflareUpstreamError`. */
  allowNotFound?: boolean;
}

const DEFAULT_UPLOAD_TIMEOUT_MS = UPLOAD_BLOB_SPEC.timeoutMs;
/**
 * Performs an authenticated Cloudflare REST v4 call returning `result` from a standard envelope.
 * Throws `CloudflareUpstreamError` on any non-2xx status or `success: false` response, logging
 * only safe numeric error codes and status metadata.
 */
export async function cfApiFetch<T>(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init: CfApiFetchOptions & { allowNotFound: true },
): Promise<T | null>;
export async function cfApiFetch<T>(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchOptions & { allowNotFound?: false },
): Promise<T>;
export async function cfApiFetch<T>(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchOptions,
): Promise<T | null>;
export async function cfApiFetch<T>(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchOptions,
): Promise<T | null> {
  const checkPreDispatchAbort = () => {
    if (init?.signal?.aborted) {
      throw new CloudflarePreDispatchAbortError("Cloudflare request was aborted before dispatch.", {
        cause: init.signal.reason,
      });
    }
  };

  const send = async (token: string): Promise<Response> => {
    checkPreDispatchAbort();
    const headers = new Headers(init?.headers);
    if (
      init?.body !== undefined &&
      !(init.body instanceof FormData) &&
      !headers.has("Content-Type")
    ) {
      headers.set("Content-Type", "application/json");
    }
    headers.set("Authorization", `Bearer ${token}`);
    const timeoutSignal = AbortSignal.timeout(init?.timeoutMs ?? DEFAULT_UPLOAD_TIMEOUT_MS);
    const signal = init?.signal ? AbortSignal.any([init.signal, timeoutSignal]) : timeoutSignal;
    return fetch(`${CF_API_BASE}${path}`, {
      method,
      headers,
      redirect: "manual",
      signal,
      ...(init?.body !== undefined ? { body: init.body } : {}),
    });
  };

  checkPreDispatchAbort();
  const initialToken = await resolvePlatformToken(getToken, { forceRefresh: false });
  let resp = await send(initialToken);
  if (resp.status === 401) {
    await resp.body?.cancel().catch(() => {});
    const refreshedToken = await resolvePlatformToken(getToken, {
      forceRefresh: true,
      staleToken: initialToken,
    });
    resp = await send(refreshedToken);
  }

  if (init?.allowNotFound && resp.status === 404) {
    await resp.body?.cancel().catch(() => {});
    return null;
  }
  if (!resp.ok) {
    let body: unknown;
    try {
      const text = await readTextCapped(resp);
      body = text ? JSON.parse(text) : undefined;
    } catch {
      body = undefined;
    }
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API request failed", {
      event: "cloudflare.api.error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  if (init?.rawText) {
    return (await readTextCapped(resp)) as T;
  }

  const text = await readTextCapped(resp);
  if (!text.trim()) {
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body: undefined,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API returned empty body", {
      event: "cloudflare.api.empty_body",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Never let SyntaxError.message leak raw upstream response snippets.
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body: undefined,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API returned invalid JSON", {
      event: "cloudflare.api.invalid_json",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  const json =
    typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as CfApiEnvelope<T>)
      : undefined;
  if (!json || json.success !== true || json.result === undefined || json.result === null) {
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body: json,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification, {
      explicitEnvelopeFailure: json !== undefined && json.success === false,
    });
    logger.warn("Cloudflare platform API envelope unsuccessful", {
      event: "cloudflare.api.envelope_error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }
  return json.result;
}

export const MAX_SCRIPT_CONTENT_BYTES = DOWNLOAD_BLOB_SPEC.maxBytes;
/**
 * Response-size cap for `GET .../versions/{id}?include=modules` JSON payloads.
 * Base64 inflates decoded module bytes by 4/3, plus JSON metadata envelope overhead,
 * so a 1 MiB Worker fits through `readTextCapped` before `parseVersionModulesContent`
 * enforces `MAX_SCRIPT_CONTENT_BYTES` on the decoded modules.
 */
export const MAX_VERSION_MODULES_RESPONSE_BYTES =
  Math.ceil((MAX_SCRIPT_CONTENT_BYTES * 4) / 3) + 256 * 1024;

export interface CfApiRawBytesResult {
  bytes: Uint8Array;
  contentType: string | null;
}

export interface CfApiFetchRawBytesOptions {
  headers?: Record<string, string>;
  slice?: SliceMetadataSpec;
  boundValues?: Readonly<Record<string, string>>;
  /** Request deadline in milliseconds (defaults to 30s). */
  timeoutMs?: number;
  /** When true, returns `null` on HTTP 404 instead of throwing `CloudflareUpstreamError`. */
  allowNotFound?: boolean;
  /** Maximum response body size in bytes (defaults to `MAX_SCRIPT_CONTENT_BYTES`). */
  maxBytes?: number;
  /** Optional caller abort signal. */
  signal?: AbortSignal;
}

export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init: CfApiFetchRawBytesOptions & { allowNotFound: true },
): Promise<CfApiRawBytesResult | null>;
export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchRawBytesOptions & { allowNotFound?: false },
): Promise<CfApiRawBytesResult>;
export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchRawBytesOptions,
): Promise<CfApiRawBytesResult | null>;
export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchRawBytesOptions,
): Promise<CfApiRawBytesResult | null> {
  const maxBytes = init?.maxBytes ?? MAX_SCRIPT_CONTENT_BYTES;
  const checkPreDispatchAbort = () => {
    if (init?.signal?.aborted) {
      throw new CloudflarePreDispatchAbortError("Cloudflare request was aborted before dispatch.", {
        cause: init.signal.reason,
      });
    }
  };

  const send = async (token: string): Promise<Response> => {
    checkPreDispatchAbort();
    const headers = new Headers(init?.headers);
    headers.set("Authorization", `Bearer ${token}`);
    const timeoutSignal = AbortSignal.timeout(init?.timeoutMs ?? DEFAULT_SCRIPT_FETCH_TIMEOUT_MS);
    const signal = init?.signal ? AbortSignal.any([init.signal, timeoutSignal]) : timeoutSignal;
    return fetch(`${CF_API_BASE}${path}`, {
      method,
      headers,
      redirect: "manual",
      signal,
    });
  };

  checkPreDispatchAbort();
  const initialToken = await resolvePlatformToken(getToken, { forceRefresh: false });
  let resp = await send(initialToken);
  if (resp.status === 401) {
    await resp.body?.cancel().catch(() => {});
    const refreshedToken = await resolvePlatformToken(getToken, {
      forceRefresh: true,
      staleToken: initialToken,
    });
    resp = await send(refreshedToken);
  }
  if (init?.allowNotFound && resp.status === 404) {
    await resp.body?.cancel().catch(() => {});
    return null;
  }

  if (!resp.ok) {
    let body: unknown;
    try {
      const text = await readTextCapped(resp);
      if (text) body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API raw request failed", {
      event: "cloudflare.api.error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  try {
    const bytes = await readBytesCapped(resp, maxBytes);
    return {
      bytes,
      contentType: resp.headers.get("Content-Type"),
    };
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      throw new Error(`Cloudflare script content exceeded ${maxBytes} byte limit`, { cause: err });
    }
    throw err;
  }
}
const ALLOWED_SCRIPT_DOWNLOAD_MEDIA_TYPES = new Set(
  DOWNLOAD_BLOB_SPEC.mediaTypes.map((mediaType) => normalizeMediaType(mediaType)),
);
const SCRIPT_DOWNLOAD_PATH = "/accounts/{account_id}/workers/scripts/{script_name}";

function throwUnexpectedScriptContentType(rawContentType: string | null, bytes: Uint8Array): never {
  const mediaType = normalizeMediaType(rawContentType);
  let parsedBody: unknown;
  if (mediaType === "application/json" || mediaType.endsWith("+json")) {
    try {
      parsedBody = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      parsedBody = undefined;
    }
  }
  const explicitEnvelopeFailure =
    typeof parsedBody === "object" &&
    parsedBody !== null &&
    !Array.isArray(parsedBody) &&
    (parsedBody as Record<string, unknown>)["success"] === false;
  const classification = classifyCloudflareUpstreamError({
    status: 200,
    method: "GET",
    path: SCRIPT_DOWNLOAD_PATH,
    body: parsedBody,
    slice: CF_SLICES["worker-script"],
  });
  const err = new CloudflareUpstreamError("GET", SCRIPT_DOWNLOAD_PATH, classification, {
    explicitEnvelopeFailure,
  });
  logger.warn("Cloudflare Worker script download returned unexpected content type", {
    event: "cloudflare.api.unexpected_content_type",
    ...err.toSafeTelemetry(),
  });
  throw err;
}

export async function parseWorkerScriptContent(
  scriptName: string,
  rawContentType: string | null,
  bytes: Uint8Array,
): Promise<WorkerScriptContent> {
  if (bytes.byteLength === 0) {
    return {
      scriptName,
      format: "empty",
      totalBytes: 0,
      modules: [],
    };
  }

  const mediaType = normalizeMediaType(rawContentType);
  if (!ALLOWED_SCRIPT_DOWNLOAD_MEDIA_TYPES.has(mediaType)) {
    throwUnexpectedScriptContentType(rawContentType, bytes);
  }

  if (mediaType === "multipart/form-data" && rawContentType) {
    let formData: FormData;
    try {
      formData = await new Response(bytes.slice().buffer, {
        headers: { "content-type": rawContentType },
      }).formData();
    } catch {
      throwUnexpectedScriptContentType(rawContentType, bytes);
    }
    const decoder = new TextDecoder();
    const modules: WorkerScriptContentModule[] = [];
    for (const [key, value] of formData.entries()) {
      if (typeof value === "string") {
        const partBytes = new TextEncoder().encode(value);
        const inferred = inferContentTypeFromFilename(key);
        modules.push({
          filename: key,
          contentType: inferred === "application/octet-stream" ? "text/plain" : inferred,
          sizeBytes: partBytes.byteLength,
          content: value,
          isBinary: false,
        });
        continue;
      }
      const filename = value.name || key;
      const partContentType =
        normalizeMediaType(value.type) || inferContentTypeFromFilename(filename);
      const partBytes = new Uint8Array(await value.arrayBuffer());
      const binary = isBinaryBlobPart(filename, partContentType, DOWNLOAD_BLOB_SPEC.download!);
      if (binary) {
        modules.push({
          filename,
          contentType: partContentType,
          sizeBytes: partBytes.byteLength,
          isBinary: true,
        });
      } else {
        modules.push({
          filename,
          contentType: partContentType,
          sizeBytes: partBytes.byteLength,
          content: decoder.decode(partBytes),
          isBinary: false,
        });
      }
    }
    return {
      scriptName,
      format: "multipart",
      contentType: "multipart/form-data",
      totalBytes: modules.reduce((sum, m) => sum + m.sizeBytes, 0),
      modules,
    };
  }

  if (isBinaryBlobPart(`${scriptName}.bin`, mediaType, DOWNLOAD_BLOB_SPEC.download!)) {
    return {
      scriptName,
      format: "javascript",
      contentType: mediaType,
      totalBytes: bytes.byteLength,
      modules: [
        {
          filename: `${scriptName}.bin`,
          contentType: mediaType,
          sizeBytes: bytes.byteLength,
          isBinary: true,
        },
      ],
    };
  }

  const content = new TextDecoder().decode(bytes);
  return {
    scriptName,
    format: "javascript",
    contentType: mediaType,
    totalBytes: bytes.byteLength,
    modules: [
      {
        filename: `${scriptName}.js`,
        contentType: mediaType,
        sizeBytes: bytes.byteLength,
        content,
        isBinary: false,
      },
    ],
  };
}
export function decodeWorkerModuleBytes(
  filename: string,
  rawContentType: string | undefined,
  bytes: Uint8Array,
): WorkerScriptContentModule {
  const partContentType =
    normalizeMediaType(rawContentType ?? null) || inferContentTypeFromFilename(filename);
  const binary = isBinaryBlobPart(filename, partContentType, DOWNLOAD_BLOB_SPEC.download!);
  if (binary) {
    return {
      filename,
      contentType: partContentType,
      sizeBytes: bytes.byteLength,
      isBinary: true,
    };
  }
  return {
    filename,
    contentType: partContentType,
    sizeBytes: bytes.byteLength,
    content: new TextDecoder().decode(bytes),
    isBinary: false,
  };
}

/**
 * Decodes `GET /accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}?include=modules`
 * base64 modules into `WorkerScriptContent`, enforcing `MAX_SCRIPT_CONTENT_BYTES` across all modules.
 */
export function parseVersionModulesContent(params: {
  scriptName: string;
  versionId: string;
  mainModule?: string;
  modules?: ReadonlyArray<{
    name: string;
    content_type?: string;
    content_base64: string;
  }>;
}): WorkerScriptContent {
  const rawModules = params.modules ?? [];
  if (rawModules.length === 0) {
    return {
      scriptName: params.scriptName,
      versionId: params.versionId,
      ...(params.mainModule ? { mainModule: params.mainModule } : {}),
      format: "empty",
      totalBytes: 0,
      modules: [],
    };
  }
  let totalBytes = 0;
  const modules: WorkerScriptContentModule[] = [];
  for (const mod of rawModules) {
    const estimatedBytes = Math.floor((mod.content_base64.length * 3) / 4);
    if (totalBytes + estimatedBytes > MAX_SCRIPT_CONTENT_BYTES + 4) {
      throw new Error(
        `Cloudflare Worker script content exceeded ${MAX_SCRIPT_CONTENT_BYTES} byte limit.`,
      );
    }
    const bytes = base64ToUint8Array(mod.content_base64);
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_SCRIPT_CONTENT_BYTES) {
      throw new Error(
        `Cloudflare Worker script content exceeded ${MAX_SCRIPT_CONTENT_BYTES} byte limit.`,
      );
    }
    modules.push(decodeWorkerModuleBytes(mod.name, mod.content_type, bytes));
  }
  return {
    scriptName: params.scriptName,
    versionId: params.versionId,
    ...(params.mainModule ? { mainModule: params.mainModule } : {}),
    format: "multipart",
    contentType: "application/json",
    totalBytes,
    modules,
  };
}

export type ParsedCloudflareProbeTarget =
  | { readonly kind: "account"; readonly accountId: string }
  | { readonly kind: "worker"; readonly accountId: string; readonly workerId: string }
  | { readonly kind: "worker-content"; readonly accountId: string; readonly workerId: string };

/**
 * Strict parser for Cloudflare subresource IDs accepted by `probeCloudflareSubresourceAccess`.
 * Rejects `GLOBAL_SUBRESOURCE_ID`, namespaced IDs, extra segments, and any unknown or
 * malformed fragment.
 */
export function parseCloudflareProbeTarget(
  subresourceId: string,
): ParsedCloudflareProbeTarget | null {
  if (subresourceId === GLOBAL_SUBRESOURCE_ID) return null;
  let parsed: ReturnType<typeof parseSubresourceId>;
  try {
    parsed = parseSubresourceId(subresourceId);
  } catch {
    return null;
  }
  if (parsed.namespace !== undefined) return null;
  const [first, second, ...rest] = parsed.fragments;
  if (rest.length > 0 || !first || first.name !== "account") return null;
  if (!CANONICAL_ACCOUNT_ID_PATTERN.test(first.id)) return null;
  if (!second) return { kind: "account", accountId: first.id };
  if (second.name === "worker") {
    return { kind: "worker", accountId: first.id, workerId: second.id };
  }
  if (second.name === "worker-content") {
    return { kind: "worker-content", accountId: first.id, workerId: second.id };
  }
  return null;
}

/**
 * Probes whether a collaborator's token can read a single canonical Cloudflare subresource:
 * - `account/<accountId>` -> `GET /accounts/{account_id}`
 * - `account/<accountId>/worker/<workerId>` -> verifies the Worker exists and its immutable
 *   `result.id` matches `<workerId>` via `GET /accounts/{account_id}/workers/workers/{worker_id}`
 * - `account/<accountId>/worker-content/<workerId>` -> verifies immutable Worker identity via
 *   `GET /accounts/{account_id}/workers/workers/{worker_id}`, then checks content-read permission
 *   (excluding `Workers Metadata Read-Only` / `Individual Workers Metadata Read-Only`) on the
 *   ID-addressed Versions API (`GET /workers/{worker_id}/versions?per_page=1` followed by
 *   `GET /workers/{worker_id}/versions/{version_id}` without `include=modules`, avoiding any
 *   multi-MiB script bundle download). 0-version Workers fail closed.
 *
 * Returns `true` on 2xx, `false` on 403/404, mismatched immutable Worker ID, dead/disconnected
 * grant, or unrecognized subresource, and THROWS on post-refresh 401 or 5xx/transport errors so
 * `verifyObserverAccess` always fails closed on indeterminate failures.
 */
class DisconnectedProbeError extends Error {}

export async function probeCloudflareSubresourceAccess(
  tokenOrGetter: string | ((options?: AccessTokenOptions) => Promise<string | null>),
  subresourceId: string,
): Promise<boolean> {
  const target = parseCloudflareProbeTarget(subresourceId);
  if (!target) return false;

  let disconnectedGrant = false;
  let refreshClearedCredentials = false;
  const tokenGetter =
    typeof tokenOrGetter === "string"
      ? async () => tokenOrGetter
      : async (options?: AccessTokenOptions): Promise<string> => {
          const t = await tokenOrGetter(options);
          if (!t) {
            disconnectedGrant = true;
            if (options?.forceRefresh) refreshClearedCredentials = true;
            throw new DisconnectedProbeError();
          }
          return t;
        };
  const client = createCloudflareClient(
    typeof tokenOrGetter === "string" ? tokenOrGetter : tokenGetter,
    undefined,
    { suppressNotFoundWarn: true },
  );

  try {
    if (target.kind === "account") {
      await client.get("/accounts/{account_id}", { path: { account_id: target.accountId } });
      return true;
    }
    if (target.kind === "worker" || target.kind === "worker-content") {
      // Step 1: Verify the Worker exists and that its immutable `result.id` matches the recorded
      // subresource Worker ID (rejecting mutable script names or replaced Workers).
      const workerResp = await client.get("/accounts/{account_id}/workers/workers/{worker_id}", {
        path: { account_id: target.accountId, worker_id: target.workerId },
      });
      const worker = workerResp.data.result;
      const verifiedId =
        typeof worker?.id === "string" && worker.id.length > 0 ? worker.id : undefined;
      if (!verifiedId || verifiedId !== target.workerId) return false;
      if (target.kind === "worker") return true;

      // Step 2 (worker-content): Probe content-read permission using ID-addressed Versions endpoints
      // without `include=modules`. Cloudflare's Get Worker Version endpoint excludes metadata-only
      // permissions even without `include=modules`, and omitting it avoids downloading 1-2 MiB
      // source bundles during observer checks. Fail closed if no version exists.
      const versionsResp = await client.get(
        "/accounts/{account_id}/workers/workers/{worker_id}/versions",
        {
          path: { account_id: target.accountId, worker_id: verifiedId },
          query: { per_page: 1 },
        },
      );
      const firstVersionId = versionsResp.data.result?.[0]?.id;
      if (!firstVersionId) return false;
      await client.get("/accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}", {
        path: {
          account_id: target.accountId,
          worker_id: verifiedId,
          version_id: firstVersionId,
        },
      });
      return true;
    }
    return false;
  } catch (err) {
    if (disconnectedGrant || err instanceof DisconnectedProbeError) return false;
    if (err instanceof CloudflareUpstreamError) {
      const { httpStatus, kind, observerIndeterminate } = err.classification;
      if (httpStatus === 401 && refreshClearedCredentials) return false;
      const isConfirmedResponse = httpStatus >= 400 || err.explicitEnvelopeFailure;
      if (
        isConfirmedResponse &&
        !observerIndeterminate &&
        (kind === "missing_permission" || kind === "resource_not_found")
      ) {
        return false;
      }
      logger.warn("Indeterminate Cloudflare collaborator probe error", {
        event: "cloudflare.observer.probe.indeterminate",
        path: subresourceId,
        ...err.toSafeTelemetry(),
      });
    }
    throw new Error(`Indeterminate Cloudflare observer probe error for ${subresourceId}`, {
      cause: err,
    });
  }
}

const EXPLICIT_REFUSAL_KINDS = new Set<string>([
  "missing_permission",
  "authentication_failed",
  "payment_required",
  "resource_not_found",
  "invalid_request",
]);

function cloudflareMutationErrorAdapter(forbiddenMessage?: string): MutationErrorAdapter {
  return {
    extractUpstreamError: (err) => {
      if (!(err instanceof CloudflareUpstreamError)) return null;
      const kind = err.classification.kind;
      const explicitRateLimit = kind === "rate_limited";
      const explicitRefusal =
        !explicitRateLimit && (EXPLICIT_REFUSAL_KINDS.has(kind) || err.explicitEnvelopeFailure);
      return {
        httpStatus: err.classification.httpStatus,
        agentMessage: err.toAgentErrorMessage(),
        explicitRateLimit,
        explicitRefusal,
      };
    },
    isAuthUnavailable: (err) => err instanceof CloudflareAuthUnavailableError,
    isPreDispatchAbort: (err) => err instanceof CloudflarePreDispatchAbortError,
    ...(forbiddenMessage ? { forbiddenMessage } : {}),
    unknownOutcomeFallbackMessage:
      "Cloudflare may have applied the change; check the live state before submitting again.",
  };
}
/**
 * Classifies errors thrown before a mutating Cloudflare request is sent (for example, pre-flight
 * settings reads). Definitive 4xx refusals (excluding 401/408/429) fail terminally via
 * `ActionApplyError`; auth unavailability, 429 rate limits, 5xx errors, and transient network
 * errors stay retryable since no mutation ran.
 */
export function classifyCloudflarePreDispatchError(
  err: unknown,
  outcomeSpec: GatekeeperExecutionOutcomeSpec = DEFAULT_NON_IDEMPOTENT_OUTCOME_SPEC,
): Error {
  return classifyPreDispatchToActionError(err, outcomeSpec, cloudflareMutationErrorAdapter());
}

/**
 * Runs a mutating Cloudflare API request under `transport-policy.js`'s 3-outcome action contract
 * using an explicit compiled `executionOutcome` spec from `CF_OPERATIONS`.
 * Callers must pass the operation's `executionOutcome` explicitly so non-idempotent writes
 * (including `PUT`/`DELETE` secrets, which create and deploy a new Worker version) are never
 * silently retried under an idempotent default.
 */
export async function runCloudflareMutation<T>(
  op: () => Promise<T>,
  options: { forbiddenMessage?: string; outcomeSpec: GatekeeperExecutionOutcomeSpec },
): Promise<T> {
  return runMutationWithOutcome(
    op,
    options.outcomeSpec,
    cloudflareMutationErrorAdapter(options.forbiddenMessage),
  );
}
