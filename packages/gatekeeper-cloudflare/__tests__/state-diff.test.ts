import { describe, expect, it } from "vitest";
import {
  PROVISIONAL_VERSION_PREFIX,
  createProvisionalVersionId,
  isProvisionalVersionId,
} from "../src/state-diff-core.js";
import { CF_OPERATIONS } from "../src/metadata/generated/cf-catalog.js";
import {
  CLOUDFLARE_DYNAMIC_EVALUATORS,
  evaluateCompiledOperationPolicy,
} from "../src/metadata/evaluators.js";
import {
  computeSnapshotDigest,
  computeWorkerStateDiff,
  foldPendingPatches,
  type WorkerLiveSnapshot,
} from "../src/state-diff.js";

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const WORKER_A = "billing-worker";
const RESOURCE_A = `account/${ACCOUNT_ID}/worker/${WORKER_A}`;

const BASE_SNAPSHOT: WorkerLiveSnapshot = {
  accountId: ACCOUNT_ID,
  scriptName: WORKER_A,
  resourceId: RESOURCE_A,
  bindings: [
    { name: "PROD_DB", type: "d1" },
    { name: "CACHE_KV", type: "kv_namespace" },
    { name: "STRIPE_SECRET_KEY", type: "secret_text" },
  ],
  secrets: ["STRIPE_SECRET_KEY"],
  compatibilityDate: "2025-11-01",
  compatibilityFlags: ["nodejs_compat"],
  usageModel: "standard",
  modules: ["index.js"],
  activeDeployment: [{ versionId: "ver-0001", percentage: 100 }],
  versionCount: 1,
};

describe("Cloudflare Worker state diff and snapshot folding", () => {
  it("computes exact structural diffs for keepBindings true vs false, secret ops, and deletions", () => {
    const keepDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(keepDiff.hasDestructiveChange).toBe(false);
    expect(keepDiff.omitsInheritedBindings).toBe(false);
    expect(keepDiff.removedKeys).toEqual([]);

    const dropDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "uploadVersion",
      keepBindings: false,
      bindings: [{ name: "PROD_DB", type: "kv_namespace" }],
      compatibilityFlags: [],
    });
    expect(dropDiff.hasDestructiveChange).toBe(true);
    expect(dropDiff.omitsInheritedBindings).toBe(true);
    expect(dropDiff.removedKeys).toEqual(expect.arrayContaining(["CACHE_KV", "STRIPE_SECRET_KEY"]));
    expect(dropDiff.modifiedKeys).toEqual(
      expect.arrayContaining(["PROD_DB", "compatibility_flags"]),
    );

    const deleteSecretDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "deleteSecret",
      name: "STRIPE_SECRET_KEY",
    });
    expect(deleteSecretDiff.hasDestructiveChange).toBe(true);
    expect(deleteSecretDiff.removedKeys).toEqual(["STRIPE_SECRET_KEY"]);

    const createDiff = computeWorkerStateDiff(
      {
        accountId: ACCOUNT_ID,
        scriptName: "fresh-worker",
        resourceId: `account/${ACCOUNT_ID}/worker/fresh-worker`,
        bindings: [],
        secrets: [],
      },
      { kind: "createWorker", scriptName: "fresh-worker" },
    );
    expect(createDiff.hasDestructiveChange).toBe(false);
    expect(createDiff.addedKeys).toEqual(["fresh-worker"]);
  });

  it("auto-carries live runtime settings cleanly and escalates terraform-plan JSON diffs for settings overrides or non-round-trippable live fields", () => {
    const uploadOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!;
    const richSnapshot: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      liveSettings: {
        compatibility_date: "2025-11-01",
        compatibility_flags: ["nodejs_compat"],
        usage_model: "standard",
        placement: { mode: "smart" },
        limits: { cpu_ms: 50 },
        cache_options: { enabled: true },
      },
    };

    // 1. Code-only uploadVersion against rich liveSettings -> 0 runtime config changes, stays auto-approvable
    const codeOnlyDiff = computeWorkerStateDiff(richSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(codeOnlyDiff.hasDestructiveChange).toBe(false);
    expect(codeOnlyDiff.removedKeys).toEqual([]);
    expect(codeOnlyDiff.modifiedKeys).toEqual(["index.js"]);
    const codeOnlyEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, previewsEnabledKnown: true, previewsEnabled: false },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(codeOnlyEval.autoApprovable).toBe(true);

    // 2. Settings override + null clear -> terraform-plan JSON diff + policy escalation
    const provId = createProvisionalVersionId();
    const overrideDiff = computeWorkerStateDiff(richSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      provisionalVersionId: provId,
      settings: { limits: { cpu_ms: 100 }, placement: null },
      modules: ["index.js"],
    });
    expect(overrideDiff.hasDestructiveChange).toBe(true);
    expect(overrideDiff.removedKeys).toEqual(["placement"]);
    expect(overrideDiff.modifiedKeys).toEqual(["limits", "index.js"]);
    expect(overrideDiff.summary).toEqual(
      expect.arrayContaining([
        'limits: {"cpu_ms":50} -> {"cpu_ms":100}',
        '- placement: {"mode":"smart"}',
      ]),
    );
    const overrideEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, settings: { limits: { cpu_ms: 100 }, placement: null } },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(overrideEval.autoApprovable).toBe(false);
    expect(overrideEval.actionKind?.tag).toBe("worker.version.upload_config");
    expect(overrideEval.escalationReason).toContain("changes limits");
    expect(overrideEval.escalationReason).toContain("clears placement");

    // Simulation fold + digest change when promoted via deployVersion
    const folded = foldPendingPatches(richSnapshot, [
      {
        kind: "uploadVersion",
        keepBindings: true,
        provisionalVersionId: provId,
        settings: { limits: { cpu_ms: 100 }, placement: null },
        modules: ["index.js"],
      },
      {
        kind: "deployVersion",
        versions: [{ versionId: provId, percentage: 100 }],
      },
    ]);
    expect(folded.liveSettings).toMatchObject({
      limits: { cpu_ms: 100 },
      cache_options: { enabled: true },
    });
    expect(folded.liveSettings).not.toHaveProperty("placement");
    expect(computeSnapshotDigest(folded)).not.toBe(computeSnapshotDigest(richSnapshot));

    // 3. Non-round-trippable / future unknown live fields -> destructive removal diff + escalation even on code-only upload
    const unmodeledSnapshot: WorkerLiveSnapshot = {
      ...richSnapshot,
      unmodeledLiveFields: {
        containers: [{ class_name: "MyContainer" }],
        gpu_limits: { max_ms: 500 },
      },
    };
    const unmodeledDiff = computeWorkerStateDiff(unmodeledSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(unmodeledDiff.hasDestructiveChange).toBe(true);
    expect(unmodeledDiff.removedKeys).toEqual(["containers", "gpu_limits"]);
    expect(unmodeledDiff.summary).toEqual(
      expect.arrayContaining([
        '- containers: [{"class_name":"MyContainer"}] (live setting not round-trippable on version upload)',
        '- gpu_limits: {"max_ms":500} (live setting not round-trippable on version upload)',
      ]),
    );
    const unmodeledEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, unmodeledDroppedKeys: ["containers", "gpu_limits"] },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(unmodeledEval.autoApprovable).toBe(false);
    expect(unmodeledEval.actionKind?.tag).toBe("worker.version.upload_config");
    expect(unmodeledEval.escalationReason).toContain(
      "drops non-round-trippable live setting(s) (containers, gpu_limits)",
    );
  });

  it("folds pending journal mutations onto live snapshots and computes deterministic snapshot digests", () => {
    const provId = createProvisionalVersionId();
    expect(provId.startsWith(PROVISIONAL_VERSION_PREFIX)).toBe(true);
    expect(isProvisionalVersionId(provId)).toBe(true);
    expect(isProvisionalVersionId("ver-real-0001")).toBe(false);

    // Digest is order-independent across bindings, secrets, and compatibility flags
    const reordered: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      bindings: BASE_SNAPSHOT.bindings.toReversed(),
      secrets: [...BASE_SNAPSHOT.secrets],
      compatibilityFlags: ["nodejs_compat"],
      versionCount: 99,
      modules: ["different.js"],
    };
    expect(computeSnapshotDigest(BASE_SNAPSHOT)).toBe(computeSnapshotDigest(reordered));

    // Digest changes when a binding or active deployment changes
    const drifted: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      bindings: [...BASE_SNAPSHOT.bindings, { name: "NEW_KV", type: "kv_namespace" }],
    };
    expect(computeSnapshotDigest(drifted)).not.toBe(computeSnapshotDigest(BASE_SNAPSHOT));

    // Pending journal fold simulates putSecret -> deleteSecret -> uploadVersion -> deployVersion -> rollbackDeployment
    const folded = foldPendingPatches(BASE_SNAPSHOT, [
      { kind: "putSecret", name: "WEBHOOK_SECRET" },
      { kind: "deleteSecret", name: "STRIPE_SECRET_KEY" },
      { kind: "uploadVersion", keepBindings: true, modules: ["index.js"] },
      { kind: "deployVersion", versions: [{ versionId: provId, percentage: 100 }] },
    ]);
    expect(folded.secrets).toEqual(["WEBHOOK_SECRET"]);
    expect(folded.bindings.map((b) => `${b.name}:${b.type}`)).toEqual([
      "PROD_DB:d1",
      "CACHE_KV:kv_namespace",
      "WEBHOOK_SECRET:secret_text",
    ]);
    expect(folded.activeDeployment).toEqual([{ versionId: provId, percentage: 100 }]);

    const rollbackDiff = computeWorkerStateDiff(folded, {
      kind: "rollbackDeployment",
      versionId: "ver-0001",
    });
    expect(rollbackDiff.summary[0]).toContain(`${provId}@100% -> ver-0001@100%`);
  });

  it("fails closed when previewsEnabled is unknown, hashes workerId and activeDeploymentId, and folds targetVersionConfig", () => {
    const uploadOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"];
    // 1399.1: unknown previewsEnabled (previewsEnabledKnown: false) and enabled (true) both escalate; explicit false stays auto-approvable.
    const unknownPreviewsEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, previewsEnabledKnown: false, previewsEnabled: false },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(unknownPreviewsEval.autoApprovable).toBe(false);
    expect(unknownPreviewsEval.actionKind?.tag).toBe("worker.version.upload_config");
    expect(unknownPreviewsEval.escalationReason).toMatch(/subdomain state unknown/i);

    const enabledPreviewsEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, previewsEnabledKnown: true, previewsEnabled: true },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(enabledPreviewsEval.autoApprovable).toBe(false);
    expect(enabledPreviewsEval.escalationReason).toMatch(/preview URLs are enabled/i);

    const disabledPreviewsEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, previewsEnabledKnown: true, previewsEnabled: false },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(disabledPreviewsEval.autoApprovable).toBe(true);

    // Digest distinguishes previewsEnabled: undefined vs false vs true.
    const digestFalse = computeSnapshotDigest({
      ...BASE_SNAPSHOT,
      subdomain: { enabled: true, previewsEnabled: false },
    });
    const digestUnknown = computeSnapshotDigest({
      ...BASE_SNAPSHOT,
      subdomain: { enabled: true },
    });
    const digestTrue = computeSnapshotDigest({
      ...BASE_SNAPSHOT,
      subdomain: { enabled: true, previewsEnabled: true },
    });
    expect(digestUnknown).not.toBe(digestFalse);
    expect(digestUnknown).not.toBe(digestTrue);

    // 1399.3: workerId is included in snapshot digest.
    const digestWorkerA = computeSnapshotDigest({ ...BASE_SNAPSHOT, workerId: "worker-uuid-a" });
    const digestWorkerB = computeSnapshotDigest({ ...BASE_SNAPSHOT, workerId: "worker-uuid-b" });
    expect(digestWorkerA).not.toBe(digestWorkerB);

    // 1399.5: activeDeploymentId changes digest (detects out-of-band secret rotation) and clears on staged deploy/rollback.
    const snapWithDepA: WorkerLiveSnapshot = { ...BASE_SNAPSHOT, activeDeploymentId: "dep-1" };
    const snapWithDepB: WorkerLiveSnapshot = { ...BASE_SNAPSHOT, activeDeploymentId: "dep-2" };
    expect(computeSnapshotDigest(snapWithDepA)).not.toBe(computeSnapshotDigest(snapWithDepB));

    const foldedDeploy = foldPendingPatches(snapWithDepA, [
      {
        kind: "deployVersion",
        versions: [{ versionId: "ver-0002", percentage: 100 }],
        targetVersionConfig: {
          versionId: "ver-0002",
          bindings: [
            { name: "PROD_DB", type: "d1" },
            { name: "NEW_KV", type: "kv_namespace" },
          ],
          compatibilityDate: "2026-04-01",
          compatibilityFlags: ["nodejs_compat", "streams_enable_constructors"],
          usageModel: "bundled",
          settings: { limits: { cpu_ms: 100 } },
        },
      },
    ]);
    expect(foldedDeploy.activeDeploymentId).toBeUndefined();
    // 1399.8: targetVersionConfig updates folded config for downstream chained actions.
    expect(foldedDeploy.compatibilityDate).toBe("2026-04-01");
    expect(foldedDeploy.compatibilityFlags).toEqual([
      "nodejs_compat",
      "streams_enable_constructors",
    ]);
    expect(foldedDeploy.usageModel).toBe("bundled");
    expect(foldedDeploy.liveSettings).toEqual({ limits: { cpu_ms: 100 } });
    expect(foldedDeploy.bindings.map((b) => b.name)).toContain("NEW_KV");
  });

  it("rejects putSecret/plain_text collisions, projects primary canary split, and inherits chained upload bindings (#1399.6, #1399.7, #1399.8)", () => {
    // #1399.6: putSecret colliding with a non-secret binding throws during snapshot folding.
    const withPlainVar: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      bindings: [...BASE_SNAPSHOT.bindings, { name: "APP_MODE", type: "plain_text" }],
    };
    expect(() =>
      foldPendingPatches(withPlainVar, [{ kind: "putSecret", name: "APP_MODE" }]),
    ).toThrow(/non-secret binding of type "plain_text"/i);

    // #1399.7: 90% live targetVersionConfig / 10% provisional upload projects the 90% split, not the 10% upload.
    const provCanary = createProvisionalVersionId();
    const afterCanary = foldPendingPatches(BASE_SNAPSHOT, [
      {
        kind: "uploadVersion",
        provisionalVersionId: provCanary,
        keepBindings: false,
        bindings: [{ name: "CANARY_ONLY_KV", type: "kv_namespace" }],
        compatibilityDate: "2026-06-01",
        usageModel: "bundled",
        modules: ["index.js"],
      },
      {
        kind: "deployVersion",
        versions: [
          { versionId: "ver-0001", percentage: 90 },
          { versionId: provCanary, percentage: 10 },
        ],
        targetVersionConfig: {
          versionId: "ver-0001",
          bindings: [
            { name: "PROD_DB", type: "d1" },
            { name: "LIVE_PRIMARY_KV", type: "kv_namespace" },
          ],
          compatibilityDate: "2025-11-01",
          compatibilityFlags: ["nodejs_compat"],
          usageModel: "standard",
        },
      },
    ]);
    expect(afterCanary.compatibilityDate).toBe("2025-11-01");
    expect(afterCanary.usageModel).toBe("standard");
    expect(afterCanary.bindings.map((b) => b.name)).toContain("LIVE_PRIMARY_KV");
    expect(afterCanary.bindings.map((b) => b.name)).not.toContain("CANARY_ONLY_KV");

    // #1399.8: Chained uploadVersion with keepBindings: true inherits bindings/settings from the previous staged upload.
    const provFirst = createProvisionalVersionId();
    const provSecond = createProvisionalVersionId();
    const afterFirstUpload = foldPendingPatches(BASE_SNAPSHOT, [
      {
        kind: "uploadVersion",
        provisionalVersionId: provFirst,
        keepBindings: true,
        bindings: [{ name: "FIRST_UPLOAD_KV", type: "kv_namespace" }],
        compatibilityDate: "2026-05-01",
        modules: ["index.js"],
      },
    ]);
    const secondPatch = {
      kind: "uploadVersion" as const,
      provisionalVersionId: provSecond,
      keepBindings: true,
      modules: ["index.js"],
    };
    const secondDiff = computeWorkerStateDiff(afterFirstUpload, secondPatch);
    expect(secondDiff.hasDestructiveChange).toBe(false);
    expect(secondDiff.addedKeys).not.toContain("FIRST_UPLOAD_KV");
    expect(secondDiff.removedKeys).not.toContain("FIRST_UPLOAD_KV");

    const afterSecondUpload = foldPendingPatches(afterFirstUpload, [secondPatch]);
    const secondStaged = afterSecondUpload.stagedVersions?.[provSecond];
    expect(secondStaged?.bindings.map((b) => b.name)).toEqual(
      expect.arrayContaining(["PROD_DB", "CACHE_KV", "FIRST_UPLOAD_KV", "STRIPE_SECRET_KEY"]),
    );
    expect(secondStaged?.compatibilityDate).toBe("2026-05-01");
  });
});
