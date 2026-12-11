import {
  createPolicyCatalogResolver,
  escalatePolicyHints,
  satisfiesDualScopeOAuth,
  type DynamicRiskEscalation,
  type DynamicRiskEvaluator,
  type OperationPolicyResolution,
  type ResolvedActionSpec,
} from "./overlay-policy.js";
import { CF_ACTIONS, CF_OPERATIONS, CF_SLICES } from "./generated/cf-catalog.js";

export {
  escalatePolicyHints,
  satisfiesDualScopeOAuth,
  type DynamicRiskEscalation,
  type DynamicRiskEvaluator,
  type OperationPolicyResolution,
  type ResolvedActionSpec,
};

/**
 * Built-in Cloudflare `dynamicRiskEvaluator` registry referenced by name from
 * `overlays/cf-gatekeeper.policy.json` (`quirks.dynamicEvaluator`), compiled into
 * `src/metadata/generated/cf-catalog.ts` via `@cloudflare/forge`.
 */
export const CLOUDFLARE_DYNAMIC_EVALUATORS: Readonly<Record<string, DynamicRiskEvaluator>> =
  Object.freeze({
    "worker-version-upload": (payload) => {
      const reasons: string[] = [];
      let touchesBindings = false;
      let changesUsageModel = false;
      const requestsImmediateDeploy = payload.deploy !== undefined && payload.deploy !== false;
      if (requestsImmediateDeploy) {
        reasons.push("sets deploy query parameter (immediately shifts 100% of traffic)");
      }
      const exposesPreviewUrl = payload.previewsEnabled === true;
      const previewStateKnownDisabled =
        payload.previewsEnabledKnown === true && payload.previewsEnabled === false;
      const previewStateUnknown = !exposesPreviewUrl && !previewStateKnownDisabled;
      if (exposesPreviewUrl) {
        reasons.push(
          "publishes runnable code at a public Version URL because Worker preview URLs are enabled",
        );
      } else if (previewStateUnknown) {
        reasons.push("cannot verify Worker preview URLs are disabled (subdomain state unknown)");
      }
      const hasExportsReconciliation = payload.exports !== undefined;
      const hasDurableObjectMigrations = payload.migrations !== undefined;
      const mutatesDurableObjects = hasExportsReconciliation || hasDurableObjectMigrations;
      if (hasExportsReconciliation) {
        reasons.push(
          "includes Durable Object exports reconciliation block (can create, rename, or delete namespaces)",
        );
      }
      if (hasDurableObjectMigrations) {
        reasons.push("includes Durable Object migrations block");
      }
      const liveRuntimeKnown = payload.liveRuntimeKnown === true;
      const runtimeChangedSet =
        liveRuntimeKnown && Array.isArray(payload.runtimeChangedKeys)
          ? new Set(payload.runtimeChangedKeys.filter((k): k is string => typeof k === "string"))
          : undefined;
      const clearedRuntimeSet =
        liveRuntimeKnown && Array.isArray(payload.clearedRuntimeKeys)
          ? new Set(payload.clearedRuntimeKeys.filter((k): k is string => typeof k === "string"))
          : undefined;
      const isRuntimeKeyChanged = (key: string): boolean =>
        runtimeChangedSet ? runtimeChangedSet.has(key) : true;
      const isRuntimeKeyCleared = (key: string, rawIsClear: boolean): boolean =>
        clearedRuntimeSet ? clearedRuntimeSet.has(key) : rawIsClear;

      if (payload.keepBindings === false) {
        touchesBindings = true;
        if (liveRuntimeKnown && typeof payload.removedInheritedBindingCount === "number") {
          if (payload.removedInheritedBindingCount > 0) {
            reasons.push(
              `drops ${payload.removedInheritedBindingCount} inherited Worker binding(s) (keepBindings: false)`,
            );
          } else if (Array.isArray(payload.bindings) && payload.bindings.length > 0) {
            reasons.push("replaces Worker binding table (keepBindings: false)");
          } else {
            reasons.push("clears Worker binding table (keepBindings: false)");
          }
        } else {
          reasons.push("drops inherited Worker bindings (keepBindings: false)");
        }
      }
      if (Array.isArray(payload.bindings)) {
        if (payload.bindings.length > 0) {
          touchesBindings = true;
          reasons.push(`declares ${payload.bindings.length} explicit binding change(s)`);
        } else if (payload.keepBindings !== true && payload.keepBindings !== false) {
          touchesBindings = true;
          reasons.push("declares explicit empty bindings array without keepBindings: true");
        }
      }
      if (payload.env !== undefined) {
        if (
          typeof payload.env === "object" &&
          payload.env !== null &&
          !Array.isArray(payload.env)
        ) {
          const envKeys = Object.keys(payload.env);
          if (envKeys.length > 0) {
            touchesBindings = true;
            reasons.push(`declares ${envKeys.length} explicit env binding change(s)`);
          } else if (payload.keepBindings !== true && payload.keepBindings !== false) {
            touchesBindings = true;
            reasons.push("declares explicit empty env binding map without keepBindings: true");
          }
        } else {
          touchesBindings = true;
          reasons.push("declares explicit env binding configuration");
        }
      }
      if (
        typeof payload.compatibilityDate === "string" &&
        payload.compatibilityDate.trim().length > 0 &&
        isRuntimeKeyChanged("compatibility_date")
      ) {
        reasons.push(`changes compatibility_date (${payload.compatibilityDate.trim()})`);
      }
      if (Array.isArray(payload.compatibilityFlags) && isRuntimeKeyChanged("compatibility_flags")) {
        reasons.push(
          isRuntimeKeyCleared("compatibility_flags", payload.compatibilityFlags.length === 0)
            ? "clears compatibility flags"
            : `sets ${payload.compatibilityFlags.length} compatibility flag(s)`,
        );
      }
      if (
        typeof payload.usageModel === "string" &&
        payload.usageModel.trim().length > 0 &&
        isRuntimeKeyChanged("usage_model")
      ) {
        changesUsageModel = true;
        reasons.push(`changes usage_model (${payload.usageModel.trim()})`);
      }
      if (
        typeof payload.settings === "object" &&
        payload.settings !== null &&
        !Array.isArray(payload.settings)
      ) {
        const settingsRecord = payload.settings as Record<string, unknown>;
        for (const key of Object.keys(settingsRecord).toSorted()) {
          const val = settingsRecord[key];
          if (val === undefined) continue;
          if (!isRuntimeKeyChanged(key)) continue;
          if (key === "usage_model" && typeof val === "string") {
            changesUsageModel = true;
          }
          reasons.push(isRuntimeKeyCleared(key, val === null) ? `clears ${key}` : `changes ${key}`);
        }
      }
      if (Array.isArray(payload.unmodeledDroppedKeys) && payload.unmodeledDroppedKeys.length > 0) {
        const dropped = payload.unmodeledDroppedKeys.filter(
          (k): k is string => typeof k === "string" && k.length > 0,
        );
        if (dropped.length > 0) {
          reasons.push(`drops non-round-trippable live setting(s) (${dropped.join(", ")})`);
        }
      }

      if (reasons.length === 0) {
        return {};
      }
      const requiresAwaitDecision =
        requestsImmediateDeploy ||
        exposesPreviewUrl ||
        previewStateUnknown ||
        mutatesDurableObjects;
      return {
        actionTagOverride: requestsImmediateDeploy
          ? "worker.resource.version.deploy"
          : "worker.version.upload_config",
        forbidAutoApprove: true,
        ...(requiresAwaitDecision ? { forceAwaitDecision: true } : {}),
        riskOverrides: {
          effect: mutatesDurableObjects ? "destructive" : "modify",
          ...(touchesBindings ? { permissionChange: true } : {}),
          ...(changesUsageModel || requestsImmediateDeploy ? { costImpact: "metered" } : {}),
          ...(requestsImmediateDeploy || exposesPreviewUrl || previewStateUnknown
            ? { dataExposure: "public" }
            : {}),
        },
        reason: `Version upload ${reasons.join(", ")}; manual approval required.`,
      };
    },
    "observability-telemetry-query": (payload) => {
      if (payload.dry === true) {
        return { resolvedAccess: "read" };
      }
      return {
        forbidAutoApprove: true,
        forceAwaitDecision: true,
        reason:
          "Telemetry query without dry: true persists a saved query in Cloudflare Observability; manual approval required.",
      };
    },
  });

/** Bound policy catalog resolver for Forge-compiled `CF_SLICES`, `CF_OPERATIONS`, and `CF_ACTIONS`. */
export const {
  getCompiledActionPolicy,
  resolveActionPolicy,
  resolveActionPolicyHints,
  getCompiledSlice,
  getCompiledOperation,
  evaluateCompiledOperationPolicy,
} = createPolicyCatalogResolver({
  slices: CF_SLICES,
  operations: CF_OPERATIONS,
  actions: CF_ACTIONS,
  evaluators: CLOUDFLARE_DYNAMIC_EVALUATORS,
});
