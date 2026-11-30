// Invocation-only bridge qualified against omp v19.0.1 through v19.3.0+.
// Provider factories are trusted native profile code, not a sandbox. Only their
// pending provider registrations enter the live runner; their handlers never do.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Settings, getAgentDir, discoverSessionExtensionPaths, loadExtensions, z } from "@oh-my-pi/pi-coding-agent";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { lookup } from "@oh-my-pi/pi-coding-agent/config/registry";
import { streamSimple } from "@oh-my-pi/pi-ai";
import type { AssistantMessage, Model, RawSseEvent, TextSignatureV1 } from "@oh-my-pi/pi-ai";
import { applyWireModelIdTransform } from "@oh-my-pi/pi-ai/providers/openai-shared";
import { setTimeout, clearTimeout } from "node:timers";
import { requireSupportedEffort, resolveWireModelId } from "@oh-my-pi/pi-catalog";

const MAX_INPUT = 128 * 1024 + 12 * 64 * 1024;
const MAX_BODY = 2 * MAX_INPUT + 16 * 1024;
const MAX_GO_POST = MAX_BODY + 16 * 1024;
const MAX_OUTPUT = 256 * 1024;
const COMMAND = "agmi-omp-once-v1";
const GO_STOCK_URL = "https://opencode.ai/inference/go/v1";
const GO_STOCK_ANTHROPIC_URL = "https://opencode.ai/inference/go";
const GO_SYNTHETIC_KEY = "agmi-loopback-fixture";
const SUPPORTED_GO_APIS = [
  "openai-completions",
  "openai-responses",
  "anthropic-messages",
  "google-generative-ai",
] as const;
// Minimum per-effort thinking token floor to block budget_tokens/thinkingBudget=1
// downgrades (budget-mode models need maxTokens above the configured floor).
const MIN_EFFORT_BUDGET: Readonly<Record<string, number>> = Object.freeze(Object.assign(Object.create(null), {
  minimal: 128,
  low: 1024,
  medium: 2048,
  high: 4096,
  xhigh: 8192,
  max: 8192,
}));
const ALLOWED_ANTHROPIC_BETAS = new Set([
  "effort-2025-11-24",
  "interleaved-thinking-2025-05-14",
  "context-management-2025-06-27",
  "prompt-caching-2024-07-31",
  "extended-cache-ttl-2025-04-11",
  "output-128k-2025-02-19",
]);
const ALLOWED_GOOGLE_LEVELS = new Set(["MINIMAL", "LOW", "MEDIUM", "HIGH"]);
const ALLOWED_RESPONSES_EVENTS = new Set([
  "response.created",
  "response.in_progress",
  "response.queued",
  "response.metadata",
  "response.output_item.added",
  "response.output_item.done",
  "response.content_part.added",
  "response.content_part.done",
  "response.output_text.delta",
  "response.output_text.done",
  "response.reasoning_summary_part.added",
  "response.reasoning_summary_part.done",
  "response.reasoning_summary_text.delta",
  "response.reasoning_summary_text.done",
  "response.reasoning_text.delta",
  "response.reasoning_text.done",
  "response.reasoning.delta",
  "response.reasoning.done",
  "response.completed",
  "response.done",
]);
const FAILURE_REASONS: Readonly<Record<string, string>> = Object.freeze(Object.assign(Object.create(null), {
  native_model: "native_api_unsupported",
  native_effort: "native_api_unsupported",
  native_settings: "native_api_unsupported",
  native_deadline: "model_deadline_exceeded",
  native_auth: "native_auth_unavailable",
  native_provider_load: "native_api_unsupported",
  native_startup: "native_api_unsupported",
  native_binding: "native_run_binding_mismatch",
  native_request: "native_run_binding_mismatch",
  native_not_ready: "native_run_binding_mismatch",
  native_identity: "native_provenance_mismatch",
  native_tool_call: "native_api_unsupported",
  native_completion: "native_api_unsupported",
  native_output_limit: "native_output_limit",
  native_stream: "native_stream_failed",
}));
const bytes = (s: string) => Buffer.byteLength(s, "utf8");
const bindingShape = {
  protocol: z.literal(1), invocation_id: z.string().regex(/^[A-Za-z0-9_.:/-]{1,256}$/),
  request_digest: z.string().regex(/^[a-f0-9]{64}$/), selection_digest: z.string().regex(/^[a-f0-9]{64}$/),
  provider: z.string().regex(/^[A-Za-z0-9_.:/-]{1,256}$/), model: z.string().regex(/^[A-Za-z0-9_.:/-]{1,256}$/),
  reasoning_effort: z.enum(["off", "minimal", "low", "medium", "high", "xhigh", "max"]),
};
const bootstrapSchema = z.object({
  ...bindingShape, provider_discovery_cwd: z.string().regex(/^\//),
  deadline_unix_ms: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
}).strict();
const bodySchema = z.object({
  ...bindingShape, request_json: z.string(), policy: z.string(),
  timeout_ms: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
}).strict();
class Failure extends Error { constructor(readonly code: string) { super(code); } }
function requireThat(ok: unknown, code: string): asserts ok { if (!ok) throw new Failure(code); }

function finalText(content: AssistantMessage["content"]): { output: string; output_phase: "final_answer" | null } {
  const unphased: string[] = [];
  const phased: string[] = [];
  let finalId: string | undefined;
  let sawPhase = false;
  for (const part of content) {
    if (part.type !== "text") continue;
    // Responses attaches TextSignatureV1 to each output message;
    // other transports may omit it or supply only a legacy message id.
    let signature: Partial<TextSignatureV1> | undefined;
    if (part.textSignature?.startsWith("{")) {
      try { signature = JSON.parse(part.textSignature); }
      catch { throw new Failure("native_completion"); }
      requireThat(signature?.v === 1 && typeof signature.id === "string" && signature.id.length > 0, "native_completion");
    }
    const phase = signature?.phase;
    if (phase === undefined) {
      unphased.push(part.text);
    } else {
      sawPhase = true;
      if (phase === "final_answer") {
        requireThat(finalId === undefined || finalId === signature?.id, "native_completion");
        finalId = signature?.id;
        phased.push(part.text);
      } else {
        requireThat(finalId === undefined && (phase === "commentary" || phase === "partial_answer"), "native_completion");
      }
    }
  }
  if (!sawPhase) {
    const output = unphased.join("");
    requireThat(output.trim().length > 0, "native_completion");
    return { output, output_phase: null };
  }
  const output = phased.join("");
  requireThat(!unphased.some(text => text.trim()) && output.trim().length > 0, "native_completion");
  return { output, output_phase: "final_answer" };
}

function isOpenRouter(model: Model): boolean {
  return model.provider === "openrouter" || model.api === "openrouter"
    || model.compat?.wireModelIdMode === "openrouter" || model.baseUrl.toLowerCase().includes("openrouter.ai");
}

function toolEnabledModel(id: string, openrouter: boolean): boolean {
  const [base, ...modifiers] = id.toLowerCase().split(":");
  const model = base.slice(base.lastIndexOf("/") + 1);
  // :online is a router modifier. Known intrinsic search models also search
  // on direct APIs, where their ID may omit the provider namespace.
  return (openrouter && modifiers.includes("online"))
    || /^sonar(?:-(?:pro(?:-search)?|reasoning(?:-pro)?|deep-research))?(?:-\d{4}-\d{2}-\d{2})?$/.test(model)
    || /^llama-3\.1-sonar-/.test(model)
    || /^(?:gpt-4o(?:-mini)?-search-preview|gpt-5-search-api)(?:-|$)/.test(model);
}

function sameModel(served: string, requested: string, openrouter: boolean, upstream: boolean): boolean {
  if (served === requested) return true;
  if (!openrouter) return false;
  // OpenRouter's traffic/pricing modifiers aren't part of the underlying model,
  // so the gateway may report the bare underlying ID, never a different modifier.
  const strip = (id: string) => id.replace(/(?::(?:nitro|floor|exacto|free))+$/, "");
  const base = strip(requested);
  return served === base
    // The SDK can decode a native Anthropic model id from the signature
    // of an OpenRouter response. That id doesn't contain the gateway namespace.
    || (upstream && base.startsWith("anthropic/") && served === base.slice("anthropic/".length));
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function hasMeaningfulValue(value: unknown, depth = 0): boolean {
  if (value === null || value === undefined) return false;
  if (depth >= 8) return true;
  if (Array.isArray(value)) return value.some(item => hasMeaningfulValue(item, depth + 1));
  const obj = record(value);
  if (obj !== undefined) return Object.values(obj).some(item => hasMeaningfulValue(item, depth + 1));
  return true;
}

// Built-in transports merge extraBody *after* encoding the protected model,
// prompt, effort and tool policy. Only scalar sampling tuning is safe to pass
// through that replacement mechanism.
const SAFE_TUNING_FIELDS: Readonly<Record<string, true>> = Object.freeze(Object.assign(Object.create(null), {
  temperature: true, top_p: true, top_k: true, min_p: true,
  frequency_penalty: true, presence_penalty: true, repetition_penalty: true,
}));

function requireSafeExtraBody(model: Model) {
  const topLevel = (model as unknown as { extraBody?: unknown }).extraBody;
  for (const extra of [record(model.compat)?.extraBody, record(model.compatConfig)?.extraBody, topLevel]) {
    if (extra === undefined) continue;
    const body = record(extra);
    requireThat(body && !Array.isArray(body) && Object.entries(body).every(([key, value]) =>
      Object.hasOwn(SAFE_TUNING_FIELDS, key) && typeof value === "number" && Number.isFinite(value)), "native_settings");
  }
}

function goMessageText(message: Record<string, unknown>): string | undefined {
  if (!Object.keys(message).every(key => key === "role" || key === "content")) return;
  return goAnthropicBlocksText(message.content);
}

function requireGoPayload(value: unknown, model: string, effort: string | undefined, policy: string, user: string) {
  const payload = record(value);
  requireThat(payload?.model === model && payload.stream === true, "native_identity");
  requireThat(effort !== undefined && payload.reasoning_effort === effort, "native_effort");
  const messages = payload.messages;
  requireThat(Array.isArray(messages) && messages.length === 2, "native_identity");
  const system = record(messages[0]);
  const input = record(messages[1]);
  requireThat((system?.role === "system" || system?.role === "developer") && goMessageText(system) === policy
    && input?.role === "user" && goMessageText(input) === user, "native_identity");

  // Allow only the direct streaming request and safe encoder variations.
  // A new routing, tool, prompt or fallback field is not safe by default.
  for (const [key, field] of Object.entries(payload)) {
    switch (key) {
      case "model": case "reasoning_effort": case "stream": case "messages": break;
      case "stream_options": {
        const options = record(field);
        requireThat(options?.include_usage === true && Object.keys(options).length === 1, "native_identity");
        break;
      }
      case "max_tokens": case "max_completion_tokens":
        requireThat(typeof field === "number" && Number.isSafeInteger(field) && field > 0 && field <= MAX_OUTPUT / 4, "native_identity");
        break;
      case "store": requireThat(field === false, "native_identity"); break;
      case "prompt_cache_key": requireThat(typeof field === "string", "native_identity"); break;
      case "tools": case "functions": case "plugins": case "fallbacks":
        requireThat(Array.isArray(field) && field.length === 0, "native_tool_call");
        break;
      case "tool_choice": case "function_call": {
        const choice = record(field);
        requireThat(field === null || field === "none" || (choice?.type === "none" && Object.keys(choice).length === 1), "native_tool_call");
        break;
      }
      case "web_search_options": requireThat(field === null, "native_tool_call"); break;
      case "thinking": {
        const thinking = record(field);
        requireThat(thinking?.type === "enabled" && Object.entries(thinking).every(([name, val]) =>
          name === "type" || (name === "effort" && val === effort) || (name === "keep" && val === "all")), "native_effort");
        break;
      }
      case "enable_thinking": case "preserve_thinking":
        requireThat(field === true, "native_effort");
        break;
      case "chat_template_kwargs": {
        const options = record(field);
        requireThat(options && !Array.isArray(options) && Object.entries(options).every(([name, val]) =>
          name === "reasoning_effort" ? val === effort
            : ["thinking", "enable_thinking", "preserve_thinking"].includes(name) && val === true), "native_effort");
        break;
      }
      default:
        requireThat(Object.hasOwn(SAFE_TUNING_FIELDS, key) && typeof field === "number" && Number.isFinite(field), "native_tool_call");
    }
  }
}

function requireGoResponsesPayload(
  value: unknown,
  model: string,
  effort: string | undefined,
  policy: string,
  user: string,
) {
  const payload = record(value);
  requireThat(payload?.model === model && payload.stream === true, "native_identity");
  requireThat(payload.instructions === policy, "native_identity");
  const input = payload.input;
  requireThat(Array.isArray(input) && input.length === 1, "native_identity");
  const msg = record(input[0]);
  requireThat(
    msg && Object.keys(msg).every(key => key === "role" || key === "content")
      && msg.role === "user" && Array.isArray(msg.content) && msg.content.length === 1,
    "native_identity",
  );
  const part = record(msg.content[0]);
  requireThat(
    part && part.type === "input_text" && part.text === user
      && Object.keys(part).every(key => key === "type" || key === "text"),
    "native_identity",
  );
  const reasoning = record(payload.reasoning);
  requireThat(effort !== undefined && reasoning?.effort === effort, "native_effort");

  for (const [key, field] of Object.entries(payload)) {
    switch (key) {
      case "model": case "input": case "instructions": case "stream": break;
      case "store": requireThat(field === false, "native_identity"); break;
      case "prompt_cache_key": case "prompt_cache_retention":
        requireThat(field === undefined || field === null || typeof field === "string", "native_identity");
        break;
      case "stream_options": {
        if (field === undefined || field === null) break;
        const options = record(field);
        requireThat(options?.include_usage === true && Object.keys(options).length === 1, "native_identity");
        break;
      }
      case "max_output_tokens":
        requireThat(typeof field === "number" && Number.isSafeInteger(field) && field > 0 && field <= MAX_OUTPUT, "native_identity");
        break;
      case "tools": case "functions": case "plugins": case "fallbacks":
        requireThat(Array.isArray(field) && field.length === 0, "native_tool_call");
        break;
      case "tool_choice":
        requireThat(field === null || field === "none", "native_tool_call");
        break;
      case "include":
        requireThat(Array.isArray(field) && field.every(item => item === "reasoning.encrypted_content"), "native_identity");
        break;
      case "reasoning": {
        const r = record(field);
        requireThat(r && r.effort === effort && Object.entries(r).every(([name, val]) =>
          name === "effort" || (name === "summary" && (val === "auto" || val === "concise" || val === "detailed" || val === null))), "native_effort");
        break;
      }
      case "text": {
        const text = record(field);
        requireThat(
          text && Object.keys(text).every(name => name === "verbosity")
            && (text.verbosity === undefined
              || (typeof text.verbosity === "string" && ["low", "medium", "high"].includes(text.verbosity))),
          "native_identity",
        );
        break;
      }
      default:
        requireThat(Object.hasOwn(SAFE_TUNING_FIELDS, key) && typeof field === "number" && Number.isFinite(field), "native_tool_call");
    }
  }
}

function validAnthropicCacheControl(value: unknown): boolean {
  if (value === undefined) return true;
  const cache = record(value);
  if (!cache || cache.type !== "ephemeral") return false;
  return Object.entries(cache).every(([key, val]) =>
    key === "type" || (key === "ttl" && (val === "5m" || val === "1h")));
}

function goAnthropicBlocksText(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (!Array.isArray(value) || value.length !== 1) return;
  const part = record(value[0]);
  if (!part || part.type !== "text" || typeof part.text !== "string") return;
  if (Object.keys(part).every(key => key === "type" || key === "text" || key === "cache_control")
      && validAnthropicCacheControl(part.cache_control)) {
    return part.text;
  }
}

function requireValidAnthropicBetaHeader(raw: string | null) {
  if (raw === null) return;
  const tokens = raw.split(",");
  const seen = new Set<string>();
  for (const part of tokens) {
    const token = part.trim();
    requireThat(token.length > 0 && !seen.has(token) && ALLOWED_ANTHROPIC_BETAS.has(token), "native_tool_call");
    seen.add(token);
  }
}

function requireGoAnthropicPayload(
  value: unknown,
  model: string,
  effort: string | undefined,
  policy: string,
  user: string,
) {
  const payload = record(value);
  requireThat(payload?.model === model && payload.stream === true, "native_identity");
  requireThat(goAnthropicBlocksText(payload.system) === policy, "native_identity");
  const messages = payload.messages;
  requireThat(Array.isArray(messages) && messages.length === 1, "native_identity");
  const input = record(messages[0]);
  requireThat(input?.role === "user" && goMessageText(input) === user, "native_identity");
  requireThat(effort !== undefined && Object.hasOwn(MIN_EFFORT_BUDGET, effort), "native_effort");
  const minBudget = MIN_EFFORT_BUDGET[effort];

  const outputConfig = record(payload.output_config);
  const thinking = record(payload.thinking);
  const validAdaptive = thinking?.type === "adaptive"
    && thinking.budget_tokens === undefined
    && outputConfig?.effort === effort;
  const validEnabled = thinking?.type === "enabled"
    && typeof thinking.budget_tokens === "number"
    && Number.isSafeInteger(thinking.budget_tokens)
    && thinking.budget_tokens >= minBudget
    && thinking.budget_tokens <= MAX_OUTPUT
    && (outputConfig === undefined || outputConfig.effort === effort);
  requireThat(validAdaptive || validEnabled, "native_effort");

  for (const [key, field] of Object.entries(payload)) {
    switch (key) {
      case "model": case "messages": case "system": case "stream": break;
      case "max_tokens":
        requireThat(typeof field === "number" && Number.isSafeInteger(field) && field > 0 && field <= MAX_OUTPUT, "native_identity");
        break;
      case "tools":
        requireThat(Array.isArray(field) && field.length === 0, "native_tool_call");
        break;
      case "tool_choice": {
        const choice = record(field);
        requireThat(field === null || field === "none" || (choice?.type === "none" && Object.keys(choice).length === 1), "native_tool_call");
        break;
      }
      case "thinking": {
        const t = record(field);
        requireThat(t && (t.type === "adaptive" || t.type === "enabled") && Object.entries(t).every(([name, val]) =>
          name === "type"
            || (name === "display" && (val === "summarized" || val === "omitted"))
            || (t.type === "enabled" && name === "budget_tokens" && typeof val === "number"
              && Number.isSafeInteger(val) && val >= minBudget && val <= MAX_OUTPUT)), "native_effort");
        break;
      }
      case "output_config": {
        const cfg = record(field);
        requireThat(cfg && cfg.effort === effort && Object.keys(cfg).length === 1, "native_effort");
        break;
      }
      case "context_management": {
        const cm = record(field);
        requireThat(cm && Object.keys(cm).length === 1 && Array.isArray(cm.edits) && cm.edits.length <= 1, "native_identity");
        if (cm.edits.length === 1) {
          const edit = record(cm.edits[0]);
          requireThat(
            edit !== undefined
              && edit.type === "clear_thinking_20251015"
              && Object.entries(edit).every(([ek, ev]) => ek === "type" || (ek === "keep" && ev === "all")),
            "native_tool_call",
          );
        }
        break;
      }
      case "metadata": {
        const meta = record(field);
        requireThat(
          meta !== undefined && Object.entries(meta).every(([mk, mv]) =>
            mk === "user_id" && typeof mv === "string" && bytes(mv) <= 256),
          "native_identity",
        );
        break;
      }
      default:
        requireThat(Object.hasOwn(SAFE_TUNING_FIELDS, key) && typeof field === "number" && Number.isFinite(field), "native_tool_call");
    }
  }
}

function goGoogleText(container: Record<string, unknown> | undefined, allowRole = false): string | undefined {
  if (!container) return;
  if (!Object.keys(container).every(k => k === "parts" || (allowRole && k === "role"))) return;
  const parts = container.parts;
  if (!Array.isArray(parts) || parts.length !== 1) return;
  const part = record(parts[0]);
  if (part && typeof part.text === "string" && Object.keys(part).every(k => k === "text")) {
    return part.text;
  }
}

function requireGoGoogleThinking(tc: Record<string, unknown> | undefined, effort: string) {
  requireThat(tc !== undefined && Object.hasOwn(MIN_EFFORT_BUDGET, effort), "native_effort");
  const minBudget = MIN_EFFORT_BUDGET[effort];
  requireThat(
    Object.entries(tc).every(([k, v]) =>
      (k === "includeThoughts" && typeof v === "boolean")
        || (k === "thinkingLevel" && typeof v === "string")
        || (k === "thinkingBudget" && typeof v === "number" && Number.isSafeInteger(v) && v >= minBudget && v <= MAX_OUTPUT)),
    "native_effort",
  );
  const hasLevel = tc.thinkingLevel !== undefined;
  const hasBudget = tc.thinkingBudget !== undefined;
  // Require strictly one of thinkingLevel or thinkingBudget so a low budget
  // cannot silently throttle a declared thinkingLevel.
  requireThat(hasLevel !== hasBudget, "native_effort");
  if (hasLevel) {
    requireThat(
      typeof tc.thinkingLevel === "string"
        && ALLOWED_GOOGLE_LEVELS.has(tc.thinkingLevel)
        && tc.thinkingLevel === effort.toUpperCase(),
      "native_effort",
    );
  }
}

function requireGoGooglePayload(
  value: unknown,
  _model: string,
  effort: string | undefined,
  policy: string,
  user: string,
) {
  const payload = record(value);
  requireThat(payload !== undefined, "native_identity");
  requireThat(effort !== undefined, "native_effort");
  const contents = payload.contents;
  requireThat(Array.isArray(contents) && contents.length === 1, "native_identity");
  const msg = record(contents[0]);
  requireThat(msg?.role === "user" && goGoogleText(msg, true) === user, "native_identity");
  requireThat(goGoogleText(record(payload.systemInstruction)) === policy, "native_identity");
  const gen = record(payload.generationConfig);
  requireThat(gen !== undefined && gen.thinkingConfig !== undefined, "native_identity");
  for (const [key, field] of Object.entries(payload)) {
    switch (key) {
      case "contents": case "systemInstruction": break;
      case "tools":
        requireThat(Array.isArray(field) && field.length === 0, "native_tool_call");
        break;
      case "toolConfig": {
        const cfg = record(field);
        const fcc = record(cfg?.functionCallingConfig);
        requireThat(
          cfg !== undefined && Object.keys(cfg).length === 1
            && fcc !== undefined && Object.keys(fcc).length === 1 && fcc.mode === "NONE",
          "native_tool_call",
        );
        break;
      }
      case "generationConfig": {
        const g = record(field);
        requireThat(g !== undefined, "native_identity");
        for (const [gk, gv] of Object.entries(g)) {
          switch (gk) {
            case "maxOutputTokens":
              requireThat(typeof gv === "number" && Number.isSafeInteger(gv) && gv > 0 && gv <= MAX_OUTPUT, "native_identity");
              break;
            case "thinkingConfig":
              requireGoGoogleThinking(record(gv), effort);
              break;
            case "temperature": case "topP": case "topK":
              requireThat(typeof gv === "number" && Number.isFinite(gv), "native_tool_call");
              break;
            case "candidateCount":
              requireThat(gv === 1, "native_identity");
              break;
            case "responseModalities":
              requireThat(Array.isArray(gv) && gv.length === 1 && gv[0] === "TEXT", "native_tool_call");
              break;
            default:
              throw new Failure("native_tool_call");
          }
        }
        break;
      }
      default:
        throw new Failure("native_tool_call");
    }
  }
}

function requireGoApiPayload(
  api: Model["api"],
  value: unknown,
  model: string,
  effort: string | undefined,
  policy: string,
  user: string,
) {
  switch (api) {
    case "openai-completions": return requireGoPayload(value, model, effort, policy, user);
    case "openai-responses": return requireGoResponsesPayload(value, model, effort, policy, user);
    case "anthropic-messages": return requireGoAnthropicPayload(value, model, effort, policy, user);
    case "google-generative-ai": return requireGoGooglePayload(value, model, effort, policy, user);
    default: throw new Failure("native_model");
  }
}

function isChatCompletions(api: Model["api"]): boolean {
  return api === "openai-completions" || api === "openrouter";
}

function isResponsesApi(api: Model["api"]): boolean {
  return api === "openai-responses" || api === "openai-codex-responses";
}

function isSafeGooglePart(part: unknown): boolean {
  const pr = record(part);
  if (!pr) return false;
  return Object.entries(pr).every(([k, v]) =>
    (k === "text" && typeof v === "string")
      || (k === "thought" && typeof v === "boolean")
      || (k === "thoughtSignature" && typeof v === "string"));
}

function isSafeResponsesItem(item: unknown): boolean {
  const obj = record(item);
  if (!obj) return false;
  if (obj.type !== "message" && obj.type !== "reasoning") return false;
  if (obj.content !== undefined) {
    if (!Array.isArray(obj.content)) return false;
    for (const part of obj.content) {
      const pr = record(part);
      if (pr && hasMeaningfulValue(pr.annotations)) return false;
    }
  }
  return true;
}

function wireEvidence(event: RawSseEvent, api: Model["api"]) {
  // The SDK's AssistantMessage.model is initialized from the catalog.
  // Chat and Responses wire model IDs are not copied into upstreamModel.
  const data = record(JSON.parse(event.data));
  if (!data) return {};
  if (isChatCompletions(api)) {
    const hasBadCitations = hasMeaningfulValue(data.citations);
    if (data.choices === undefined) {
      return { model: data.model, policyViolation: hasBadCitations };
    }
    if (!Array.isArray(data.choices)) {
      return { model: data.model, badStop: true };
    }
    if (data.choices.length === 0) {
      return { model: data.model, policyViolation: hasBadCitations };
    }
    const first = record(data.choices[0]);
    const delta = record(first?.delta);
    const reason = first?.finish_reason;
    const validStop = typeof reason === "string" && ["stop", "end"].includes(reason.toLowerCase());
    return {
      model: data.model,
      chatStop: validStop,
      policyViolation: hasBadCitations
        || data.choices.length > 1
        || hasMeaningfulValue(delta?.tool_calls)
        || hasMeaningfulValue(delta?.function_call)
        || hasMeaningfulValue(delta?.annotations),
      badStop: first === undefined || (reason != null && !validStop),
    };
  }
  if (isResponsesApi(api)) {
    const eventType = data.type;
    if (typeof eventType !== "string") return {};
    const response = record(data.response);
    const allowedEvent = ALLOWED_RESPONSES_EVENTS.has(eventType);
    const badItem = data.item !== undefined && !isSafeResponsesItem(data.item);
    const badPart = data.part !== undefined && hasMeaningfulValue(record(data.part)?.annotations);
    const badOutput = response?.output !== undefined
      && (!Array.isArray(response.output) || response.output.some(item => !isSafeResponsesItem(item)));
    const terminalEvent = eventType === "response.completed" || eventType === "response.done";
    const completedOk = terminalEvent && response?.status === "completed";
    const streamErrorEvent = eventType === "response.failed" || eventType === "response.incomplete";
    return {
      model: response?.model,
      responsesComplete: completedOk,
      policyViolation: (!allowedEvent && !streamErrorEvent) || badItem || badPart || badOutput,
      badStop: streamErrorEvent || (terminalEvent && !completedOk),
    };
  }
  switch (api) {
    case "anthropic-messages": {
      if (data.type === "error") return { badStop: true };
      if (data.type === "content_block_start") {
        const block = record(data.content_block);
        const blockType = block?.type;
        const allowedBlock = blockType === "text" || blockType === "thinking" || blockType === "redacted_thinking";
        return { policyViolation: !allowedBlock || hasMeaningfulValue(block?.citations) };
      }
      if (data.type === "content_block_delta") {
        const deltaType = record(data.delta)?.type;
        const allowedDelta = deltaType === "text_delta" || deltaType === "thinking_delta" || deltaType === "signature_delta";
        return { policyViolation: !allowedDelta };
      }
      if (data.type === "message_start") {
        const message = record(data.message);
        return { model: message?.model, anthropicStart: event.event === "message_start" ? message?.id ?? null : null };
      }
      if (data.type === "message_stop") return { anthropicEnd: true };
      if (data.type === "message_delta") {
        // The SDK's default "stop" (also used for unfamiliar reasons) is not
        // evidence of completion. Require a supported reason on a message_delta.
        const reason = record(data.delta)?.stop_reason;
        const supported = reason === "end_turn" || reason === "stop_sequence";
        return { anthropicStop: event.event === "message_delta" && supported,
          badStop: reason != null && !supported };
      }
      return {};
    }
    case "google-generative-ai": {
      const toolUseTokens = record(data.usageMetadata)?.toolUsePromptTokenCount;
      const toolUseViolation = typeof toolUseTokens === "number" && toolUseTokens > 0;
      const promptBlocked = record(data.promptFeedback)?.blockReason != null || data.error != null;
      if (data.candidates === undefined || (Array.isArray(data.candidates) && data.candidates.length === 0)) {
        return { model: data.modelVersion, policyViolation: toolUseViolation, badStop: promptBlocked };
      }
      if (!Array.isArray(data.candidates)) {
        return { model: data.modelVersion, policyViolation: toolUseViolation, badStop: true };
      }
      const first = record(data.candidates[0]);
      if (!first) {
        return { model: data.modelVersion, policyViolation: toolUseViolation, badStop: true };
      }
      const reason = first.finishReason;
      const hasRawContent = first.content !== undefined && first.content !== null;
      const content = record(first.content);
      const badContent = hasRawContent && (content === undefined
        || (content.role !== undefined && content.role !== "model"));
      const parts = content?.parts;
      const hasUnsafePart = parts !== undefined
        && (!Array.isArray(parts) || parts.some(part => !isSafeGooglePart(part)));
      return {
        model: data.modelVersion,
        googleStop: reason === "STOP",
        policyViolation: toolUseViolation
          || data.candidates.length > 1
          || badContent
          || hasMeaningfulValue(first.groundingMetadata)
          || hasMeaningfulValue(first.urlContextMetadata)
          || hasMeaningfulValue(first.groundingAttributions)
          || hasMeaningfulValue(first.retrievalMetadata)
          || hasUnsafePart,
        badStop: promptBlocked || (reason != null && reason !== "STOP"),
      };
    }
    default:
      return {};
  }
}

function reportedIdentifier(value: unknown): string | null {
  const parsed = bindingShape.model.safeParse(value);
  return parsed.success ? parsed.data : null;
}

function goEndpointKind(api: Model["api"], baseUrl: unknown): "stock" | "loopback" | null {
  if (typeof baseUrl !== "string") return null;
  const trimmed = baseUrl.replace(/\/$/, "");
  if (api === "anthropic-messages") {
    if (trimmed === GO_STOCK_ANTHROPIC_URL) return "stock";
    const match = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(trimmed);
    if (!match) return null;
    const port = Number(match[1]);
    return port >= 1 && port <= 65535 && port !== 80 ? "loopback" : null;
  }
  if (trimmed === GO_STOCK_URL) return "stock";
  const match = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/v1$/.exec(trimmed);
  if (!match) return null;
  const port = Number(match[1]);
  return port >= 1 && port <= 65535 && port !== 80 ? "loopback" : null;
}

function resolveGoPostUrl(model: Model, modelId: string): string | undefined {
  const base = model.baseUrl.replace(/\/$/, "");
  const safeGoogleId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(modelId) && !modelId.includes("..");
  const url = model.api === "openai-completions" ? `${base}/chat/completions`
    : model.api === "openai-responses" ? `${base}/responses`
    : model.api === "anthropic-messages" ? `${base}/v1/messages`
    : model.api === "google-generative-ai" && safeGoogleId
      ? `${base}/models/${modelId}:streamGenerateContent?alt=sse`
    : undefined;
  if (url === undefined) return undefined;
  try {
    return new URL(url).href === url ? url : undefined;
  } catch {
    return undefined;
  }
}

export default async function (pi: ExtensionAPI) {
  const raw = await readFile(new URL("./omp-bootstrap.json", import.meta.url), "utf8");
  requireThat(bytes(raw) <= 16 * 1024, "native_bootstrap");
  const boot = bootstrapSchema.parse(JSON.parse(raw));
  requireThat(boot.deadline_unix_ms > Date.now(), "native_bootstrap");
  const binding = { protocol: 1, invocation_id: boot.invocation_id, request_digest: boot.request_digest,
    selection_digest: boot.selection_digest, provider: boot.provider, model: boot.model,
    reasoning_effort: boot.reasoning_effort };
  let terminal = false;
  function emitResult(data: Record<string, unknown>) {
    if (terminal) return;
    terminal = true;
    if (typeof data.reason_code === "string") {
      data.reason_code = Object.hasOwn(FAILURE_REASONS, data.reason_code)
        ? FAILURE_REASONS[data.reason_code]
        : "native_failure";
    }
    pi.appendEntry("agmi_omp_result_v1", { ...binding, ...data });
  }
  const stockGo = boot.provider === "opencode-go";
  const nativeFetch = globalThis.fetch;
  let activeRequestFailure: ((failure: Failure) => void) | undefined;
  if (stockGo) {
    // Install fail-closed JS network traps before session_start (including
    // offline catalog refresh) and keep them permanently latched for this
    // single-use process so no SDK path or detached retry can bypass fetch().
    const trapTransport = () => {
      const failure = new Failure("native_identity");
      activeRequestFailure?.(failure);
      throw failure;
    };
    globalThis.fetch = trapTransport as typeof globalThis.fetch;
    globalThis.WebSocket = function () { trapTransport(); } as unknown as typeof globalThis.WebSocket;
    if ("EventSource" in globalThis) {
      (globalThis as Record<string, unknown>).EventSource = function () { trapTransport(); };
    }
  }
  let loopbackGo = false;
  let syntheticKey: string | undefined;
  let settings!: Awaited<ReturnType<typeof Settings.loadReadOnly>>;
  let startupError: string | undefined;
  try {
    settings = await Settings.loadReadOnly({ cwd: boot.provider_discovery_cwd, agentDir: getAgentDir() });
    if (!stockGo) {
      const paths = await discoverSessionExtensionPaths({ includeAmbientHooks: true }, boot.provider_discovery_cwd, settings);
      // Do not pass a live event bus/runtime, construct a runner, or attach Extension objects.
      const loaded = await loadExtensions(paths, boot.provider_discovery_cwd);
      requireThat(loaded.errors.length === 0, "native_provider_load");
      for (const { name, config } of loaded.runtime.pendingProviderRegistrations) pi.registerProvider(name, config);
    }
  } catch (e) {
    startupError = e instanceof Failure ? e.code : "native_startup";
  }

  let consumed = false;
  let duplicateReported = false;
  let ready = false;
  let controller: AbortController | undefined;
  function resolve(ctx: ExtensionContext) {
    const model = ctx.modelRegistry.find(boot.provider, boot.model);
    requireThat(model && model.provider === boot.provider && model.id === boot.model, "native_model");
    // These APIs start agent/workflow protocols even with an empty MCP tool list.
    requireThat(!["cursor-agent", "gitlab-duo-agent"].includes(model.api), "native_model");
    if (stockGo) {
      requireThat((SUPPORTED_GO_APIS as readonly string[]).includes(model.api), "native_model");
      const kind = goEndpointKind(model.api, model.baseUrl);
      requireThat(kind !== null, "native_model");
      requireThat(resolveGoPostUrl(model, boot.model) !== undefined, "native_model");
      const modelHeaders = (model as unknown as { headers?: unknown }).headers;
      requireThat(
        modelHeaders == null || (record(modelHeaders) && Object.keys(modelHeaders).length === 0),
        "native_settings",
      );
      const inlineKey = (model as unknown as { apiKey?: unknown }).apiKey;
      requireThat(
        inlineKey == null || (kind === "loopback" && inlineKey === GO_SYNTHETIC_KEY),
        "native_settings",
      );
    }
    requireSafeExtraBody(model);
    if (boot.reasoning_effort === "off") {
      // A generic disableReasoning flag can silently clamp to the lowest tier.
      // Only non-reasoning metadata or a catalog-declared explicit off-path proves exact off.
      requireThat(!stockGo, "native_effort");
      requireThat(!model.reasoning || model.thinking?.suppressWhenOff === true, "native_effort");
    } else {
      try { requireSupportedEffort(model, boot.reasoning_effort); }
      catch { throw new Failure("native_effort"); }
      if (stockGo && model.api === "google-generative-ai" && model.thinking?.mode === "google-level") {
        requireThat(ALLOWED_GOOGLE_LEVELS.has(boot.reasoning_effort.toUpperCase()), "native_effort");
      }
    }
    return model;
  }
  function routing(model: Model, wireModel: string) {
    const openrouter = lookup("providers.openrouterVariant");
    const antigravity = lookup("providers.antigravityEndpoint");
    const routed = isOpenRouter(model);
    requireThat(openrouter !== undefined || !routed, "native_settings");
    const variant = openrouter
      ? z.enum(["default", "nitro", "floor", "online", "exacto"]).parse(openrouter.get(settings))
      : "default";
    requireThat(!(routed && variant === "online") && !toolEnabledModel(model.id, routed)
      && !toolEnabledModel(wireModel, routed), "native_tool_call");
    const endpoint = antigravity
      ? z.enum(["auto", "production", "sandbox"]).parse(antigravity.get(settings))
      : undefined;
    return { openrouterVariant: variant === "default" || variant === "online" ? undefined : variant,
      ...(endpoint !== undefined ? { antigravityEndpointMode: endpoint } : {}) };
  }
  let readyGoRoute: { api: Model["api"]; postUrl: string } | undefined;
  pi.on("session_start", async (_event, ctx) => {
    if (startupError !== undefined) {
      emitResult({ ok: false, stage: "startup", reason_code: startupError });
      return;
    }
    try {
      if (stockGo) {
        // Hydrate cached opencode-go models from local models.db offline (no network)
        // so live catalog additions beyond OMP's static bundle resolve natively.
        await (ctx.modelRegistry as { refresh?: (mode?: string) => Promise<void> }).refresh?.("offline");
      }
      const model = resolve(ctx);
      const effort = boot.reasoning_effort === "off" ? undefined : boot.reasoning_effort;
      routing(model, stockGo ? boot.model : resolveWireModelId(model, effort));
      requireThat(Date.now() < boot.deadline_unix_ms, "native_deadline");
      if (stockGo) {
        const kind = goEndpointKind(model.api, model.baseUrl);
        const postUrl = resolveGoPostUrl(model, boot.model);
        requireThat(kind !== null && postUrl !== undefined, "native_model");
        loopbackGo = kind === "loopback";
        if (loopbackGo) {
          // Loopback endpoints may only carry the non-secret fixture bearer so
          // real credentials can never be routed to a local listener.
          const resolved = await ctx.modelRegistry.resolver(model, boot.invocation_id)({ lastChance: false, error: undefined });
          const key = typeof resolved === "string" ? resolved : resolved?.apiKey;
          requireThat(key === GO_SYNTHETIC_KEY, "native_auth");
          syntheticKey = key;
        }
        readyGoRoute = { api: model.api, postUrl };
      }
      requireThat(Date.now() < boot.deadline_unix_ms, "native_deadline");
      ready = true;
      pi.appendEntry("agmi_omp_ready_v1", binding);
    } catch (e) { emitResult({ ok: false, stage: "startup", reason_code: e instanceof Failure ? e.code : "native_startup" }); }
  });
  pi.on("session_shutdown", async () => { controller?.abort(); });
  pi.registerCommand(COMMAND, {
    description: "Bound, single-use agmi direct inference (invocation-local)",
    handler: async (args, ctx) => {
      // Latch before decoding: invalid input cannot be repaired into a second dispatch.
      if (consumed) {
        if (!duplicateReported) {
          duplicateReported = true;
          pi.appendEntry("agmi_omp_result_v1", { ...binding, ok: false, reason_code: "native_run_binding_mismatch" });
        }
        return;
      }
      consumed = true;
      let timer: NodeJS.Timeout | undefined;
      let final: AssistantMessage | undefined;
      let wireModel: string | null = null;
      let requestFailure: Failure | undefined;
      let wireMismatch = false;
      let wirePolicyViolation = false;
      let wireBadStop = false;
      let anthropicResponse: { id?: string | null; stopped: boolean; ended: boolean } | undefined;
      let sawGoogle = false;
      let googleStopped = false;
      let sawResponses = false;
      let responsesCompleted = false;
      let chatStopped = false;
      let wireOverflow = false;
      activeRequestFailure = (failure: Failure) => { requestFailure ??= failure; };
      try {
        requireThat(ready && !terminal, "native_not_ready");
        requireThat(args.length <= Math.ceil(MAX_BODY / 3) * 4 && /^[A-Za-z0-9_-]+$/.test(args), "native_request");
        const decoded = Buffer.from(args, "base64url");
        requireThat(decoded.length <= MAX_BODY && decoded.toString("base64url") === args, "native_request");
        const text = new TextDecoder("utf-8", { fatal: true }).decode(decoded);
        const body = bodySchema.parse(JSON.parse(text));
        for (const key of ["protocol", "invocation_id", "request_digest", "selection_digest",
          "provider", "model", "reasoning_effort"] as const) requireThat(body[key] === binding[key], "native_binding");
        requireThat(typeof body.request_json === "string" && bytes(body.request_json) <= MAX_INPUT
          && createHash("sha256").update(body.request_json, "utf8").digest("hex") === boot.request_digest && typeof body.policy === "string"
          && bytes(body.policy) <= 16 * 1024 && Number.isSafeInteger(body.timeout_ms) && body.timeout_ms > 0, "native_binding");
        const request = z.object({ kind: z.string() }).passthrough().parse(JSON.parse(body.request_json));
        const model = resolve(ctx);
        const goPostUrl = stockGo ? resolveGoPostUrl(model, boot.model) : undefined;
        requireThat(!stockGo || (readyGoRoute !== undefined && readyGoRoute.api === model.api && readyGoRoute.postUrl === goPostUrl), "native_identity");
        requireThat(!loopbackGo || syntheticKey === GO_SYNTHETIC_KEY, "native_auth");
        const effort = boot.reasoning_effort === "off" ? undefined : boot.reasoning_effort;
        const baseWireModel = stockGo ? boot.model : resolveWireModelId(model, effort);
        const options = routing(model, baseWireModel);
        const openrouter = isOpenRouter(model);
        let selectedWireModel = baseWireModel;
        let sawPayload = false;
        let forwardedGoPost = false;
        let requestModel: string | undefined;
        const now = Date.now();
        const deadline = Math.min(now + body.timeout_ms, boot.deadline_unix_ms);
        const remaining = deadline - now;
        requireThat(remaining > 0, "native_deadline");
        const requestController = controller = new AbortController();
        const signal = requestController.signal;
        const failRequest = (failure: Failure): never => {
          requestFailure ??= failure;
          requestController.abort();
          throw requestFailure;
        };
        activeRequestFailure = (failure: Failure) => {
          requestFailure ??= failure;
          requestController.abort();
        };
        timer = setTimeout(() => requestController.abort(), remaining);
        // Independent Context: native history, hooks, rules and outer prompts never enter this object.
        const user = JSON.stringify({ kind: request.kind, request });
        const context = { systemPrompt: [body.policy], messages: [{ role: "user" as const,
          content: user, timestamp: now }], tools: [] };
        const flooredMaxTokens = typeof model.maxTokens === "number" && Number.isFinite(model.maxTokens)
          ? Math.floor(model.maxTokens) : 0;
        const modelMaxTokens = flooredMaxTokens >= 1 ? flooredMaxTokens : MAX_OUTPUT / 4;
        if (!stockGo) {
          pi.appendEntry("agmi_omp_dispatch_v1", binding);
        }
        // OpenCode Go anthropic-messages always authenticates via x-api-key, never
        // Anthropic OAuth; clear models.yml's implicit isOAuth default so omp does
        // not emit Claude Code OAuth headers/betas or fallback-credit headers.
        const streamModel = stockGo && model.api === "anthropic-messages"
          ? ({ ...model, isOAuth: false } as Model)
          : model;
        const stream = streamSimple(streamModel, context, {
          ...options,
          ...(stockGo || isResponsesApi(model.api) ? { transport: "sse" as const } : {}),
          apiKey: loopbackGo ? syntheticKey : ctx.modelRegistry.resolver(model, boot.invocation_id),
          fetch: goPostUrl ? (url, init) => {
            if (requestFailure) throw requestFailure;
            let outgoing: RequestInit;
            try {
              requireThat(!forwardedGoPost, "native_effort");
              requireThat(!terminal && (typeof url === "string" || url instanceof URL)
                && String(url) === goPostUrl && init?.method === "POST", "native_identity");
              const serialized = init.body;
              requireThat(typeof serialized === "string" && serialized.length <= MAX_GO_POST
                && bytes(serialized) <= MAX_GO_POST, "native_identity");
              const payload: unknown = JSON.parse(serialized);
              requireGoApiPayload(model.api, payload, boot.model, effort, body.policy, user);
              // The native encoder uses JSON.stringify. Reject ambiguous duplicate/escaped
              // members rather than accepting only the values visible to JSON.parse.
              requireThat(JSON.stringify(payload) === serialized, "native_identity");
              const headers = new Headers(init.headers);
              const allowedHeaders = (name: string): boolean => {
                if (name === "accept" || name === "content-type" || name === "user-agent"
                  || name === "x-opencode-session" || name.startsWith("x-stainless-")) {
                  return true;
                }
                if (model.api === "anthropic-messages") {
                  return name === "x-api-key" || name === "accept-encoding" || name === "connection"
                    || name === "anthropic-version" || name === "anthropic-beta"
                    || name === "anthropic-dangerous-direct-browser-access"
                    || name === "x-app" || name === "x-claude-code-session-id";
                }
                if (model.api === "google-generative-ai") {
                  return name === "x-goog-api-key" || name === "x-goog-api-client";
                }
                return name === "authorization";
              };
              for (const name of headers.keys()) {
                requireThat(allowedHeaders(name.toLowerCase()), "native_identity");
              }
              if (model.api === "anthropic-messages") {
                requireValidAnthropicBetaHeader(headers.get("anthropic-beta"));
                const key = headers.get("x-api-key");
                requireThat(loopbackGo ? key === GO_SYNTHETIC_KEY
                  : key !== null && key !== GO_SYNTHETIC_KEY && /^[A-Za-z0-9._~+/-]+=*$/.test(key), "native_auth");
              } else if (model.api === "google-generative-ai") {
                const key = headers.get("x-goog-api-key");
                requireThat(loopbackGo ? key === GO_SYNTHETIC_KEY
                  : key !== null && key !== GO_SYNTHETIC_KEY && /^[A-Za-z0-9._~+/-]+=*$/.test(key), "native_auth");
              } else {
                const authorization = headers.get("authorization");
                requireThat(loopbackGo ? authorization === `Bearer ${GO_SYNTHETIC_KEY}`
                  : authorization !== null && authorization !== `Bearer ${GO_SYNTHETIC_KEY}`
                    && /^Bearer [A-Za-z0-9._~+/-]+=*$/.test(authorization), "native_auth");
              }
              const contentType = headers.get("content-type")?.trim().toLowerCase() ?? "";
              requireThat(/^application\/json(?:\s*;\s*charset=utf-8)?$/.test(contentType), "native_identity");
              const effectiveSignal = init.signal ? AbortSignal.any([signal, init.signal]) : signal;
              requireThat(!effectiveSignal.aborted && Date.now() < deadline, "native_deadline");
              // Forward only the checked URL, immutable body and headers snapshot.
              outgoing = { method: "POST", body: serialized, headers, signal: effectiveSignal, redirect: "error" };
            } catch (e) {
              failRequest(e instanceof Failure ? e : new Failure("native_identity"));
            }
            forwardedGoPost = true;
            requestModel = boot.model;
            pi.appendEntry("agmi_omp_dispatch_v1", binding);
            return nativeFetch(goPostUrl, outgoing);
          } : undefined,
          sessionId: boot.invocation_id, signal,
          reasoning: effort,
          disableReasoning: boot.reasoning_effort === "off", toolChoice: "none",
          disableServerSideFallback: true, maxHttpAttempts: 1, maxTokens: Math.min(MAX_OUTPUT / 4, modelMaxTokens),
          onPayload: (payload, servingModel) => {
            if (requestFailure) throw requestFailure;
            if (stockGo) {
              // Wire-boundary validation happens strictly on the serialized HTTP
              // POST in options.fetch; keep onPayload single-attempt latched.
              if (sawPayload) {
                failRequest(new Failure("native_effort"));
              }
              sawPayload = true;
              return;
            }
            const transport = servingModel ?? model;
            // Factory also forwards this hook from the shared completions
            // encoder. A rebuilt payload can silently negotiate a new effort.
            if (isChatCompletions(transport.api) && sawPayload) {
              failRequest(new Failure("native_effort"));
            }
            sawPayload = true;
            const mode = transport.compat?.wireModelIdMode;
            selectedWireModel = isChatCompletions(transport.api) && mode !== undefined
              ? applyWireModelIdTransform(baseWireModel, mode, options.openrouterVariant) : baseWireModel;
            const request = record(payload);
            if (!request) return;
            const id = request.model;
            if (id === undefined) return;
            if (typeof id !== "string" || !sameModel(id, selectedWireModel, openrouter, false)
              || (requestModel !== undefined && requestModel !== id)) {
              failRequest(new Failure("native_identity"));
            }
            if (toolEnabledModel(id, openrouter)) {
              failRequest(new Failure("native_tool_call"));
            }
            requestModel = id;
          },
          onResponse: (_response, servingModel) => {
            // Reset per-response completion witnesses, stream error flags, and
            // wire model identity on each HTTP response so a preceding retry
            // attempt cannot leak stale state into the final response. Policy
            // violations (`wirePolicyViolation`) and provenance mismatches
            // (`wireMismatch`) stay permanently latched across retries.
            wireModel = null;
            wireBadStop = false;
            wireOverflow = false;
            const api = (servingModel ?? model).api;
            if (api === "anthropic-messages") {
              anthropicResponse = { stopped: false, ended: false };
            } else if (api === "google-generative-ai") {
              sawGoogle = true;
              googleStopped = false;
            } else if (isResponsesApi(api)) {
              sawResponses = true;
              responsesCompleted = false;
            } else if (isChatCompletions(api)) {
              chatStopped = false;
            }
          },
          onSseEvent: (event, servingModel) => {
            if (event.data === "[DONE]" || !event.data) return;
            if (bytes(event.data) > 6 * MAX_OUTPUT + 4096) { wireOverflow = true; return; }
            try {
              const api = (servingModel ?? model).api;
              const observed = wireEvidence(event, api);
              wirePolicyViolation ||= observed.policyViolation === true;
              wireBadStop ||= observed.badStop === true;
              if (api === "google-generative-ai") {
                sawGoogle = true;
                if (observed.googleStop === true) googleStopped = true;
              } else if (isResponsesApi(api)) {
                sawResponses = true;
                if (observed.responsesComplete === true) responsesCompleted = true;
              } else if (isChatCompletions(api) && observed.chatStop === true) {
                chatStopped = true;
              }
              if (api === "anthropic-messages" && anthropicResponse) {
                if (observed.anthropicStart !== undefined) {
                  // The SDK can splice a duplicate message_start into the
                  // first artifact. A single unambiguous start is required.
                  anthropicResponse.id = anthropicResponse.id === undefined
                    && typeof observed.anthropicStart === "string" && observed.anthropicStart.length > 0
                    ? observed.anthropicStart : null;
                }
                if (observed.anthropicEnd) anthropicResponse.ended = true;
                if (!anthropicResponse.ended && typeof anthropicResponse.id === "string" && observed.anthropicStop) {
                  anthropicResponse.stopped = true;
                }
              }
              if (observed.model == null) return;
              const id = reportedIdentifier(observed.model);
              const matches = id !== null && sameModel(id, requestModel ?? selectedWireModel, openrouter, false);
              // Keep a contradictory value for diagnostics, not a later echo.
              if (!wireMismatch && (wireModel === null || !matches)) wireModel = id;
              wireMismatch ||= !matches;
            } catch { /* The native decoder owns malformed SSE and completion. */ }
          },
        });
        let retained = 0;
        for await (const event of stream) {
          if (requestFailure) throw requestFailure;
          requireThat(!signal.aborted, "native_deadline");
          requireThat(!final, "native_completion");
          requireThat(!event.type.startsWith("toolcall"), "native_tool_call");
          if (event.type === "text_delta" || event.type === "thinking_delta") {
            retained += bytes(event.delta);
            requireThat(retained <= MAX_OUTPUT, "native_output_limit");
          }
          if (event.type === "error") {
            if (requestFailure) throw requestFailure;
            throw new Failure("native_stream");
          }
          if (event.type === "done") {
            final = event.message;
            requireThat(event.reason === "stop" && final.stopReason === "stop" && final.errorMessage == null,
              "native_completion");
          }
        }
        if (requestFailure) throw requestFailure;
        requireThat(!signal.aborted && Date.now() < deadline, "native_deadline");
        requireThat(!stockGo || forwardedGoPost, "native_identity");
        requireThat(!wireOverflow, "native_output_limit");
        requireThat(!wireMismatch && final && final.provider === boot.provider && final.model === boot.model
          && (final.upstreamModel == null || (reportedIdentifier(final.upstreamModel) !== null
            && sameModel(final.upstreamModel, requestModel ?? selectedWireModel, openrouter, true))), "native_identity");
        requireThat(final.role === "assistant" && final.stopReason === "stop" && final.errorMessage == null
          && final.stopDetails?.type !== "pause_turn" && final.stopDetails?.type !== "compaction"
          && !wirePolicyViolation && !wireBadStop, "native_completion");
        if (anthropicResponse || model.api === "anthropic-messages" || final.api === "anthropic-messages") {
          requireThat(
            typeof anthropicResponse?.id === "string"
              && anthropicResponse.stopped
              && anthropicResponse.ended
              && anthropicResponse.id === final.responseId,
            "native_completion",
          );
        }
        if (sawGoogle || model.api === "google-generative-ai" || final.api === "google-generative-ai") {
          requireThat(googleStopped, "native_completion");
        }
        if (sawResponses || isResponsesApi(model.api) || isResponsesApi(final.api)) {
          requireThat(responsesCompleted, "native_completion");
        }
        if (stockGo && model.api === "openai-completions") {
          requireThat(chatStopped, "native_completion");
        }
        requireThat(Array.isArray(final.content) && final.content.every(part => part.type === "text" || part.type === "thinking"), "native_tool_call");
        requireThat(final.content.length <= 4096 && final.content.reduce((size, part) =>
          size + (part.type === "text" ? bytes(part.text) : part.type === "thinking" ? bytes(part.thinking) : MAX_OUTPUT + 1), 0)
          <= MAX_OUTPUT, "native_output_limit");
        const { output, output_phase } = finalText(final.content);
        requireThat(bytes(JSON.stringify(final.content)) <= 6 * MAX_OUTPUT + 4096 && bytes(output) <= MAX_OUTPUT, "native_output_limit");
        emitResult({ ok: true, output, output_phase, native_provider: final.provider, native_model: final.model,
          wire_model: wireModel, upstream_model: reportedIdentifier(final.upstreamModel),
          upstream_provider: reportedIdentifier(final.upstreamProvider) });
      } catch (e) {
        const aborted = controller?.signal.aborted === true
          || (e instanceof Error && e.name === "AbortError");
        controller?.abort();
        const nativeFacts = final && bindingShape.provider.safeParse(final.provider).success
          && bindingShape.model.safeParse(final.model).success
          ? { native_provider: final.provider, native_model: final.model } : {};
        emitResult({ ...nativeFacts, wire_model: wireModel, upstream_model: reportedIdentifier(final?.upstreamModel),
          upstream_provider: reportedIdentifier(final?.upstreamProvider),
          ok: false, reason_code: (requestFailure ?? (e instanceof Failure ? e : undefined))?.code
            ?? (aborted ? "native_deadline" : "native_failure") });
      } finally {
        activeRequestFailure = undefined;
        clearTimeout(timer);
        controller = undefined;
      }
    },
  });
}
