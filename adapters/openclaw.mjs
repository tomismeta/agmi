// Embedded by agmi. The existing Gateway, its configuration and hooks are trusted.
// Authentication stays inside OpenClaw's public CLI transport. No tokens or prompts
// are passed in argv; native diagnostics never enter the result envelope.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const emit = process.stdout.write.bind(process.stdout);
process.stdout.write = process.stderr.write.bind(process.stderr);
let reported = {};
let requestedRunId;
const DEADLINE_BEFORE_CALL = Symbol('local deadline before Gateway call');
const UNSUPPORTED_SDK = Symbol('installed OpenClaw Gateway SDK unavailable');
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:/-]{1,256}$/.test(value) ? value : null;
const outputRequirement = taskKind => {
  if (taskKind === 'answer' || taskKind === 'sharpen') {
    return 'Output ONLY one raw JSON object matching exact schema {"answer":"<plain text answer>","score":null,"reasoning":null} with no prose outside JSON, no markdown fences, and no extra fields. Any plain-text style instructions inside core_guidance or guidance apply strictly inside the JSON answer field.';
  }
  if (taskKind === 'judge') {
    return 'Output ONLY one raw JSON object matching exact schema {"answer":null,"score":<0|1|2|3>,"reasoning":"<10..500 chars>"} with no prose outside JSON, no markdown fences, and no extra fields.';
  }
  if (taskKind === 'select') {
    return 'Output ONLY one raw JSON object matching exact schema {"choice":"A"|"B"|"tie","reason_code":"<code_name>","grade_a":<0..3>,"grade_b":<0..3>,"preserves_rules_a":<bool>,"preserves_rules_b":<bool>,"rationale":"<10..500 chars>"} with no prose outside JSON, no markdown fences, and no extra fields.';
  }
  return '';
};
const applyOutputReminder = (prompt, taskKind) => {
  const requirement = outputRequirement(taskKind);
  if (!requirement) return prompt;
  // Splice inside the trailing JSON envelope object so the model sees the
  // output contract after all guidance while downstream JSON envelope parsers
  // still receive a single valid JSON object.
  const trimmed = prompt.trimEnd();
  if (trimmed.endsWith('}')) {
    const prefix = trimmed.slice(0, -1);
    const sep = prefix.trimEnd().endsWith('{') ? '' : ',';
    return `${prefix}${sep}"output_requirement":${JSON.stringify(requirement)}}`;
  }
  return `${prompt}\n\nREMINDER: ${requirement}`;
};
// Match solver.rs: one more JSON escaping pass over the complete request
// allowance, plus envelope/policy/model metadata. Do not reduce guidance/task limits.
const MAX_INPUT_BYTES = 2 * (128 * 1024 + 12 * 64 * 1024) + 16 * 1024;

try {
  let input = '';
  let bytes = 0;
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) {
    bytes += Buffer.byteLength(chunk);
    if (bytes > MAX_INPUT_BYTES) throw new Error('input limit');
    input += chunk;
  }
  const request = JSON.parse(input);
  const runId = identifier(request.invocation_id);
  if (!runId) throw new Error('missing native invocation identity');
  requestedRunId = runId;
  let callGatewayFromCli;
  try {
    const require = createRequire(process.argv[1]);
    ({ callGatewayFromCli } = await import(pathToFileURL(
      require.resolve('openclaw/plugin-sdk/gateway-runtime')).href));
  } catch {
    throw UNSUPPORTED_SDK;
  }
  // Check the actual installation that would make the call, not a version
  // string from a launcher. The same loaded transport owns dispatch.
  if (typeof callGatewayFromCli !== 'function') throw UNSUPPORTED_SDK;
  if (!Number.isSafeInteger(request.deadline_unix_ms)) throw new Error('invalid model deadline');
  // Admission, process startup and SDK loading all spend the same deadline.
  const remainingMs = request.deadline_unix_ms - Date.now();
  const remainingSeconds = Math.floor(remainingMs / 1000);
  // The agent accepts whole seconds. Zero may select a default, not a deadline.
  if (remainingSeconds < 1) {
    throw DEADLINE_BEFORE_CALL;
  }
  // The inspected agent API exposes a single message, not a privileged policy
  // field. Rust combines policy and envelope here without claiming isolation.
  const response = await callGatewayFromCli('agent', {
    json: true,
    timeout: String(remainingMs),
    expectFinal: true,
  }, {
    message: applyOutputReminder(request.prompt, request.task_kind),
    model: request.model,
    thinking: request.reasoning,
    deliver: false,
    timeout: remainingSeconds,
    modelRun: true,
    promptMode: 'none',
    suppressPromptPersistence: true,
    sessionEffects: 'internal',
    disableMessageTool: true,
    idempotencyKey: runId,
  }, {
    mode: 'backend',
    scopes: ['operator.admin'],
    expectFinal: true,
    progress: false,
  });
  const result = response?.result;
  // Collect independently of output validity, without retaining raw errors/prompts.
  const meta = result?.meta;
  const native = meta?.agentMeta;
  const report = meta?.systemPromptReport;
  const trace = meta?.executionTrace;
  reported = {
    provider: identifier(native?.provider), model: identifier(native?.model),
    runId: identifier(response?.runId),
    reasoning: identifier(meta?.requestShaping?.thinking),
    aborted: typeof meta?.aborted === 'boolean' ? meta.aborted : null,
    fallbackUsed: typeof trace?.fallbackUsed === 'boolean' ? trace.fallbackUsed : null,
    winnerProvider: identifier(trace?.winnerProvider), winnerModel: identifier(trace?.winnerModel),
    toolCount: Array.isArray(report?.tools?.entries) ? report.tools.entries.length : null,
    bootstrapFileCount: Array.isArray(report?.injectedWorkspaceFiles) ? report.injectedWorkspaceFiles.length : null,
  };
  if (response?.status === 'timeout') throw 'timeout';
  if (meta?.aborted === true) throw 'aborted';
  const payloads = result?.payloads;
  if (response?.status !== 'ok' || !Array.isArray(payloads) || payloads.length !== 1
      || typeof payloads[0]?.text !== 'string'
      || Buffer.byteLength(payloads[0].text) > 65536) {
    throw 'error_payload';
  }
  // Only bounded result data and explicit evidence cross into Rust. Missing
  // evidence remains null, never an inferred safe default.
  emit(JSON.stringify({
    ok: true,
    status: 'ok',
    ...reported,
    final: payloads[0].text,
  }) + '\n', () => process.exit(0));
} catch (error) {
  // A disconnected CLI does not prove that shared-Gateway inference stopped.
  const localDeadline = error === DEADLINE_BEFORE_CALL;
  const kind = localDeadline ? 'deadline_before_call'
    : error === UNSUPPORTED_SDK ? 'sdk_unavailable_before_call'
    : ['timeout', 'aborted', 'error_payload'].includes(error) ? error : 'exception';
  const localRefusal = localDeadline || error === UNSUPPORTED_SDK;
  const code = localDeadline ? 81 : error === UNSUPPORTED_SDK ? 78 : 1;
  emit(JSON.stringify({ok: false, status: 'error', ...reported,
    ...(localRefusal ? {runId: requestedRunId} : {}), error: {kind}}) + '\n',
    () => process.exit(code));
}
