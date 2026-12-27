// One resumable state machine for `labs up` and `labs down`.
//
// Every step is observe -> decide -> act -> verify. A step is recorded `done`
// only after its observation shows the result, so re-running resumes at the
// first unfinished step and never repeats a completed write. Steps return one
// of the outcomes below; the runner stops at the first non-`done`.
import { requireThat, redact } from '../adapters/state.js';
import { LabError } from '../labs.js';

export const MINIMUM_PHYSICAL_YUBIKEYS = 2;

// Outcome constructors. `pending` means AWS is still working: the CLI may poll.
export const done = (result = {}) => ({ status: 'done', result });
export const pending = (step, detail = {}) => ({ status: 'next', step, detail });
export const waitingHuman = (who, what, detail = {}) => ({ status: 'waiting', kind: 'human', who, what, detail });
export const waitingApproval = (digest, scope, detail = {}) => ({ status: 'waiting', kind: 'approval', digest, scope, detail });
export const waitingAgent = (stage, what, detail = {}) => ({ status: 'waiting', kind: 'agent', who: 'agent', stage, what, detail });
export const stopped = (code, reason, detail = {}) => ({ status: 'stopped', code, reason, detail });

export function machineState(value, flow) {
  value.machine ??= {};
  value.machine[flow] ??= { steps: {}, history: [] };
  return value.machine[flow];
}

export function readMachine(store, flow) {
  const value = store.read();
  return value.machine?.[flow] ?? { steps: {}, history: [] };
}

function record(store, flow, name, entry) {
  store.change(value => {
    const m = machineState(value, flow);
    m.steps[name] = { ...m.steps[name], ...redact(entry), at: new Date().toISOString() };
    m.history.push({ step: name, status: entry.state, at: new Date().toISOString(), ...(entry.code ? { code: entry.code } : {}) });
    if (m.history.length > 500) m.history.splice(0, m.history.length - 500);
  });
}

// A step: { name, observe(ctx) -> outcome|undefined, act(ctx) -> outcome }.
// observe() must be read-only. It returns a `done` outcome when AWS/product
// already show the step's result (resume after interruption), otherwise
// undefined. act() performs at most the step's own approved writes.
export async function advance(ctx, flow, steps, { until } = {}) {
  const known = readMachine(ctx.store, flow);
  for (const step of steps) {
    if (known.steps[step.name]?.state === 'done') continue;
    if (until && step.name === until) return { flow, step: step.name, status: 'paused' };
    let outcome;
    try {
      outcome = (await step.observe?.(ctx)) ?? (await step.act(ctx));
      if (outcome?.status === 'done' && step.verify) outcome = (await step.verify(ctx, outcome)) ?? outcome;
    } catch (error) {
      outcome = stopped(error instanceof LabError || error?.code ? error.code : 'STEP_FAILED',
        error instanceof LabError ? error.message : 'Step failed; no diagnostics were retained.');
    }
    requireThat(outcome && ['done', 'next', 'waiting', 'stopped'].includes(outcome.status), 'STEP_OUTCOME_INVALID', `Step ${step.name} returned no outcome.`);
    if (outcome.status === 'done') {
      record(ctx.store, flow, step.name, { state: 'done', result: outcome.result });
      continue;
    }
    record(ctx.store, flow, step.name, { state: outcome.status, code: outcome.code, detail: outcome.detail });
    return { flow, step: step.name, ...outcome };
  }
  const last = readMachine(ctx.store, flow).steps[steps.at(-1)?.name]?.result;
  return { flow, status: 'done', step: null, ...(last?.report ? { report: last.report } : {}) };
}

// Human-readable one-line form.
export function line(outcome) {
  if (outcome.status === 'done') return outcome.report ? `done: report ${outcome.report}` : `done: ${outcome.flow}`;
  if (outcome.status === 'next') return `next: ${outcome.step}`;
  if (outcome.status === 'paused') return `paused: before ${outcome.step}`;
  if (outcome.status === 'stopped') return `stopped: ${outcome.code} ${outcome.reason}`;
  if (outcome.kind === 'approval') return `waiting: approval ${outcome.digest}`;
  if (outcome.kind === 'agent') return `waiting: agent ${outcome.stage} ${outcome.what}`;
  return `waiting: human ${outcome.who} ${outcome.what}`;
}

// Read-only status. Stored records plus, when allowed, a fresh observation of
// each unfinished step. Observations never write.
export async function status(ctx, flows) {
  const value = ctx.store.read();
  const result = { run_id: ctx.store.run.run_id, minimum_physical_yubikeys: MINIMUM_PHYSICAL_YUBIKEYS, flows: {} };
  if (!value.machine) {
    result.legacy = { phase: value.phase ?? 'unknown', guard: value.guard ? 'present' : 'absent',
      note: 'Run predates labs up/down; showing stored phase only.' };
  }
  for (const [flow, steps] of Object.entries(flows)) {
    const m = value.machine?.[flow] ?? { steps: {} };
    const rows = [];
    for (const step of steps) {
      const stored = m.steps[step.name];
      const row = { step: step.name, state: stored?.state ?? 'not_started', ...(stored?.code ? { code: stored.code } : {}) };
      if (ctx.observe && stored?.state !== 'done' && step.observe) {
        try { const o = await step.observe(ctx); row.observed = o?.status === 'done' ? 'done' : 'not_done'; }
        catch (e) { row.observed = 'unavailable'; row.observed_code = e?.code ?? 'OBSERVATION_FAILED'; }
      }
      rows.push(row);
    }
    const blocked = rows.find(r => ['stopped', 'waiting', 'next'].includes(r.state));
    result.flows[flow] = { steps: rows, current: blocked?.step ?? rows.find(r => r.state !== 'done')?.step ?? null };
  }
  // Blocked sweeper receipts surface immediately.
  if (value.sweeper_receipt?.status === 'blocked') result.alert = { kind: 'blocked_receipt', stage: value.sweeper_receipt.stage, code: value.sweeper_receipt.error_code };
  return result;
}
