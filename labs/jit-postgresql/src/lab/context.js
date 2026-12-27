// Wires the state machine to real adapters. Tests pass their own context.
import { setTimeout as sleep } from 'node:timers/promises';
import { LabAws } from './aws.js';
import { OsSecretStore } from './secrets.js';
import { advance } from './machine.js';
import { runClosed } from './run.js';
import { upSteps, downSteps } from './flows.js';

export const POLL_MS = 15000;
export const MAX_POLL_MS = 3 * 3600 * 1000;

export function contextFor(store, { observe = false, aws, secrets, clock = Date, linkTemplate } = {}) {
  const cfg = store.run.config.aws;
  let os = secrets;
  return { store, observe, clock, linkTemplate, aws: aws ?? new LabAws({ account_id: cfg.account_id, region: cfg.region, profile: cfg.profile }),
    get secrets() { return (os ??= new OsSecretStore()); } };
}

export function flows(implementations = {}) {
  return { up: upSteps(implementations.up), down: downSteps(implementations.down) };
}

// `up`/`down` run until a person or AWS is needed. A `next` outcome (AWS still
// working) is polled unless `once`; waiting and stopped outcomes return at once.
export async function runFlow(store, flow, { once = false, until, ctx = contextFor(store), steps = flows()[flow], pollMs = POLL_MS, maxMs = MAX_POLL_MS } = {}) {
  // A restored run's approvals may still be unexpired; it must never deploy again.
  if (flow === 'up' && runClosed(store.read()))
    return { run_id: store.run.run_id, flow, status: 'stopped', code: 'RUN_CLOSED', reason: 'This run was restored by labs down. Start a new run with labs up lab-001 --config <file>.' };
  const start = Date.now();
  for (;;) {
    const outcome = await advance(ctx, flow, steps, { until });
    if (outcome.status !== 'next' || once || Date.now() - start > maxMs) return { run_id: store.run.run_id, ...outcome };
    await sleep(pollMs);
  }
}
