// Prepares a person's form and sees what they did, so nobody types lab values and the guide needs no other tool to
// follow the run. `prepareStep` brings the person's window forward, waits until their form is open and fills it from
// the scenario's `prepare` entry; `observeStep` waits for the audit record the step expects. Neither ever presses a
// submit: every click goes through BrowserAdapter.act, which refuses person-only controls. Each call returns within
// about 45 seconds; `waiting` means call it again.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { requireThat } from '../adapters/state.js';
import { openConsole, fillActorSecret, raiseHost } from './console.js';
import { describe } from './sweeper.js';
import { readAudit } from './evidence.js';

export const WAIT_MS = 45000;
// The accounts the lab creates; Bastion's audit names them.
export const ACCOUNTS = { INSTALLATION_OWNER: 'admin', DOMAIN_ADMIN: 'lab01-da', SECURITY_ADMIN: 'lab01-sa', KEY_ADMIN: 'lab01-ka', DBA_DIAGNOSTICS: 'lab01-dba', system: 'system' };
export const VALUES = ['run_id', 'dn', 'account', 'region', 'app_address', 'client_security_group', 'link_outputs'];

async function value(ctx, name) {
  const l = ctx.store.read().lab ?? {}, runId = ctx.store.run.run_id, d = ctx.store.run.config.deployment ?? {};
  switch (name) {
    case 'run_id': return runId;
    case 'dn': return `payments.${d.internal_zone_name ?? `lab-${runId.slice(0, 8)}.internal`}`;
    case 'account': return ctx.aws.config.account_id;
    case 'region': return ctx.aws.config.region;
    case 'link_outputs': return fs.readFileSync(path.join(ctx.store.dir, 'aws-link-outputs.txt'), 'utf8');
    case 'app_address': case 'client_security_group': {
      const key = name === 'app_address' ? 'InternalAppAddress' : 'BastionClientSecurityGroupId';
      const out = (await describe(ctx.aws, l.workload?.stack_id))?.Outputs?.find(o => o.OutputKey === key)?.OutputValue;
      requireThat(out, 'WORKLOAD_OUTPUTS_MISSING', `The workload stack has no ${key} output.`);
      return out;
    }
    default: return requireThat(false, 'INVALID_SCENARIO', `Unknown value {${name}}.`);
  }
}
async function resolve(ctx, text) {
  let out = text;
  for (const [token, name] of text.matchAll(/\{([a-z_]+)\}/g)) out = out.replace(token, () => '\u0000' + name + '\u0000');
  for (const name of new Set([...text.matchAll(/\{([a-z_]+)\}/g)].map(m => m[1]))) out = out.split('\u0000' + name + '\u0000').join(await value(ctx, name));
  return out;
}

const ACT = 'Ask the person to check this and press the button themselves, then call lab_observe.';
const visible = async (page, css) => { const loc = page.locator(css), n = await loc.count(); for (let i = 0; i < n; i++) if (await loc.nth(i).isVisible()) return true; return false; };
// The domain a window is in, as the console's top bar names it. The same form exists in every domain, so a step that
// belongs to one domain is filled only there.
const inDomain = name => `[data-testid="domain-breadcrumb-step"][aria-current="page"]:has(:text-is("${name}"))`;
const formOpen = async (page, form) => { for (const f of form) if (!f.later && !(await visible(page, f.css))) return false; return true; };

// One field. Returns undefined when done, or why it cannot be filled yet (a list Bastion is still loading).
async function fill(ctx, browser, page, role, f) {
  if (f.secret) { await fillActorSecret(ctx, { into: role, secret: f.secret, selector: f.css }); return undefined; }
  if (!(await visible(page, f.css))) return `${f.name} is not on the page yet`;
  const v = f.value === undefined ? undefined : await resolve(ctx, f.value);
  if (f.do === 'select') {
    const ready = await page.locator(f.css).evaluate((el, want) => [...(el.options ?? [])].some(o => !o.disabled && (o.value === want || o.textContent.trim() === want)), v);
    if (!ready) return `${f.name}: Bastion does not offer "${v}" yet`;
  }
  await browser.act(role, f.do ?? 'fill', f.css, v);
  return undefined;
}

export async function prepareStep(ctx, step, { waitMs = WAIT_MS, pollMs = 1000, now = Date.now, wait = sleep, raise = raiseHost } = {}) {
  requireThat(step?.role && step.role !== 'BUYER', 'NOTHING_TO_PREPARE', 'Only a step a person does in their own window is prepared.');
  const { role, prepare = {} } = step, forms = prepare.forms ?? [], browser = openConsole(ctx), { page } = await browser.session(role), end = now() + waitMs;
  const since = ctx.store.read().lab?.prepared?.[step.id]?.since ?? new Date(ctx.clock.now()).toISOString();
  const record = extra => ctx.store.change(v => { v.lab ??= {}; v.lab.prepared ??= {}; v.lab.prepared[step.id] = { ...v.lab.prepared[step.id], since, ...extra }; });
  record({});
  const front = async () => { raise(ctx.store, role); await page.bringToFront(); };
  const out = (status, extra) => ({ step: step.id, role, person: ctx.store.run.config.actors?.[role] ?? null, status, press: prepare.press ?? null, key: step.kind === 'human_key', minimum_physical_yubikeys: 2, ...extra });
  await front();
  // Bastion's pages do not follow every agent report: read the page again now and every 30 seconds, but never while a
  // person has a form open that the guide has begun to fill.
  let went = 0, waitingFor = null, reloadAt = prepare.reload ? 0 : Infinity;
  for (;;) {
    let form = null, started = false; waitingFor = null;
    if (now() >= reloadAt) { await browser.act(role, 'reload', 'page'); reloadAt = now() + 30000; went = 0; }
    const elsewhere = prepare.domain && !(await visible(page, inDomain(prepare.domain)));
    if (!elsewhere && !forms.length && (!prepare.ready || await visible(page, prepare.ready))) { await front(); return out('prepared', { fields: [], next: ACT }); }
    if (!elsewhere) for (const f of forms) if (await formOpen(page, f)) { form = f; break; }
    if (elsewhere) waitingFor = `the person to enter the domain ${prepare.domain}: press their name in the top bar, then Switch domain`;
    else if (form) {
      for (const f of form) { waitingFor = await fill(ctx, browser, page, role, f); if (waitingFor) break; started = true; }
      if (started) reloadAt = Infinity;
      if (!waitingFor) {
        record({ filled_at: new Date(ctx.clock.now()).toISOString() });
        await front();
        return out('prepared', { fields: form.map(f => f.name), next: ACT });
      }
    } else if (went < (prepare.go ?? []).length) {
      // Plain navigation to the page the form is on; a person-only control is refused by the adapter.
      const css = await resolve(ctx, prepare.go[went]);
      if (await visible(page, css)) await browser.act(role, 'click', `${css} >> nth=0`);
      went++;
    }
    if (now() >= end) return out('waiting', { waiting_for: waitingFor ?? `${forms.length ? 'the person to open the form' : 'Bastion to offer the button'}: ${prepare.open}`, next: waitingFor
      ? 'Bastion updates this after the PostgreSQL agent\'s next report (up to ten minutes). Call lab_prepare again.' : 'Tell the person where to go in their window, then call lab_prepare again.' });
    await wait(pollMs);
  }
}

// The records a step expects, by event and by the account the lab created for that role. The runner reads only the
// run's own audit log group, so the guide never needs a shell or a database to know what happened.
export async function observeStep(ctx, step, { waitMs = WAIT_MS, pollMs = 5000, now = Date.now, wait = sleep, read = readAudit } = {}) {
  const want = step?.expected?.audit_event;
  requireThat(want, 'NOTHING_TO_OBSERVE', 'This step expects no audit record; see its expected result.');
  const since = ctx.store.read().lab?.prepared?.[step.id]?.since, end = now() + waitMs;
  requireThat(since, 'STEP_NOT_STARTED', 'Call lab_prepare for this step first, so an earlier record is not taken for this one.');
  for (;;) {
    for (const r of (await read(ctx, Date.parse(since))).records) {
      let p; try { p = JSON.parse(r.payload); } catch { continue; }
      if (p.eventType !== want.event_type || p.outcome === 'attempted' || Date.parse(p.eventAt) < Date.parse(since)) continue;
      if (want.actor_role && p.actorDisplay !== ACCOUNTS[want.actor_role]) continue;
      if (p.outcome !== 'success') return { step: step.id, status: 'refused', event_type: p.eventType, code: p.errorCode ?? null, seq: r.seq, at: p.eventAt,
        next: 'Tell the person what the page says, then prepare the step again.' };
      return { step: step.id, status: 'observed', event_type: p.eventType, seq: r.seq, at: p.eventAt, actor: p.actorDisplay, object_type: p.eventObjectType ?? null, object_id: p.eventObjectId ?? null };
    }
    if (now() >= end) return { step: step.id, status: 'waiting', event_type: want.event_type, next: 'The person has not finished. Call lab_observe again.' };
    await wait(pollMs);
  }
}
