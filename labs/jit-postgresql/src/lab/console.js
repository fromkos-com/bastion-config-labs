// Console driving: the CLI presses only the controls the lab's control map
// allows. On a page it does not know it returns `waiting: agent`, and the agent
// goes on with the MCP console tools.
//
// One visible Chrome per actor runs detached on a local DevTools port, so the
// CLI and the MCP console tools drive the same signed-in window. Secrets are
// only ever filled by the CLI, from just-in-time reads or the OS secret store.
import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { requireThat } from '../adapters/state.js';
import { BrowserAdapter, installationStep } from '../adapters/browser.js';
import { MemorySecrets, readBootstrap } from '../adapters/bootstrap.js';
import { done, pending, stopped, waitingHuman, waitingAgent } from './machine.js';
import * as approval from './approval.js';
import { ACTOR_ROLES } from './secrets.js';
import { expectPerson } from './person-only.js';

export const OWNER = 'INSTALLATION_OWNER';
const state = ctx => ctx.store.read().lab ?? {};
const save = (ctx, fn) => ctx.store.change(v => { const l = approval.lab(v); l.console ??= { fields: {}, blockers: {} }; l.console.fields ??= {}; l.console.blockers ??= {}; fn(l.console, l); });

// Non-secret field selectors the agent observed with console_controls.
export const FIELD_NAMES = ['admin_sign_in.username', 'admin_sign_in.password', 'password_rotation.current', 'password_rotation.new', 'password_rotation.confirm'];
export function validField(name, selector) {
  requireThat(FIELD_NAMES.includes(name), 'UNKNOWN_FIELD', `Field must be one of: ${FIELD_NAMES.join(', ')}.`);
  requireThat(/^#[A-Za-z][A-Za-z0-9_-]{0,80}$|^\[data-testid="[A-Za-z0-9_-]{1,80}"\]$|^input\[(name|autocomplete|aria-label)="[A-Za-z0-9 _.-]{1,80}"\]$/.test(selector), 'INVALID_FIELD_SELECTOR', 'Use #id, [data-testid="x"], input[name="x"], input[autocomplete="x"] or input[aria-label="x"]; prefer a stable name over a generated #field-N id.');
  return selector;
}

// Where the lab's own runner cannot go on alone and its agent helps.
export const BLOCKERS = {
  SETUP_TOKEN_SUBMIT_CONTROL_UNKNOWN: 'The runner did not find the button of the setup-token form.',
  ADMIN_SIGN_IN_FIELDS_UNKNOWN: 'The runner did not find the sign-in fields.',
  PASSWORD_ROTATION_FIELDS_UNKNOWN: 'The runner did not find the fields of the new password.',
  DOMAIN_ACTIVATION_CONTROLS_UNKNOWN: 'The agent fills the domain activation form with the owner.',
  ADMIN_KEY_REGISTRATION_CONTROLS_UNKNOWN: 'The agent guides the registration of an administrator\'s key.',
  CONSOLE_STAGE_UNRECOGNISED: 'The console shows a page this lab does not know.',
  SETUP_NOT_OBSERVED: 'The console was signed in before the runner saw the domain activation and the restart unlock.',
  SETUP_TOKEN_EXPIRED: 'The setup token could not be read in time.',
};
function blocker(ctx, code, stage) {
  save(ctx, c => { c.blockers[code] ??= { code, stage, description: BLOCKERS[code], first_seen: new Date(ctx.clock.now()).toISOString() }; });
}
// `code` names what the runner lacks; null is a hand-off by design, with nothing missing.
function handToAgent(ctx, code, stage, instruction) {
  if (code) blocker(ctx, code, stage);
  return waitingAgent(stage, instruction, { ...(code ? { blocker: code } : {}), tools: ['console_controls', 'console_action', 'installation_status'] });
}

// ---- long-lived visible browsers ------------------------------------------
export function chromePath(platform = process.platform) {
  if (process.env.LABS_CHROME) return process.env.LABS_CHROME;
  return platform === 'darwin' ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' : 'google-chrome';
}
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };

// Starts (once) a detached Chrome for one actor with a private profile in the
// run directory and returns its DevTools endpoint on 127.0.0.1.
export async function host(store, role, origin, { spawner = spawn, timeoutMs = 20000 } = {}) {
  // Never open a real browser from the test runner.
  requireThat(spawner !== spawn || !process.env.NODE_TEST_CONTEXT, 'REAL_BROWSER_IN_TEST', 'Tests must inject a console; no real browser is started under node --test.');
  const dir = path.join(fs.realpathSync(store.dir), 'browser', role);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  requireThat(!fs.lstatSync(dir).isSymbolicLink(), 'UNSAFE_BROWSER_PROFILE', 'Browser profile cannot be a symlink.');
  const known = store.read().lab?.console?.hosts?.[role];
  const portFile = path.join(dir, 'DevToolsActivePort');
  if (known && alive(known.pid) && fs.existsSync(portFile)) return `http://127.0.0.1:${fs.readFileSync(portFile, 'utf8').split('\n')[0]}`;
  if (fs.existsSync(portFile)) fs.unlinkSync(portFile);
  const child = spawner(chromePath(), [`--user-data-dir=${dir}`, '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', '--no-first-run',
    '--no-default-browser-check', '--disable-sync', '--password-store=basic', origin], { detached: true, stdio: 'ignore' });
  child.unref?.();
  for (const start = Date.now(); !fs.existsSync(portFile); await sleep(100)) requireThat(Date.now() - start < timeoutMs, 'BROWSER_START_FAILED', 'Chrome did not open its local DevTools port.');
  store.change(v => { const l = approval.lab(v); l.console ??= {}; l.console.hosts ??= {}; l.console.hosts[role] = { pid: child.pid, started_at: new Date().toISOString() }; });
  return `http://127.0.0.1:${fs.readFileSync(portFile, 'utf8').split('\n')[0]}`;
}

// Closes the actors' long-lived Chrome windows at teardown. A recorded
// pid is signalled only while its command line still names this run's profile
// for that role, so a reused pid or the person's own Chrome is never touched.
const commandOf = pid => execFileSync('ps', ['-p', String(pid), '-o', 'command='], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
export async function closeHosts(store, { kill = (pid, sig) => process.kill(pid, sig), command = commandOf, timeoutMs = 15000 } = {}) {
  const hosts = store.read().lab?.console?.hosts ?? {}, dir = fs.realpathSync(store.dir), result = {};
  const running = pid => { try { kill(pid, 0); return true; } catch { return false; } };
  for (const [role, h] of Object.entries(hosts)) {
    if (h.closed_at) { result[role] = 'closed'; continue; }
    let cmd = ''; try { cmd = command(h.pid); } catch { /* not running */ }
    if (!running(h.pid)) result[role] = 'not_running';
    else if (!cmd.includes(`--user-data-dir=${path.join(dir, 'browser', role)}`)) result[role] = 'pid_reused_left_alone';
    else {
      kill(h.pid, 'SIGTERM');
      for (const start = Date.now(); running(h.pid); await sleep(200))
        requireThat(Date.now() - start < timeoutMs, 'BROWSER_CLOSE_FAILED', `The ${role} Chrome window did not close.`);
      result[role] = 'closed';
    }
    store.change(v => { approval.lab(v).console.hosts[role].closed_at = new Date().toISOString(); });
  }
  return result;
}

// Brings one role's window to the front for its person. Each role is its own
// Chrome instance, so Chrome's Window menu cannot switch between them. Only a pid
// whose command line names this run's profile for that role is raised.
export function raiseHost(store, role, { command = commandOf, exec = execFileSync, platform = process.platform } = {}) {
  const h = store.read().lab?.console?.hosts?.[role];
  requireThat(h && !h.closed_at, 'WINDOW_NOT_OPEN', `The ${role} window is not open.`);
  let cmd = ''; try { cmd = command(h.pid); } catch { /* gone */ }
  requireThat(cmd.includes(`--user-data-dir=${path.join(fs.realpathSync(store.dir), 'browser', role)}`), 'WINDOW_NOT_OPEN', `The ${role} window is not running.`);
  if (platform === 'darwin') exec('osascript', ['-e', `tell application "System Events" to set frontmost of (first process whose unix id is ${Number(h.pid)}) to true`], { stdio: 'ignore', timeout: 5000 });
  return { role, raised: platform === 'darwin', pid: h.pid };
}

// A Playwright "launcher" that attaches to the actor's long-lived Chrome
// instead of starting one, so closing a CLI or MCP process keeps the window.
export function hostLauncher(store, origin, connect = endpoint => chromium.connectOverCDP(endpoint)) {
  return { async launchPersistentContext(dir) {
    const role = path.basename(dir);
    const browser = await connect(await host(store, role, origin));
    const context = browser.contexts()[0];
    const close = context.close.bind(context);
    context.close = async () => { await browser.close(); }; // disconnect only
    context._labsClose = close;
    return context;
  } };
}

export function openConsole(ctx) {
  const origin = state(ctx).workload?.console_origin;
  requireThat(origin, 'WORKLOAD_NOT_BOUND', 'The workload console origin is not bound yet.');
  ctx.vault ??= new MemorySecrets();
  return ctx.console ?? (ctx.console = new BrowserAdapter(ctx.store, origin + '/', ctx.launcher ?? hostLauncher(ctx.store, origin), ctx.vault));
}

// ---- evaluation actors' passwords ------------------------
// The agent finds the password inputs with the console tools; the CLI fills a
// generated per-actor password from the OS secret store by memory reference.
// `ROLE:initial` is set when the admin is created and replaced at first
// sign-in by `ROLE:password`. Values never reach the agent, argv, logs or state.
export const SECRET_SELECTOR = /^#[A-Za-z][A-Za-z0-9_-]{0,80}$|^\[data-testid="[A-Za-z0-9_-]{1,80}"\]$|^input\[(name|autocomplete|aria-label)="[A-Za-z0-9 _.-]{1,80}"\](:visible)?$/;
export async function fillActorSecret(ctx, { into, secret, selector }) {
  const [role, kind] = String(secret ?? '').split(':');
  requireThat(ACTOR_ROLES.includes(role) && ['initial', 'password'].includes(kind), 'INVALID_ACTOR_SECRET', `Use <ROLE>:initial or <ROLE>:password with ROLE one of ${ACTOR_ROLES.join(', ')}.`);
  requireThat([OWNER, ...ACTOR_ROLES].includes(into), 'UNKNOWN_ACTOR', 'Fill into a configured lab role window.');
  requireThat(SECRET_SELECTOR.test(selector ?? ''), 'INVALID_FIELD_SELECTOR', 'Use #id, [data-testid="x"], input[name="x"], input[autocomplete="x"] or input[aria-label="x"]; prefer a stable name over a generated #field-N id.');
  const l = state(ctx);
  requireThat(approval.approved(ctx, 'run', l.run_scope), 'APPROVAL_REQUIRED', 'Product configuration needs the current run approval.');
  const browser = openConsole(ctx);
  requireThat(await browser.inputType(into, selector) === 'password', 'NOT_A_PASSWORD_INPUT', 'Actor passwords are filled only into a single password input.');
  const account = kind === 'initial' ? `${role}-initial` : role;
  const ref = ctx.vault.put(into, await ctx.secrets.ensure(ctx.store.run.run_id, account), ctx.clock.now() + 60000);
  await browser.act(into, 'fill_secret', selector, ref);
  save(ctx, c => { c.actor_secrets ??= {}; c.actor_secrets[`${role}:${kind}`] = { last_filled_into: into, at: new Date(ctx.clock.now()).toISOString() }; });
  return { into, secret: `${role}:${kind}`, result: 'secret_filled', minimum_physical_yubikeys: 2 };
}

// ---- just-in-time secret reads ----------------------------------------------
async function readSecrets(ctx, mode) {
  const l = state(ctx);
  requireThat(approval.approved(ctx, 'run', l.run_scope), 'APPROVAL_REQUIRED', 'Product configuration needs the current run approval.');
  const scope = { run_id: ctx.store.run.run_id, stack_id: l.workload.stack_id, instance_id: l.workload.instance_id, expires_at: l.cleanup_scope.deadline, ...(mode ? { mode } : {}) };
  const verify = async (_store, aws, s) => {
    const id = await aws.identity();
    requireThat(id.Arn === l.run_scope.deployment.principal && s.instance_id === l.workload.instance_id && s.stack_id === l.workload.stack_id, 'BOOTSTRAP_TARGET_DENIED', 'Only the approved workload instance may be read.');
  };
  return (ctx.readBootstrap ?? readBootstrap)(ctx.store, ctx.aws, scope, ctx.vault, { ownerPassword: await ctx.secrets.ensure(ctx.store.run.run_id), verify });
}
async function fillSecret(ctx, browser, selector, ref) { return browser.act(OWNER, 'fill_secret', selector, ref); }
async function keychainRef(ctx) { return ctx.vault.put(OWNER, await ctx.secrets.ensure(ctx.store.run.run_id), ctx.clock.now() + 60000); }
const PRE_SIGN_IN = new Set(['installation_choice', 'setup_token', 'enroll', 'verify', 'unlock', 'admin_sign_in', 'password_rotation', 'domain_activation']);
// What the agent passed, else the control the release's map records from an observed run.
const field = (ctx, name) => state(ctx).console?.fields?.[name] ?? ctx.console?.controlMap?.fields?.[name];

async function signIn(ctx, browser, { initial }) {
  const u = field(ctx, 'admin_sign_in.username'), p = field(ctx, 'admin_sign_in.password');
  if (!u || !p) return handToAgent(ctx, 'ADMIN_SIGN_IN_FIELDS_UNKNOWN', 'admin_sign_in',
    'Find the admin username and password inputs with console_controls (INSTALLATION_OWNER), then run labs up --field admin_sign_in.username=<css> --field admin_sign_in.password=<css>. Do not type the password yourself.');
  await browser.act(OWNER, 'fill', u, 'admin');
  const ref = initial ? (await readSecrets(ctx, 'password_only')).current_password_ref : await keychainRef(ctx);
  await fillSecret(ctx, browser, p, ref);
  await browser.act(OWNER, 'click', '#login-submit');
  return undefined;
}

// Drives one owner stage. Returns an outcome to stop on, or undefined to look again.
async function ownerStage(ctx, browser, st) {
  const c = state(ctx).console ?? {};
  switch (st.stage) {
    case 'installation_choice': await browser.act(OWNER, 'click', '[data-testid="mode-new"]'); return undefined;
    case 'setup_token': {
      if (c.token_filled_at && ctx.clock.now() - Date.parse(c.token_filled_at) < 5 * 60000)
        return handToAgent(ctx, 'SETUP_TOKEN_SUBMIT_CONTROL_UNKNOWN', 'setup_token_submit', 'The setup token is filled. Submit the form with console_action (INSTALLATION_OWNER), then run labs up.');
      let refs;
      try { refs = await readSecrets(ctx); }
      catch (e) {
        if (e.code !== 'BOOTSTRAP_CHANNEL_FAILED') throw e;
        blocker(ctx, 'SETUP_TOKEN_EXPIRED', 'setup_token');
        return stopped('SETUP_TOKEN_UNAVAILABLE', 'The setup token could not be read (expired or unavailable). Run labs down and start a new run.');
      }
      await fillSecret(ctx, browser, '#setup-token', refs.setup_ref);
      save(ctx, x => { x.token_filled_at = new Date(ctx.clock.now()).toISOString(); });
      if (field(ctx, 'setup_token.submit')) await browser.act(OWNER, 'click', field(ctx, 'setup_token.submit'));
      return undefined;
    }
    case 'enroll': case 'verify': case 'unlock': {
      const what = st.stage === 'unlock' ? 'touch a YubiKey to unlock Bastion' : `${st.stage === 'enroll' ? 'register' : 'verify'} YubiKey ${st.key_number}: touch it`;
      if (st.status === 'loading') return pending('console', { stage: st.stage });
      if (st.status === 'ready_to_open_prompt') await browser.act(OWNER, 'click', st.selector);
      expectPerson(ctx.store, { key: `owner_key:${st.stage}:${st.key_number ?? 'any'}`, step: 'console', role: OWNER, what: `${what} (physical touch)` });
      return waitingHuman(OWNER, `${what} and enter its PIN only in the lab browser prompt`, { stage: st.stage, key_number: st.key_number ?? null });
    }
    case 'admin_sign_in': return signIn(ctx, browser, { initial: !c.rotated });
    case 'password_rotation': {
      const f = ['current', 'new', 'confirm'].map(n => field(ctx, `password_rotation.${n}`));
      if (f.some(x => !x)) return handToAgent(ctx, 'PASSWORD_ROTATION_FIELDS_UNKNOWN', 'password_rotation',
        'Find the current/new/confirm password inputs with console_controls, then run labs up --field password_rotation.current=<css> --field password_rotation.new=<css> --field password_rotation.confirm=<css>.');
      const refs = await readSecrets(ctx, 'password_only');
      await fillSecret(ctx, browser, f[0], refs.current_password_ref);
      await fillSecret(ctx, browser, f[1], refs.new_password_ref);
      await fillSecret(ctx, browser, f[2], refs.confirm_password_ref);
      await browser.act(OWNER, 'click', '#reset-pwd-submit');
      save(ctx, x => { x.rotated = true; });
      return undefined;
    }
    case 'domain_activation':
      return handToAgent(ctx, 'DOMAIN_ACTIVATION_CONTROLS_UNKNOWN', 'domain_activation',
        'Fill the domain activation form with console_action (INSTALLATION_OWNER) and submit #domain-config-update. Bastion restarts sealed; then run labs up to unlock and sign in.');
    case 'signed_in':
      // Right after rotation the console briefly shows a signed-in page before the activation form loads.
      if ((ctx.signedInPolls = (ctx.signedInPolls ?? 0) + 1) < (ctx.signedInSettlePolls ?? 8)) return undefined;
      return handToAgent(ctx, 'SETUP_NOT_OBSERVED', 'setup_evidence',
        'The console is signed in, but the runner has not seen the domain activation form or the unlock after it. Inspect the INSTALLATION_OWNER window with console_controls: if it shows the activation form, run labs up again; never mark setup done by hand.');
    case 'admin_sign_in_key_registration':
      return handToAgent(ctx, 'ADMIN_KEY_REGISTRATION_CONTROLS_UNKNOWN', 'admin_key_registration', 'Complete admin key registration with the console tools; the owner touches their key when prompted.');
    default:
      // The first page shows no control until the console has loaded.
      if ((ctx.unknownPolls = (ctx.unknownPolls ?? 0) + 1) < (ctx.unknownSettlePolls ?? 8)) return undefined;
      return handToAgent(ctx, 'CONSOLE_STAGE_UNRECOGNISED', 'inspect_console', 'Inspect the console with console_controls and installation_status, act with console_action, then run labs up.');
  }
}

async function drive(ctx, finished, limit = 12) {
  const browser = openConsole(ctx);
  let previous;
  for (let i = 0; i < limit; i++) {
    let st = installationStep(await browser.controls(OWNER));
    // A form we submitted that did not move on (wrong credentials, changed UI) stops instead of retrying.
    // Sign-in and rotation take seconds server-side, so wait for the stage to change before deciding.
    if (previous && previous === st.stage && ['admin_sign_in', 'password_rotation', 'installation_choice'].includes(st.stage)) {
      for (let w = 0; w < (ctx.consoleSettlePolls ?? 15) && st.stage === previous; w++) {
        await sleep(ctx.consolePollMs ?? 1000);
        st = installationStep(await browser.controls(OWNER));
      }
      if (st.stage === previous) return stopped('CONSOLE_STAGE_DID_NOT_ADVANCE', `The console stayed on ${st.stage} after the CLI submitted it.`);
    }
    previous = st.stage;
    const fin = finished(st);
    if (fin) return fin;
    const out = await ownerStage(ctx, browser, st);
    if (out) return out;
    await sleep(ctx.consolePollMs ?? 1000);
  }
  return pending('console');
}

// Stages the runner saw, so setup is marked done only on evidence:
// a signed-in page alone proves neither the second owner key, the domain activation nor the unlock.
function noteStage(ctx, st) {
  const key = st.stage === 'enroll' || st.stage === 'verify' ? `${st.stage}:${st.key_number}` : st.stage;
  if (!['enroll:1', 'enroll:2', 'verify:1', 'verify:2', 'unlock', 'domain_activation'].includes(key)) return;
  const c = state(ctx).console ?? {};
  if (c.seen?.[key] && (key !== 'unlock' || !c.rotated || c.seen.unlock_after_rotation)) return;
  save(ctx, x => { x.seen ??= {}; x.seen[key] ??= new Date(ctx.clock.now()).toISOString();
    if (key === 'domain_activation') x.activation_seen = true;
    if (key === 'unlock' && x.rotated) x.seen.unlock_after_rotation ??= new Date(ctx.clock.now()).toISOString(); });
}
// Owner keys: the runner's own observation of the second key, or the owner's
// statement recorded with labs up --owner-keys <n> (the runner may miss a
// quick prompt).
export function ownerKeyCount(c = {}) {
  const seen = c.seen ?? {};
  const observed = seen['enroll:2'] || seen['verify:2'] ? 2 : seen['enroll:1'] || seen['verify:1'] ? 1 : 0;
  return Math.max(observed, c.owner_keys?.keys ?? 0);
}
const setupFinished = (ctx, st) => {
  noteStage(ctx, st);
  const c = state(ctx).console ?? {};
  if (st.stage === 'domain_activation' || !c.rotated) return undefined;
  if (!c.activation_seen && !c.seen?.unlock_after_rotation) return undefined;
  if (ownerKeyCount(c) < 2) return waitingHuman(OWNER, 'say how many YubiKeys you registered during setup (at least two are required); the agent records it with labs up --owner-keys <n>', {
    stage: 'owner_keys', observed_keys: ownerKeyCount(c), tools: [] });
  return done({ claimed: true, rotated: true, activation: c.activation_seen ? 'submitted' : 'observed_restart_unlock', owner_keys: ownerKeyCount(c),
    owner_keys_source: c.owner_keys ? c.owner_keys.source : 'runner_observed' });
};

export const consoleSteps = {
  // Claim, key ceremony, first sign-in and password rotation, up to the
  // domain-activation restart. Done only when the runner saw the activation
  // form (or the unlock after it) and two owner keys are on record.
  setup: { name: 'setup', act: ctx => drive(ctx, st => setupFinished(ctx, st)) },
  // After the restart: unlock with keys and sign in with the stored password.
  unlocked: { name: 'unlocked', act: ctx => drive(ctx, st => {
    noteStage(ctx, st);
    if (PRE_SIGN_IN.has(st.stage)) return undefined;
    const c = state(ctx).console ?? {};
    return done({ unlocked: true, signed_in: true, unlock: c.seen?.unlock_after_rotation ? 'runner_observed' : 'implied_by_sign_in_after_restart' });
  }) },
  // Customer domain and actors are created with the console tools; the agent
  // binds the observed domain UUID with labs up --domain <uuid>.
  domain: { name: 'domain', act: async ctx => {
    const d = state(ctx).domain_uuid;
    if (!d) return handToAgent(ctx, null, 'customer_domain',
      'Prepare the evaluation domain and the DA, SA, KA and DBA identity forms with lab_prepare; the named administrator presses each create in their own window (person-only, refused for the agent) and each actor enrolls with their own key. Then run labs up --domain <uuid>.');
    const r = await openConsole(ctx).api('DOMAIN_ADMIN', 'GET', `/domains/${d}/jit/sessions`);
    if (r.status !== 200) return stopped('DOMAIN_NOT_VERIFIED', 'The bound domain did not answer for the domain administrator.', { status: r.status });
    return done({ domain: d });
  } },
  // JIT cases run through the MCP case tools (jit_assert, jit_open_assert),
  // which record evidence in this run. The agent runs labs up --cases-done
  // when it has run every case it can; the rest stay not_tested.
  cases: { name: 'cases', act: async ctx => {
    if (!state(ctx).cases_done) return handToAgent(ctx, null, 'cases',
      'Run console_watch first, then JIT-01 to JIT-07 with jit_assert / jit_open_assert and JIT-08 with jit_correlate. The DBA requests and opens, the Domain Admin approves and the Security Admin revokes in their own windows with their own keys (person-only); the agent only checks results. Then run labs up --cases-done. JIT-09 is the agent-exit cleanup trial.');
    const cases = ctx.store.read().cases ?? {};
    return done({ recorded: Object.keys(cases).length });
  } },
};

// Records non-secret inputs from `labs up --field/--domain/--cases-done`.
export function applyAgentInputs(store, { fields = [], domain, casesDone = false, ownerKeys } = {}) {
  const parsed = fields.map(f => { const i = f.indexOf('='); requireThat(i > 0, 'INVALID_FIELD', 'Use --field <name>=<selector>.'); return [f.slice(0, i), validField(f.slice(0, i), f.slice(i + 1))]; });
  if (domain !== undefined) requireThat(/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(domain), 'INVALID_DOMAIN', 'Use the domain UUID shown in the console.');
  if (ownerKeys !== undefined) requireThat(Number.isInteger(Number(ownerKeys)) && Number(ownerKeys) >= 1 && Number(ownerKeys) <= 10, 'INVALID_OWNER_KEYS', 'Use the number of YubiKeys the installation owner says they registered.');
  if (!parsed.length && domain === undefined && !casesDone && ownerKeys === undefined) return;
  store.change(v => { const l = approval.lab(v); l.console ??= { fields: {}, blockers: {} }; l.console.fields ??= {};
    for (const [k, sel] of parsed) l.console.fields[k] = sel;
    if (domain !== undefined) l.domain_uuid = domain;
    if (casesDone) l.cases_done = true;
    if (ownerKeys !== undefined) l.console.owner_keys = { role: OWNER, keys: Number(ownerKeys), source: 'person_statement_recorded_by_agent', recorded_at: new Date().toISOString() }; });
}
