// `labs guide`: the single entry point for the buyer's agent.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
//
// Returns the buyer-facing LAB.md and the curated scenario, checked against the
// digests pinned in the lab manifest, and the step to do now. The scenario is
// a human-facing script layered on the labs up/down state machine: every step
// names the runner step it waits on, person steps highlight a control from the
// release's person-only control map, and expected results are machine-checkable.
import fs from 'node:fs';
import path from 'node:path';
import { requireThat, sha, ExecutionStore } from '../adapters/state.js';
import { manifest, validate } from '../labs.js';
import { UP_STEP_NAMES, DOWN_STEP_NAMES } from './flows.js';
import { loadControlMap, pinnedRelease } from './person-only.js';
import { loadExpectations } from './expectations.js';
import { readDoctor } from './doctor.js';
import { readSpotCheck } from './signoff.js';
import { activeRunId } from './run.js';
import { VALUES } from './prepare.js';

export const TWO_KEYS = 'Every lab requires at least two physical YubiKeys compatible with Bastion.';
export const LABS = { 'lab-001': new URL('../../labs/lab-001-jit-setup/', import.meta.url) };
// Fixed commands a script step may name, and the MCP tools an ai step may use.
export const SCRIPT_COMMANDS = ['doctor', 'up', 'approve', 'evidence', 'verify', 'signoff', 'down', 'status', 'fill-secret'];
export const CLI_STEPS = ['doctor', 'evidence', 'verify', 'signoff'];
export const MCP_TOOLS = ['lab_status', 'lab_up', 'lab_doctor', 'lab_down', 'lab_approval_show', 'lab_approve', 'lab_report', 'lab_guide', 'console_controls',
  'installation_status', 'console_action', 'console_fill_secret', 'fixture_select', 'jit_assert', 'jit_open_assert', 'jit_correlate', 'logs_collect',
  'lab_prepare', 'lab_observe', 'console_watch', 'console_raise', 'console_highlight', 'console_highlight_clear'];

export const labId = lab => String(lab ?? 'lab-001').toLowerCase();
const labDir = lab => { const d = LABS[labId(lab)]; requireThat(d, 'UNKNOWN_LAB', 'Only lab-001 is available.'); return d; };
const read = (dir, name) => fs.readFileSync(new URL(name, dir));

// Schema plus the checks a schema cannot express. Returns the scenario or throws.
export function checkScenario(scenario) {
  validate('scenario', scenario);
  const ids = new Set(), map = loadControlMap(scenario.release);
  const controls = new Map([...(map.agent_ok ?? []).map(r => [r.name, r.class ?? 'agent_ok']), ...(map.person_only ?? []).map(r => [r.name, 'person_only'])]);
  requireThat(scenario.release === pinnedRelease(), 'SCENARIO_RELEASE', `The scenario is for ${scenario.release}; the pinned release is ${pinnedRelease()}.`);
  requireThat(loadExpectations(scenario.release), 'SCENARIO_RELEASE', 'The scenario release has no pinned expectations.');
  for (const s of scenario.steps) {
    const bad = msg => requireThat(false, 'INVALID_SCENARIO', `${s.id}: ${msg}`);
    if (ids.has(s.id)) bad('duplicate id'); ids.add(s.id);
    const steps = { up: UP_STEP_NAMES, down: DOWN_STEP_NAMES, cli: CLI_STEPS }[s.flow];
    if (!steps.includes(s.runner_step)) bad(`runner step ${s.flow}/${s.runner_step} does not exist`);
    if (s.kind === 'script' && !SCRIPT_COMMANDS.includes(s.command.split(' ')[1])) bad(`command ${s.command} is not a labs command`);
    for (const t of s.tools ?? []) if (!MCP_TOOLS.includes(t)) bad(`unknown MCP tool ${t}`);
    if (s.highlight) {
      const cls = controls.get(s.highlight.control);
      if (!cls) bad(`control ${s.highlight.control} is not in the ${scenario.release} control map`);
      if (['human', 'human_key'].includes(s.kind) && !['person_only', 'key_prompt'].includes(cls)) bad('a person step highlights a person-only control or a key prompt');
      if (['script', 'ai'].includes(s.kind)) bad('only person steps highlight a control');
    }
    if (['human', 'human_key'].includes(s.kind) && s.tools?.length) bad('person steps list no agent tools');
    if (s.prepare) {
      if (!['human', 'human_key'].includes(s.kind)) bad('only person steps have a form to prepare');
      if (!s.prepare.forms && !s.prepare.ready) bad('prepare names the form to fill or the button to wait for');
      const texts = [...(s.prepare.go ?? []), ...(s.prepare.forms ?? []).flat().map(f => f.value ?? '')];
      for (const t of texts) for (const [, name] of t.matchAll(/\{([a-z_]+)\}/g)) if (!VALUES.includes(name)) bad(`unknown value {${name}}`);
    }
  }
  return scenario;
}

// LAB.md and scenario.json, compared with the digests pinned in the manifest.
export function loadGuide(lab = 'lab-001') {
  const dir = labDir(lab), m = manifest(), lmd = read(dir, 'LAB.md'), sc = read(dir, 'scenario.json');
  const actual = { lab_md_sha256: sha(lmd), scenario_sha256: sha(sc) };
  const pinned = m.guide ?? {};
  const mismatch = Object.keys(actual).filter(k => pinned[k] !== actual[k]);
  requireThat(!mismatch.length, 'GUIDE_DIGEST_MISMATCH', `${mismatch.map(k => k.replace('_sha256', '').replace('_', '.')).join(' and ')} differ from the digests pinned in the lab manifest. Do not follow an edited copy.`);
  const scenario = checkScenario(JSON.parse(sc.toString()));
  return { dir, lab_md: lmd.toString(), scenario, digests: actual };
}

// Which steps are finished, from the run's own records (read-only).
function finished(step, { store, stateRoot }) {
  if (!store) return false;
  const v = store.read(), exp = path.join(store.dir, 'export');
  if (step.flow !== 'cli') return v.machine?.[step.flow]?.steps?.[step.runner_step]?.state === 'done';
  if (step.runner_step === 'doctor') { const d = readDoctor(stateRoot, store.run.config_sha256); return d?.result === 'pass' && Date.parse(d.expires_at) > Date.now(); }
  if (step.runner_step === 'evidence') return fs.existsSync(path.join(exp, 'evidence', 'INDEX.json'));
  if (step.runner_step === 'verify' && step.kind === 'human') { const s = readSpotCheck(path.join(exp, 'SPOT-CHECK.md')); return !!s && s.rows > 0 && !s.unmarked.length; }
  if (step.runner_step === 'verify') return fs.existsSync(path.join(exp, 'VERIFY.json'));
  if (step.runner_step === 'signoff') return fs.existsSync(path.join(exp, 'SIGNOFF.json'));
  return false;
}

export function guide({ lab = 'lab-001', stateRoot, runId } = {}) {
  lab = labId(lab);
  const g = loadGuide(lab);
  const id = runId ?? (stateRoot && fs.existsSync(stateRoot) ? activeRunId(stateRoot) : undefined);
  const store = id ? new ExecutionStore(stateRoot, id) : undefined;
  const steps = g.scenario.steps, done = steps.map(s => finished(s, { store, stateRoot }));
  const i = done.indexOf(false);
  const current = i < 0 ? null : steps[i];
  // Steps that wait on the same runner step are shown together; do them in order.
  const now = current ? steps.slice(i).filter((s, k, a) => a.slice(0, k + 1).every(x => x.flow === current.flow && x.runner_step === current.runner_step)) : [];
  return {
    lab, minimum_physical_yubikeys: 2, requirement: TWO_KEYS,
    lab_md: { path: path.relative(process.cwd(), new URL('LAB.md', g.dir).pathname), sha256: g.digests.lab_md_sha256, verified: true },
    scenario: { path: path.relative(process.cwd(), new URL('scenario.json', g.dir).pathname), sha256: g.digests.scenario_sha256, version: g.scenario.version, steps: steps.length, verified: true },
    release: g.scenario.release, run_id: id ?? null, completed: done.filter(Boolean).length,
    current: current ? { ...current, index: i + 1 } : null, now: now.map(s => s.id),
    instructions: 'Read LAB.md in full and follow it. Do the current step, then run labs guide again.',
    next: current ? null : 'All steps are complete.',
  };
}
