// Person-only submits. Every console submit that is attributed to a
// named administrator, or forms one half of a two-person control, is done by
// that person in their own window. The agent and the CLI prepare and verify;
// they never press the submit.
//
// Enforcement has three parts:
//   1. a per-release control map (iac/lab1/controls/<release>.json) that lists
//      the few controls the agent may click; every other submit-like control,
//      including any the map does not know, is person_only;
//   2. BrowserAdapter.act refuses person_only clicks with PERSON_ONLY_CONTROL,
//      for the CLI and the MCP console tools alike, with no override;
//   3. an append-only agent action log and a person-only ledger, exported with
//      the evidence, so a reviewer can check that no agent pressed a person's
//      submit. Any agent submit on a person_only control invalidates the cases.
import fs from 'node:fs';
import path from 'node:path';
import { requireThat } from '../adapters/state.js';

const CONTROLS_DIR = new URL('../../iac/lab1/controls/', import.meta.url);
export const pinnedRelease = () => JSON.parse(fs.readFileSync(new URL('../../iac/lab1/release-profile.json', import.meta.url), 'utf8')).release;
export const ACTION_LOG = 'agent-actions.jsonl';

export function loadControlMap(release) {
  const file = release && /^[0-9]+\.[0-9]+\.[0-9]+$/.test(release) ? new URL(`${release}.json`, CONTROLS_DIR) : null;
  if (!file || !fs.existsSync(file)) {
    // No map for this release: nothing is agent_ok, so every submit-like control is refused.
    return { release: release ?? null, missing: true, submit_words: null, agent_ok: [], person_only: [] };
  }
  const map = JSON.parse(fs.readFileSync(file, 'utf8'));
  requireThat(map.release === release, 'CONTROL_MAP_MISMATCH', 'The control map does not name the release it was loaded for.');
  return map;
}

// Facts about one element, gathered in the page without reading its value.
export function elementFacts(n) {
  const tag = n.tagName.toLowerCase(), type = (n.getAttribute('type') || '').toLowerCase();
  const label = (n.getAttribute('aria-label') || n.value && (tag === 'input' && ['submit', 'button'].includes(type) ? n.value : '') || n.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 100);
  const inForm = !!(n.form || n.closest('form'));
  return { tag, id: n.id || undefined, testid: n.getAttribute('data-testid') || undefined, type: type || undefined, aria_role: n.getAttribute('role') || undefined, label,
    form_submit: (tag === 'button' && inForm && (!type || type === 'submit')) || (tag === 'input' && type === 'submit') };
}

const re = (s, flags = 'i') => new RegExp(s, flags);
function matches(rule, facts, ctx) {
  if (rule.role && rule.role !== ctx.role) return false;
  if (rule.id && rule.id !== facts.id) return false;
  if (rule.testid && rule.testid !== facts.testid) return false;
  if (rule.path && !re(rule.path).test(ctx.path ?? '')) return false;
  if (rule.label && !re(rule.label).test(facts.label ?? '')) return false;
  if (rule.page_has && !ctx.pageHas?.[rule.page_has]) return false;
  if (rule.submit && !ctx.submitLike) return false;
  return !!(rule.id || rule.testid || rule.label || rule.path || rule.page_has);
}

// The live highlight resolves a control by the same rule.
export const ruleMatches = matches;

export function submitLike(map, facts) {
  const words = map.submit_words ?? '^(approve|authori[sz]e|confirm|accept|issue|install|sign|revoke|request|open|create|submit|save|delete|register|grant)\\b';
  return !!facts.form_submit || re(words).test(facts.label ?? '');
}

// Classifies one click. Returns { class, what, rule }. class is one of
// agent_ok, key_prompt, navigation (allowed) or person_only (refused).
export function classify(map, facts, ctx) {
  const c = { ...ctx, submitLike: submitLike(map, facts) };
  const ok = (map.agent_ok ?? []).find(r => matches(r, facts, c));
  if (ok) return { class: ok.class ?? 'agent_ok', what: ok.what, rule: 'agent_ok' };
  const po = (map.person_only ?? []).find(r => matches(r, facts, c));
  if (po) return { class: 'person_only', what: po.what, rule: 'person_only' };
  if (c.submitLike) return { class: 'person_only', what: 'a submit the control map does not list (unknown submits are person-only)', rule: 'unknown_submit' };
  return { class: 'navigation', what: 'navigation', rule: 'default' };
}

// Append-only log of every console action the agent or CLI dispatched or was
// refused. Never values: selectors, element facts and the decision only.
export function logAction(store, entry) {
  const file = path.join(store.dir, ACTION_LOG);
  fs.appendFileSync(file, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', { mode: 0o600 });
}
export function readActions(store) {
  const file = path.join(store.dir, ACTION_LOG);
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
}

// Records that a step is waiting on a named person for a person-only submit.
// Idempotent per key, so re-running labs up does not duplicate entries.
export function expectPerson(store, { key, role, what, step }) {
  store.change(v => {
    v.lab ??= {};
    const ledger = v.lab.person_only ??= [];
    if (ledger.some(e => e.key === key)) return;
    ledger.push({ key, step, role, person: store.run.config.actors?.[role] ?? null, what, waiting_since: new Date().toISOString() });
  });
}

// The ledger as exported: each expected person-only submit, and whether the
// action log shows any agent submit on a person_only control in that role's
// window after the person was asked. The action log is the proof that the
// agent did not act; who did act is in Bastion's audit log.
export function personOnlyLedger(store) {
  const actions = readActions(store), entries = store.read().lab?.person_only ?? [];
  const agentSubmits = actions.filter(a => a.class === 'person_only' && a.decision === 'dispatched');
  return {
    minimum_physical_yubikeys: 2,
    rule: 'Person-only submits are done by the named person; the agent prepares and verifies.',
    refused_agent_attempts: actions.filter(a => a.decision === 'refused').length,
    agent_person_only_submits: agentSubmits.length,
    entries: entries.map(e => ({ ...e,
      agent_submitted: agentSubmits.some(a => a.role === e.role && a.at >= e.waiting_since),
      attribution: 'see_bastion_audit_log' })),
  };
}

export function personOnlyViolations(store) {
  return readActions(store).filter(a => a.class === 'person_only' && a.decision === 'dispatched');
}
