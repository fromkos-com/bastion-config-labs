// Expected product results per Bastion release. Values are pinned
// from observations on an identified Marketplace release and cited by audit
// sequence number. A release without its own file has no expectations: the
// affected cases record not_tested with a blocker, never another release's codes.
import fs from 'node:fs';
import { requireThat } from '../adapters/state.js';
import { pinnedRelease } from './person-only.js';

const DIR = new URL('../../labs/lab-001-jit-setup/expectations/', import.meta.url);
export const DENY_CODES = ['STAR_NOT_ALLOWED', 'STATEMENT_CLASS', 'COLUMN', 'FUNCTION', 'CATALOG', 'MULTI_STATEMENT'];

export function loadExpectations(release) {
  if (!release || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(release)) return null;
  const file = new URL(`${release}.json`, DIR);
  if (!fs.existsSync(file)) return null;
  const e = JSON.parse(fs.readFileSync(file, 'utf8'));
  requireThat(e.release === release, 'EXPECTATIONS_MISMATCH', 'The expectations file does not name the release it was loaded for.');
  requireThat(Number.isInteger(e.window?.min_minutes) && e.session_not_active?.code && e.sql_denied?.code, 'INVALID_EXPECTATIONS', 'Expectations need a window, a not-active code and a SQL-denied code.');
  for (const k of ['update', 'restricted', 'side_effect']) requireThat(DENY_CODES.includes(e.jit04?.[k]?.deny_code), 'INVALID_EXPECTATIONS', `JIT-04 ${k} needs a known deny code.`);
  for (const b of e.battery ?? []) requireThat(b.expect === 'allow' ? !b.deny_code : DENY_CODES.includes(b.deny_code), 'INVALID_EXPECTATIONS', 'Every battery statement needs allow or a known deny code.');
  return e;
}

// The release this run evaluates: the approved deployment release, else the pinned one.
export const runRelease = store => store.read().lab?.run_scope?.deployment?.release ?? pinnedRelease();

// The lab's upper bound for a JIT window, from the manifest.
export const labWindowMaxMinutes = () => JSON.parse(fs.readFileSync(new URL('../../labs/lab-001-jit-setup/manifest.json', import.meta.url), 'utf8')).execution.proposed_window_minutes;
