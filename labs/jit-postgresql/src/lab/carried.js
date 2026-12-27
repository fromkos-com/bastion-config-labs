// A release with no expectations or control map of its own borrows the pinned
// release's, and says so: the run approval lists what is carried, every case
// artifact and the evidence export name the release it came from, and the live
// run confirms or fails each carried value. A release with its own files never
// borrows.
import fs from 'node:fs';
import { loadExpectations } from './expectations.js';
import { loadControlMap, pinnedRelease } from './person-only.js';

const exists = (dir, release) => fs.existsSync(new URL(`${release}.json`, new URL(dir, import.meta.url)));

// Recorded in the run scope at plan time; null for a part the release has itself.
export function carriedSources(release) {
  const from = pinnedRelease();
  if (release === from) return null;
  return {
    expectations: exists('../../labs/lab-001-jit-setup/expectations/', release) ? null : from,
    control_map: exists('../../iac/lab1/controls/', release) ? null : from,
  };
}

const note = from => ({ release: from, reviewed_diff: false, confirm_in: 'this run: each carried value is confirmed or failed live' });
const carried = (lab, part) => lab?.run_scope?.deployment?.carried?.[part] ?? null;

export function runExpectations(lab, release) {
  const own = loadExpectations(release);
  if (own) return own;
  const from = carried(lab, 'expectations');
  const base = from && loadExpectations(from);
  return base ? { ...base, release, carried_from: note(from) } : null;
}

export function runControlMap(lab, release) {
  const own = loadControlMap(release);
  if (!own.missing) return own;
  const from = carried(lab, 'control_map');
  const base = from && loadControlMap(from);
  return base && !base.missing ? { ...base, release, carried_from: note(from) } : own;
}
