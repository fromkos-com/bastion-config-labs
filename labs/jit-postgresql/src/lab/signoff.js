// Customer results evaluation: run the independent verifier over the
// export, then record the buyer's own decision on the results.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
//
// The decision is the person's, never the agent's: `labs signoff` records only
// what the named person stated, quoted verbatim, and refuses an accept that
// the verifier or the spot-check sheet does not support.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { requireThat, sha } from '../adapters/state.js';

export const VERIFIER = new URL('../../tools/verify.py', import.meta.url);
export const DECISIONS = ['accept', 'accept_with_exceptions', 'reject'];
const SPOT_RESULTS = ['match', 'mismatch', 'not_found', 'not_checked'];
const MIN_CHECKED = 8;

// Runs tools/verify.py on an export folder with fixed arguments (python3 -I, no shell).
export function runVerifier(exportDir, { seed, exec = execFileSync } = {}) {
  requireThat(fs.existsSync(path.join(exportDir, 'evidence', 'INDEX.json')), 'EXPORT_MISSING', 'No evidence export here. Run labs evidence (or labs down, which exports first) before labs verify.');
  requireThat(seed === undefined || (typeof seed === 'string' && seed.trim().length >= 4 && seed.length <= 200), 'INVALID_SEED', 'Use a seed of 4 to 200 characters that the buyer chose.');
  let out;
  try { out = exec('python3', ['-I', VERIFIER.pathname, exportDir, ...(seed ? ['--seed', seed] : [])], { encoding: 'utf8', timeout: 300000, maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }); }
  catch (e) { requireThat(e.status === 1 && e.stdout, 'VERIFIER_FAILED', 'The verifier could not run. Check that python3 3.12+ is installed.'); out = e.stdout; }
  const summary = JSON.parse(String(out).trim().split('\n').pop());
  return { ...summary, verify: path.join(exportDir, 'VERIFY.json'), spot_check: seed ? path.join(exportDir, 'SPOT-CHECK.md') : null, minimum_physical_yubikeys: 2 };
}

// Reads the buyer's marks from SPOT-CHECK.md: the last column of each row.
export function readSpotCheck(file) {
  if (!fs.existsSync(file)) return null;
  const rows = fs.readFileSync(file, 'utf8').split('\n').filter(l => /^\|\s*\d+\s*\|/.test(l)).map(l => {
    const cells = l.split('|').slice(1, -1).map(c => c.trim());
    return { seq: Number(cells[0]), result: cells.at(-1).toLowerCase().replace(/\s+/g, '_') };
  });
  const count = r => rows.filter(x => x.result === r).length;
  return { rows: rows.length, match: count('match'), mismatch: count('mismatch'), not_found: count('not_found'), not_checked: count('not_checked'),
    checked: rows.length - count('not_checked') - rows.filter(x => !SPOT_RESULTS.includes(x.result)).length,
    unmarked: rows.filter(x => !SPOT_RESULTS.includes(x.result)).map(x => x.seq), problems: rows.filter(x => x.result === 'mismatch' || x.result === 'not_found').map(x => x.seq) };
}

function sortKeys(v) { return Array.isArray(v) ? v.map(sortKeys) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sortKeys(v[k])])) : v; }
// Python's json.dumps(separators=(",", ":")) escapes non-ASCII; match it for the digest check.
const pyJson = v => JSON.stringify(sortKeys(v)).replace(/[\u0080-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
const verifyIntact = v => { const { sha256, ...body } = v; return createHash('sha256').update(pyJson(body)).digest('hex') === sha256; };

// Records the buyer's decision. `exceptions` maps a case or check name to the person's reason.
export function signoff(exportDir, { decision, by, statement, exceptions = {}, now = Date.now(), runId }) {
  requireThat(DECISIONS.includes(decision), 'INVALID_DECISION', `Decision must be one of: ${DECISIONS.join(', ')}.`);
  requireThat(typeof by === 'string' && by.trim().length > 0 && by.length <= 80, 'SIGNER_REQUIRED', 'Name the person who decided (--by).');
  requireThat(typeof statement === 'string' && statement.trim().length >= 3 && statement.length <= 4000, 'STATEMENT_REQUIRED', 'Pass the person\'s own words on stdin; the agent never decides.');
  const file = path.join(exportDir, 'SIGNOFF.json');
  requireThat(!fs.existsSync(file), 'SIGNOFF_EXISTS', 'This run already has a sign-off; it is not overwritten.');
  const verifyFile = path.join(exportDir, 'VERIFY.json');
  requireThat(fs.existsSync(verifyFile), 'VERIFY_REQUIRED', 'Run labs verify --seed <words the buyer chose> first.');
  const verify = JSON.parse(fs.readFileSync(verifyFile, 'utf8'));
  requireThat(verifyIntact(verify), 'VERIFY_CHANGED', 'VERIFY.json was edited after the verifier wrote it. Run labs verify again.');
  const report = JSON.parse(fs.readFileSync(path.join(exportDir, 'evidence', 'report.json'), 'utf8'));
  const spot = readSpotCheck(path.join(exportDir, 'SPOT-CHECK.md'));
  const excepted = Object.keys(exceptions);
  if (decision !== 'reject') {
    requireThat(spot && spot.rows >= MIN_CHECKED, 'SPOT_CHECK_REQUIRED', 'Run labs verify --seed <words> and complete SPOT-CHECK.md (at least eight records) before accepting.');
    requireThat(!spot.unmarked.length, 'SPOT_CHECK_INCOMPLETE', `Mark every SPOT-CHECK row match, mismatch, not_found or not_checked (unmarked: ${spot.unmarked.slice(0, 10).join(', ')}).`);
    requireThat(spot.checked >= MIN_CHECKED, 'SPOT_CHECK_TOO_FEW', `Check at least ${MIN_CHECKED} rows (checked: ${spot.checked}); not_checked rows do not count.`);
  }
  if (decision === 'accept') {
    requireThat(verify.result === 'pass', 'VERIFY_FAILED', `The verifier failed (${verify.failed.join(', ')}); accept with exceptions naming them, or reject.`);
    requireThat(!spot.problems.length, 'SPOT_CHECK_MISMATCH', 'Some spot-checked records did not match; accept with a spot_check exception, or reject.');
    requireThat(!excepted.length, 'EXCEPTIONS_NOT_ALLOWED', 'A plain accept has no exceptions; use accept_with_exceptions.');
  }
  if (decision === 'accept_with_exceptions') {
    requireThat(excepted.length > 0, 'EXCEPTIONS_REQUIRED', 'Name each exception and the person\'s reason (--exception <case or check>=<reason>).');
    const unexplained = [...verify.failed, ...(spot.problems.length ? ['spot_check'] : [])].filter(n => !excepted.includes(n));
    requireThat(!unexplained.length, 'EXCEPTIONS_INCOMPLETE', `Also name: ${unexplained.join(', ')}.`);
  }
  const required = Object.keys(report.cases ?? {});
  const evaluation = decision === 'reject' ? 'rejected'
    : report.evaluation === 'passed' && verify.result === 'pass' && !excepted.some(e => required.includes(e)) ? 'passed'
    : report.evaluation === 'passed' ? 'passed_with_exceptions' : report.evaluation;
  const body = { schema: 'labs-signoff/1', minimum_physical_yubikeys: 2, run_id: runId ?? report.run_id, release: report.release ?? null,
    decision, by: by.trim(), statement, exceptions, recorded_at: new Date(now).toISOString(),
    recorded_by: 'agent, from the person\'s own statement; the agent does not decide',
    report_evaluation: report.evaluation, evaluation_after_signoff: evaluation, optional_not_tested: report.optional_not_tested ?? [],
    report_sha256: sha(fs.readFileSync(path.join(exportDir, 'evidence', 'report.json'))), verify_sha256: verify.sha256, verify_result: verify.result,
    spot_check: spot ? { rows: spot.rows, checked: spot.checked, match: spot.match, mismatch: spot.mismatch, not_found: spot.not_found, not_checked: spot.not_checked, sheet_sha256: sha(fs.readFileSync(path.join(exportDir, 'SPOT-CHECK.md'))) } : null };
  const out = { ...body, sha256: sha(body) };
  fs.writeFileSync(file, JSON.stringify(out, null, 1) + '\n', { mode: 0o600, flag: 'wx' });
  return { decision, evaluation_after_signoff: evaluation, optional_not_tested: body.optional_not_tested, signoff: file, sha256: out.sha256, minimum_physical_yubikeys: 2 };
}
