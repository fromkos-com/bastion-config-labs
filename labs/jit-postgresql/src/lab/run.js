// Run selection for `labs up / status / down`. One active run pointer per state root.
import fs from 'node:fs';
import path from 'node:path';
import { initRun, loadRun, validateConfig, LabError } from '../labs.js';
import { ExecutionStore, requireThat } from '../adapters/state.js';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function pointer(stateRoot) { return path.join(stateRoot, 'active.json'); }

export function activeRunId(stateRoot) {
  const filename = pointer(stateRoot);
  if (!fs.existsSync(filename)) return undefined;
  const st = fs.lstatSync(filename);
  requireThat(st.isFile() && !st.isSymbolicLink() && !(st.mode & 0o077), 'UNSAFE_ACTIVE_POINTER', 'Active run pointer must be a private regular file.');
  const value = JSON.parse(fs.readFileSync(filename, 'utf8'));
  requireThat(uuid.test(value.run_id ?? ''), 'INVALID_ACTIVE_POINTER', 'Active run pointer is invalid.');
  return value.run_id;
}

export function setActiveRun(stateRoot, runId) {
  const tmp = `${pointer(stateRoot)}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ run_id: runId }) + '\n', { mode: 0o600, flag: 'wx' });
  fs.renameSync(tmp, pointer(stateRoot));
}

export const runClosed = view => Boolean(view.lab?.closed_at || view.machine?.down?.steps?.receipt?.state === 'done');

export function clearActiveRun(stateRoot, runId) {
  if (activeRunId(stateRoot) === runId) fs.unlinkSync(pointer(stateRoot));
}

// The CLI identity comes only from the standard AWS credential chain. Flags
// select a profile/region and assert the account; they carry no credentials.
export function configFromInputs({ config, account, region, profile }) {
  requireThat(config, 'CONFIG_REQUIRED', 'Provide --config with the evaluation actors (no credentials). --account, --region and --profile only confirm it.');
  const value = structuredClone(config);
  for (const [flag, key, given] of [['--account', 'account_id', account], ['--region', 'region', region], ['--profile', 'profile', profile]]) {
    if (given !== undefined) requireThat(value.aws?.[key] === given, 'CONFIG_FLAG_MISMATCH', `${flag} differs from the evaluation config.`);
  }
  validateConfig(value);
  return value;
}

export function openRun(stateRoot, { runId, config, lab } = {}) {
  if (lab !== undefined) requireThat(String(lab).toLowerCase() === 'lab-001', 'UNKNOWN_LAB', 'Only lab-001 is available.');
  let id = runId ?? activeRunId(stateRoot);
  // A pointer left on a run that labs down already restored is cleared.
  if (id && !runId && runClosed(new ExecutionStore(stateRoot, id).read())) { clearActiveRun(stateRoot, id); id = undefined; }
  if (id) {
    const run = loadRun(stateRoot, id);
    if (config) requireThat(JSON.stringify(run.config) === JSON.stringify(config), 'ACTIVE_RUN_CONFIG_DIFFERS',
      'An active run exists with a different config. Finish it with labs down first.');
    return new ExecutionStore(stateRoot, id);
  }
  if (!config) throw new LabError('NO_ACTIVE_RUN', 'No active run. Start one with labs up lab-001 --config <file>.');
  const run = initRun(stateRoot, config);
  setActiveRun(stateRoot, run.run_id);
  return new ExecutionStore(stateRoot, run.run_id);
}
