import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import Ajv2020 from 'ajv/dist/2020.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const uuidPattern = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const ajv = new Ajv2020({ allErrors: true, strict: true });
for (const name of ['config', 'lab', 'run', 'roster', 'scenario']) {
  ajv.addSchema(JSON.parse(fs.readFileSync(path.join(root, `schemas/${name}.schema.json`), 'utf8')));
}
export class LabError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
export const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function ensure(condition, code, message) {
  if (!condition) throw new LabError(code, message);
}
export function validate(kind, value) {
  const check = ajv.getSchema(`urn:bastion-labs:${kind}:0.1.0`);
  ensure(check && check(value), 'INVALID_' + kind.toUpperCase(),
    `Invalid ${kind}: ${(check?.errors ?? []).map(e => `${e.instancePath || '/'} ${e.message}`).join('; ')}`);
  return value;
}
export function manifest() {
  return validate('lab', JSON.parse(fs.readFileSync(path.join(root, 'labs/lab-001-jit-setup/manifest.json'), 'utf8')));
}
export function validateConfig(value) {
  validate('config', value);
  const a = value.actors;
  ensure(a.DOMAIN_ADMIN !== a.SECURITY_ADMIN && a.DOMAIN_ADMIN !== a.KEY_ADMIN &&
    a.SECURITY_ADMIN !== a.KEY_ADMIN && a.DBA_DIAGNOSTICS !== a.DOMAIN_ADMIN &&
    a.DBA_DIAGNOSTICS !== a.SECURITY_ADMIN, 'ROLE_CONFLICT',
    'DA, SA and KA tiers must be separate; a DBA cannot be the DA or SA.');
  return value;
}
export function catalogue() {
  const m = manifest();
  return [{ id: m.id, name: m.name, version: m.version, executable: m.executable,
    minimum_physical_yubikeys: m.requirements.hardware_security_keys.minimum_count,
    subscription_policy: m.deployment.subscription_policy, subscription_cancellation: m.cleanup.subscription_cancellation,
    entrypoint: 'labs guide lab-001', guide: { instructions: 'labs/lab-001-jit-setup/LAB.md', scenario: 'labs/lab-001-jit-setup/scenario.json', command: 'labs guide lab-001', mcp_tool: 'lab_guide' },
    readme_prompt: 'Start LAB-001 and guide me through a Bastion Config JIT session. I have at least two physical YubiKeys compatible with Bastion.', iac: ['iac/lab1/control.json', 'iac/lab1/sweeper.json', 'released Marketplace template'],
    cleanup: 'labs down (DeleteStack, full restore) with per-run sweeper TTL backstop', cleanup_serialization: 's3_conditional_write_lease',
    automation: m.automation, implemented_commands: ['guide', 'doctor', 'up', 'status', 'approve', 'fill-secret', 'evidence', 'verify', 'signoff', 'down', 'catalog', 'validate'] }];
}
function safeDirectory(directory, create = false) {
  if (create) fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(directory);
  ensure(stat.isDirectory() && !stat.isSymbolicLink(), 'UNSAFE_STATE_PATH', 'Run state must use a real directory.');
  ensure((stat.mode & 0o077) === 0, 'UNSAFE_STATE_PERMISSIONS', 'Run state directory must be private (mode 0700).');
}
function runDirectory(stateRoot, runId) {
  ensure(uuidPattern.test(runId ?? ''), 'INVALID_RUN_ID', 'Run ID must be the UUID returned by init.');
  safeDirectory(stateRoot);
  const directory = path.join(stateRoot, runId);
  safeDirectory(directory);
  return directory;
}
function readState(directory) {
  const filename = path.join(directory, 'run.json');
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    ensure(stat.isFile() && stat.size <= 1024 * 1024 && (stat.mode & 0o077) === 0,
      'UNSAFE_STATE_FILE', 'Run record must be a private regular file below 1 MiB.');
    return validate('run', JSON.parse(fs.readFileSync(fd, 'utf8')));
  } finally { fs.closeSync(fd); }
}
export const allCases = (m = manifest()) => [...m.execution.required_cases, ...m.execution.optional_cases].sort();
// The overall result from the case results. An optional case that was not tested does not hold back
// `passed`, but it is always listed; one that ran and failed fails the evaluation like any other.
export function evaluate(cases, optional = manifest().execution.optional_cases) {
  const ids = Object.keys(cases), result = id => cases[id];
  const evaluation = ids.some(id => result(id) === 'invalid') ? 'invalid' : ids.some(id => result(id) === 'failed') ? 'failed'
    : ids.length && ids.every(id => result(id) === 'passed' || (optional.includes(id) && result(id) === 'not_tested')) ? 'passed' : 'not_tested';
  return { evaluation, optional_cases: optional, optional_not_tested: ids.filter(id => optional.includes(id) && result(id) === 'not_tested') };
}
export function loadRun(stateRoot, runId, m = manifest()) {
  const value = readState(runDirectory(stateRoot, runId));
  ensure(value.run_id === runId, 'RUN_ID_MISMATCH', 'Run record does not match its directory.');
  validateConfig(value.config);
  ensure(digest(value.config) === value.config_sha256, 'CONFIG_CHANGED', 'Stored configuration changed; start a new run.');
  ensure(value.manifest_sha256 === digest(m), 'MANIFEST_CHANGED', 'Lab definition changed; existing run cannot resume.');
  ensure(value.cases.map(c => c.id).join(',') === allCases(m).join(','),
    'CASE_MISMATCH', 'Run cases do not match the pinned lab.');
  return value;
}
function writeState(directory, run) {
  validate('run', run);
  const temporary = path.join(directory, `.run-${randomUUID()}.tmp`);
  let fd;
  try {
    fd = fs.openSync(temporary, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify(run, null, 2) + '\n');
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = undefined;
    fs.renameSync(temporary, path.join(directory, 'run.json'));
    const dirfd = fs.openSync(directory, 'r');
    try { fs.fsyncSync(dirfd); } finally { fs.closeSync(dirfd); }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
  }
}
export function initRun(stateRoot, config, m = manifest()) {
  validate('lab', m); validateConfig(config);
  safeDirectory(stateRoot, true);
  const runId = randomUUID();
  const directory = path.join(stateRoot, runId);
  fs.mkdirSync(directory, { mode: 0o700 });
  const stamp = new Date().toISOString();
  const run = { schema_version: '0.1.0', run_id: runId, revision: 0, lab_id: m.id,
    manifest_sha256: digest(m), config_sha256: digest(config), config,
    phase: 'created', created_at: stamp, updated_at: stamp, preflight: [],
    key_interactions: [], resources: [],
    cases: allCases(m).map(id => ({ id, result: 'not_tested', evidence: [] })),
    cleanup: { result: 'not_tested', resources: [] } };
  writeState(directory, run);
  return run;
}
