// Per-run replacement admin password in the buyer's OS secret store
//. Never printed, logged, committed or passed on
// a command line: values travel only over the helper's stdin/stdout.
import { spawn } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { requireThat } from '../adapters/state.js';

// No quotes, backslashes or whitespace, so values are safe inside the macOS
// `security -i` command line read from stdin.
const LOWER = 'abcdefghijkmnopqrstuvwxyz', UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ', DIGIT = '23456789', SYMBOL = '-_.+=@%#';
const ALPHABET = LOWER + UPPER + DIGIT + SYMBOL;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const ACTOR_ROLES = ['DOMAIN_ADMIN', 'SECURITY_ADMIN', 'KEY_ADMIN', 'DBA_DIAGNOSTICS'];
export const ACTOR_ACCOUNTS = ACTOR_ROLES.flatMap(r => [`${r}-initial`, r]);
const ACCOUNT = new RegExp(`^(admin|${ACTOR_ACCOUNTS.join('|')})$`);

export function generatePassword(length = 40) {
  requireThat(Number.isInteger(length) && length >= 32 && length <= 128, 'PASSWORD_LENGTH_INVALID', 'Generated passwords are 32 to 128 characters.');
  for (;;) {
    const value = Array.from({ length }, () => ALPHABET[randomInt(ALPHABET.length)]).join('');
    if ([LOWER, UPPER, DIGIT, SYMBOL].every(set => [...value].some(c => set.includes(c)))) return value;
  }
}

// Runs a helper with stdin; resolves {code, stdout}. Diagnostics are dropped.
export function runHelper(file, args, input = '') {
  return new Promise(resolve => {
    let stdout = '';
    let child;
    try { child = spawn(file, args, { stdio: ['pipe', 'pipe', 'ignore'], env: { PATH: process.env.PATH, HOME: process.env.HOME, DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS ?? '' } }); }
    catch { resolve({ code: -1, stdout: '' }); return; }
    child.stdout.on('data', c => { stdout += c; if (stdout.length > 65536) child.kill(); });
    child.once('error', () => resolve({ code: -1, stdout: '' }));
    child.once('close', code => resolve({ code, stdout }));
    child.stdin.end(input);
  });
}

const fail = (code, message) => Object.assign(new Error(message), { code });

export class OsSecretStore {
  constructor({ platform = process.platform, run = runHelper } = {}) {
    requireThat(['darwin', 'linux'].includes(platform), 'SECRET_STORE_UNAVAILABLE', 'Use macOS Keychain or a Linux Secret Service; no fallback file or environment variable is offered.');
    this.platform = platform; this.run = run;
  }
  // `account` is `admin` for the owner's replacement password, or <ROLE> / <ROLE>-initial for evaluation actors.
  service(runId, account = 'admin') {
    requireThat(uuid.test(runId ?? ''), 'INVALID_RUN_ID', 'Secret names need the run UUID.');
    requireThat(ACCOUNT.test(account), 'INVALID_SECRET_ACCOUNT', 'Unknown lab secret.');
    return `bastion-labs/${runId}/${account}`;
  }
  async put(runId, value, account = 'admin') {
    requireThat(typeof value === 'string' && /^[A-Za-z0-9\-_.+=@%#]{32,128}$/.test(value), 'SECRET_VALUE_INVALID', 'Only generated lab passwords are stored.');
    const service = this.service(runId, account);
    const r = this.platform === 'darwin'
      ? await this.run('/usr/bin/security', ['-i'], `add-generic-password -U -a ${account} -s ${service} -l ${service} -w ${value}\n`)
      : await this.run('secret-tool', ['store', `--label=${service}`, 'service', 'bastion-labs', 'run', runId, 'role', account], value);
    if (r.code !== 0) throw fail('SECRET_STORE_WRITE_FAILED', 'The OS secret store refused the write; unlock it and retry.');
    requireThat(await this.get(runId, account) === value, 'SECRET_STORE_READBACK_FAILED', 'Stored secret could not be read back.');
  }
  async get(runId, account = 'admin') {
    const service = this.service(runId, account);
    const r = this.platform === 'darwin'
      ? await this.run('/usr/bin/security', ['find-generic-password', '-a', account, '-s', service, '-w'])
      : await this.run('secret-tool', ['lookup', 'service', 'bastion-labs', 'run', runId, 'role', account]);
    if (r.code !== 0) return undefined;
    const value = r.stdout.replace(/\n$/, '');
    return value.length ? value : undefined;
  }
  async delete(runId, account = 'admin') {
    const service = this.service(runId, account);
    const existed = (await this.get(runId, account)) !== undefined;
    const r = this.platform === 'darwin'
      ? await this.run('/usr/bin/security', ['delete-generic-password', '-a', account, '-s', service])
      : await this.run('secret-tool', ['clear', 'service', 'bastion-labs', 'run', runId, 'role', account]);
    requireThat(await this.get(runId, account) === undefined, 'SECRET_STORE_DELETE_FAILED', 'Replacement password is still present in the OS secret store.');
    return existed && r.code === 0 ? 'deleted' : 'absent';
  }
  // Creates the per-run password once; later calls return the stored value.
  async ensure(runId, account = 'admin') {
    const existing = await this.get(runId, account);
    if (existing) return existing;
    const value = generatePassword();
    await this.put(runId, value, account);
    return value;
  }
}
