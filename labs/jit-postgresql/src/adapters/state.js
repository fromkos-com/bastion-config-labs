import fs from 'node:fs';
import path from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { LabError, loadRun } from '../labs.js';
export const sha = value => createHash('sha256').update(typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value)).digest('hex');
export function requireThat(ok, code, message) { if (!ok) throw new LabError(code, message); }
export function redact(value) {
  return JSON.parse(JSON.stringify(value, (key, v) => /password|token|authorization|cookie|credential|secret|private.?key|share|envelope/i.test(key) ? '[REDACTED]' :
    typeof v === 'string' ? v.replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]').replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED]') : v));
}
export class ExecutionStore {
  constructor(stateRoot, runId) { this.root = stateRoot; this.run = loadRun(stateRoot, runId); this.dir = path.join(stateRoot, runId); }
  read() {
    const filename = path.join(this.dir, 'execution.json');
    if (!fs.existsSync(filename)) return { version: 1, run_id: this.run.run_id, revision: 0,
      config_digest: this.run.config_sha256, manifest_digest: this.run.manifest_sha256,
      operations: [], approvals: [], observations: [], resources: [], cases: {}, key_interactions: [], phase: 'configured', cleanup: { result: 'not_tested' } };
    const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const st = fs.fstatSync(fd); requireThat(st.isFile() && st.size < 8 * 1024 * 1024 && !(st.mode & 0o077), 'UNSAFE_EXECUTION_FILE', 'Execution state must be a private regular file.');
      const value = JSON.parse(fs.readFileSync(fd, 'utf8'));
      requireThat(value.run_id === this.run.run_id && value.config_digest === this.run.config_sha256 && value.manifest_digest === this.run.manifest_sha256,
        'EXECUTION_BINDING_CHANGED', 'Execution does not match its pinned run.');
      return value;
    } finally { fs.closeSync(fd); }
  }
  change(fn) {
    // The CLI and the MCP server run as separate processes: wait briefly for a
    // short critical section, and recover a lock whose owner process is gone.
    const filename = path.join(this.dir, '.execution-lock'); let fd;
    for (const deadline = Date.now() + 10000; ;) {
      try { fd = fs.openSync(filename, 'wx', 0o600); break; }
      catch {
        let owner; try { owner = Number(fs.readFileSync(filename, 'utf8')); } catch { owner = undefined; }
        if (owner > 0 && owner !== process.pid) { try { process.kill(owner, 0); } catch (e) { if (e.code === 'ESRCH') { try { fs.unlinkSync(filename); } catch { /* raced */ } continue; } } }
        if (Date.now() > deadline) throw new LabError('RUN_BUSY', 'Another process holds the run execution lock.');
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
    }
    try {
      fs.writeFileSync(fd, String(process.pid));
      const value = this.read(); fn(value); value.revision++; value.updated_at = new Date().toISOString();
      const tmp = path.join(this.dir, `.execution-${randomUUID()}`); const out = fs.openSync(tmp, 'wx', 0o600);
      try { fs.writeFileSync(out, JSON.stringify(value, null, 2)); fs.fsyncSync(out); } finally { fs.closeSync(out); }
      fs.renameSync(tmp, path.join(this.dir, 'execution.json'));
      return value;
    } finally { fs.closeSync(fd); fs.unlinkSync(filename); }
  }
  artifact(kind, data) {
    requireThat(/^[a-z0-9-]+$/.test(kind), 'INVALID_ARTIFACT_KIND', 'Artifact kind must be a fixed safe identifier.');
    const body = Buffer.isBuffer(data) ? data : Buffer.from(JSON.stringify(redact(data), null, 2));
    const hash = sha(body); const name = `${kind}-${hash}.json`;
    try { fs.writeFileSync(path.join(this.dir, name), body, { mode: 0o600, flag: 'wx' }); }
    catch(e) { if(e.code!=='EEXIST') throw e; const fd=fs.openSync(path.join(this.dir,name),fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
      try { requireThat(sha(fs.readFileSync(fd))===hash,'ARTIFACT_CHANGED','Existing artifact content changed.'); } finally {fs.closeSync(fd);} }
    return { path: name, sha256: hash, bytes: body.length };
  }
  approve(action, plan, { expires_at, reason, aws_arn }) {
    requireThat(['deployment_prepare', 'deployment', 'cleanup_bootstrap', 'cleanup', 'product_configuration', 'tests'].includes(action), 'INVALID_APPROVAL_ACTION', 'Approval action is not supported.');
    const end = Date.parse(expires_at);
    requireThat(Number.isFinite(end) && end > Date.now() && end <= Date.now() + 86400000 && reason?.length >= 10,
      'INVALID_APPROVAL', 'Approval needs a reason and an expiry within 24 hours.');
    requireThat(typeof aws_arn === 'string' && aws_arn.startsWith(`arn:aws:`) && aws_arn.includes(`:${this.run.config.aws.account_id}:`), 'APPROVAL_IDENTITY_MISMATCH', 'Approval must identify the intended AWS principal.');
    const approval = { id: randomUUID(), action, plan_digest: sha(plan), account: this.run.config.aws.account_id,
      region: this.run.config.aws.region, aws_arn, expires_at, reason, recorded_at: new Date().toISOString() };
    this.change(s => s.approvals.push(approval)); return approval;
  }
  requireApproval(action, plan, identity) {
    const found = this.read().approvals.find(a => a.action === action && a.plan_digest === sha(plan) && a.account === identity.Account &&
      a.aws_arn === identity.Arn && a.region === this.run.config.aws.region && Date.parse(a.expires_at) > Date.now());
    requireThat(found, 'APPROVAL_REQUIRED', 'A current approval for this exact action, principal and plan is required.'); return found;
  }
  async operation(kind, input, effect, observe) {
    const key = sha({ kind, input }); let op = this.read().operations.find(o => o.key === key);
    if (op?.state === 'completed') return op.result;
    if (op) {
      requireThat(observe, 'RECONCILIATION_REQUIRED', 'Interrupted operation must be observed before retrying.');
      const result = await observe(op);
      requireThat(result !== undefined, 'RECONCILIATION_REQUIRED', 'Operation outcome is ambiguous; no write was retried.');
      this.change(s => { const old = s.operations.find(o => o.key === key); old.state = 'completed'; old.result = redact(result); }); return result;
    }
    op = { key, kind, input_digest: sha(input), state: 'started', started_at: new Date().toISOString() };
    this.change(s => s.operations.push(op));
    const result = await effect(key);
    this.change(s => { const old = s.operations.find(o => o.key === key); old.state = 'completed'; old.result = redact(result); });
    return result;
  }
}
