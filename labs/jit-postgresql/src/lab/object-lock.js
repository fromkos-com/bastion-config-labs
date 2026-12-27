// Optional Object Lock copy of the evidence export.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
//
// The buyer names an existing bucket of their own with Object Lock and
// versioning enabled (evaluation config `evidence.object_lock`). The lab never
// creates, changes or deletes that bucket, so it is outside the run inventory
// and teardown never touches it. Writing to it is its own approval scope,
// separate from deployment and cleanup. Default remains a local export only.
import fs from 'node:fs';
import path from 'node:path';
import { requireThat, sha } from '../adapters/state.js';
import { done, stopped } from './machine.js';
import * as approval from './approval.js';

const DAY = 86400000;
export const RECEIPT = 'OBJECT-LOCK-RECEIPT.json';
const exportDir = ctx => path.join(ctx.store.dir, 'export');

// Read-only check of the buyer bucket, shared with labs doctor.
export async function bucketReady(aws, bucket) {
  const owner = aws.config.account_id;
  let versioning, lock;
  try { versioning = await aws.call('s3api', 'get-bucket-versioning', { Bucket: bucket, ExpectedBucketOwner: owner }); } catch (e) { return { ok: false, reason: `bucket not readable in this account (${e.code ?? 'error'})` }; }
  try { lock = await aws.call('s3api', 'get-object-lock-configuration', { Bucket: bucket, ExpectedBucketOwner: owner }); } catch (e) { return { ok: false, reason: `Object Lock is not enabled (${e.code ?? 'error'})` }; }
  if (versioning.Status !== 'Enabled') return { ok: false, reason: 'versioning is not enabled' };
  if (lock.ObjectLockConfiguration?.ObjectLockEnabled !== 'Enabled') return { ok: false, reason: 'Object Lock is not enabled' };
  return { ok: true, default_retention: lock.ObjectLockConfiguration?.Rule?.DefaultRetention ?? null };
}

// Files the copy carries: everything INDEX.json lists plus the verifier, spot-check and sign-off outputs.
function exportFiles(dir) {
  const index = JSON.parse(fs.readFileSync(path.join(dir, 'evidence', 'INDEX.json'), 'utf8'));
  const names = [...index.files.map(f => f.path), 'evidence/INDEX.json', ...['VERIFY.json', 'SPOT-CHECK.md', 'SIGNOFF.json'].filter(f => fs.existsSync(path.join(dir, f)))];
  return names.map(p => { const body = fs.readFileSync(path.join(dir, p)); return { path: p, sha256: sha(body), bytes: body.length }; });
}

export async function lockedExport(ctx) {
  const cfg = ctx.store.run.config.evidence?.object_lock;
  requireThat(cfg, 'OBJECT_LOCK_NOT_CONFIGURED', 'Add evidence.object_lock { bucket, retention_days, mode } to the evaluation config and run labs doctor again.');
  const dir = exportDir(ctx), l = ctx.store.read().lab ?? {};
  requireThat(fs.existsSync(path.join(dir, 'evidence', 'INDEX.json')), 'EXPORT_MISSING', 'Export the evidence first (labs evidence).');
  requireThat(cfg.bucket !== l.control?.bucket, 'BUCKET_IN_RUN_INVENTORY', 'The Object Lock bucket must be the buyer\'s own, not the lab control bucket.');
  const ready = await bucketReady(ctx.aws, cfg.bucket);
  if (!ready.ok) return stopped('OBJECT_LOCK_BUCKET_NOT_READY', `Bucket ${cfg.bucket}: ${ready.reason}. The lab does not change the bucket.`);
  const runId = ctx.store.run.run_id, files = exportFiles(dir);
  // The scope is fixed by the export contents; retention counts from the export time, so a re-run keeps the same digest.
  const exportedAt = Date.parse(l.evidence_export?.at ?? new Date(ctx.clock.now()).toISOString());
  const retainUntil = new Date(exportedAt + cfg.retention_days * DAY).toISOString();
  const scope = { kind: 'object_lock_export', run_id: runId, minimum_physical_yubikeys: 2, account: ctx.aws.config.account_id, region: ctx.aws.config.region,
    bucket: cfg.bucket, prefix: `bastion-labs/${runId}/`, mode: cfg.mode, retain_until: retainUntil, files,
    warning: cfg.mode === 'COMPLIANCE' ? 'COMPLIANCE: nobody, including the account root user, can delete or shorten these objects before retain_until. Their storage is billed until then.'
      : 'GOVERNANCE: only a principal with s3:BypassGovernanceRetention can delete these objects before retain_until. Their storage is billed until then.',
    bucket_ownership: 'buyer-owned; outside the run inventory; never created, changed or deleted by the lab' };
  const receiptFile = path.join(dir, RECEIPT);
  if (fs.existsSync(receiptFile)) {
    const r = JSON.parse(fs.readFileSync(receiptFile, 'utf8'));
    if (r.scope_digest === approval.scopeDigest(scope)) return done({ receipt: receiptFile, objects: r.objects.length });
  }
  const wait = approval.require(ctx, 'object_lock', scope);
  if (wait) return wait;
  const objects = [];
  for (const f of files) {
    const key = `${scope.prefix}${f.path}`;
    const put = await ctx.aws.putLocked(cfg.bucket, key, fs.readFileSync(path.join(dir, f.path)), { mode: cfg.mode, retainUntil });
    objects.push({ key, version: put.version, sha256: f.sha256, bytes: f.bytes, mode: cfg.mode, retain_until: retainUntil });
  }
  const receipt = { schema: 'labs-object-lock-receipt/1', run_id: runId, minimum_physical_yubikeys: 2, bucket: cfg.bucket, account: scope.account,
    scope_digest: approval.scopeDigest(scope), written_at: new Date(ctx.clock.now()).toISOString(), objects };
  fs.writeFileSync(receiptFile, JSON.stringify(receipt, null, 1) + '\n', { mode: 0o600 });
  return done({ receipt: receiptFile, objects: objects.length, retain_until: retainUntil, mode: cfg.mode });
}

// Re-reads each locked object and its retention and compares with the receipt.
export async function verifyLocked(ctx) {
  const file = path.join(exportDir(ctx), RECEIPT);
  requireThat(fs.existsSync(file), 'RECEIPT_MISSING', 'No Object Lock receipt for this run.');
  const r = JSON.parse(fs.readFileSync(file, 'utf8')), problems = [];
  for (const o of r.objects) {
    const got = await ctx.aws.getObject(r.bucket, o.key, o.version);
    if (!got || sha(got.body) !== o.sha256) { problems.push(`${o.key}: content differs or missing`); continue; }
    const ret = await ctx.aws.call('s3api', 'get-object-retention', { Bucket: r.bucket, Key: o.key, VersionId: o.version, ExpectedBucketOwner: ctx.aws.config.account_id });
    if (ret.Retention?.Mode !== o.mode || Date.parse(ret.Retention?.RetainUntilDate) < Date.parse(o.retain_until)) problems.push(`${o.key}: retention differs`);
  }
  return { result: problems.length ? 'fail' : 'pass', objects: r.objects.length, problems, minimum_physical_yubikeys: 2 };
}
