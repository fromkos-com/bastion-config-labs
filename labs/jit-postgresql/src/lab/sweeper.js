// Sweeper packaging, verification and the only supported way to change an
// armed sweeper: `rearm`.
import fs from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { zipSync } from 'fflate';
import { requireThat, sha } from '../adapters/state.js';
import { SWEEPER_TEMPLATE_FILE, releaseProfile, WORKER_TIMEOUT_SECONDS } from '../sweeper/templates.js';
import { Lease } from './lease.js';
import { bucketPrefix } from './pg.js';

export const workerSource = fs.readFileSync(new URL('../sweeper/worker.py', import.meta.url));
export const sweeperTemplateBody = fs.readFileSync(SWEEPER_TEMPLATE_FILE, 'utf8');
export const sweeperStackName = runId => `labs-${runId}-sweeper`;
export const workloadStackName = runId => `labs-${runId}-workload`;
export const runPrefix = runId => `labs-${runId.slice(0, 8)}`;

export function workerZip() {
  return Buffer.from(zipSync({ 'worker.py': [new Uint8Array(workerSource), { mtime: new Date('2020-01-01T00:00:00Z') }] }, { level: 6 }));
}
export const lambdaCodeSha = bytes => createHash('sha256').update(bytes).digest('base64');

export function buildManifest({ runId, account, region, bucket, hostedZoneId, workloadRoleArn, expiresAt, deadline, protectedDns = [], link = {} }) {
  requireThat(Date.parse(deadline) > Date.parse(expiresAt), 'DEADLINE_BEFORE_TTL', 'Cleanup deadline must follow the TTL.');
  return { version: 2, run_id: runId, account, region, bucket, prefix: `labs/${runId}/`, workload_stack_name: workloadStackName(runId),
    workload_role_arn: workloadRoleArn, hosted_zone_id: hostedZoneId, retained: releaseProfile.retained, protected_dns: protectedDns,
    // The account link and the PostgreSQL stacks Bastion builds through it (null until the buyer approves the link).
    domain: link.domain ?? null, link_stack_name: link.stack_name ?? null, link_role_arn: link.stack_role_arn ?? null, pg_service_role_arn: link.service_role_arn ?? null,
    from_ms: Date.parse(expiresAt) - 48 * 3600 * 1000,
    expires_at: expiresAt, cleanup_deadline: deadline, minimum_physical_yubikeys: 2 };
}

// Content-addressed, versioned upload. Re-running finds the same object.
export async function publish(aws, bucket, runId, kind, bytes, ext) {
  const digest = sha(bytes), key = `labs/${runId}/${kind}-${digest}.${ext}`;
  try { const r = await aws.putObject(bucket, key, bytes, { ifNoneMatch: '*', contentType: ext === 'zip' ? 'application/zip' : 'application/json' }); return { key, version: r.version, sha256: digest }; }
  catch (e) {
    if (!['PreconditionFailed', 'ConditionalRequestConflict', '412'].includes(e.code)) throw e;
    const existing = await aws.getObject(bucket, key);
    requireThat(existing && sha(existing.body) === digest, 'CONTROL_OBJECT_CHANGED', 'Existing control object differs from the expected bytes.');
    return { key, version: existing.version, sha256: digest };
  }
}

// The template names the workload's backup bucket after the last part of its stack id, so the
// name is known as soon as the change set exists, before anything is created.
export const walBucket = stackId => `bastion-wal-${stackId ? stackId.split('/').pop() : 'none'}`;

export function sweeperParameters({ runId, bucket, code, manifest, hostedZoneId, sweeperCfnRoleArn, domain, workloadStackId }) {
  return { RunId: runId, RunPrefix: runPrefix(runId), ControlBucket: bucket, CodeKey: code.key, CodeVersion: code.version,
    ManifestKey: manifest.key, ManifestVersion: manifest.version, HostedZoneId: hostedZoneId, SweeperCfnRoleArn: sweeperCfnRoleArn,
    WalBucket: walBucket(workloadStackId), BastionDomain: domain ?? 'none', PgBucketPrefix: domain ? bucketPrefix(domain) : 'bastion-pg-none-' };
}
const asList = p => Object.entries(p).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue: String(ParameterValue) }));
const asMap = list => Object.fromEntries((list ?? []).map(p => [p.ParameterKey, p.ParameterValue]));

export async function describe(aws, stackName) {
  try { return (await aws.call('cloudformation', 'describe-stacks', { StackName: stackName })).Stacks?.[0]; }
  catch (e) { if (e.code === 'ValidationError') return undefined; throw e; }
}

// Independent checks before any paid launch: stack, code hash, manifest
// version, schedule state and a real probe through the deployed worker.
export async function verifySweeper(aws, { runId, bucket, code, manifest, parameters }) {
  const stack = await describe(aws, sweeperStackName(runId));
  requireThat(stack && ['CREATE_COMPLETE', 'UPDATE_COMPLETE', 'UPDATE_ROLLBACK_COMPLETE'].includes(stack.StackStatus), 'SWEEPER_NOT_READY', 'Sweeper stack is not in a completed state.');
  const params = asMap(stack.Parameters);
  // Every parameter, not only the versions: the cleanup's rights come from them too.
  requireThat(Object.entries(parameters).every(([k, v]) => params[k] === String(v)) && params.CodeVersion === code.version && params.ManifestVersion === manifest.version, 'SWEEPER_PARAMETERS_CHANGED', 'Sweeper parameters differ from the approved code or manifest.');
  const fn = await aws.call('lambda', 'get-function-configuration', { FunctionName: sweeperStackName(runId) });
  requireThat(fn.CodeSha256 === lambdaCodeSha(workerZip()) && fn.Timeout === WORKER_TIMEOUT_SECONDS && fn.Environment?.Variables?.MANIFEST_VERSION === manifest.version,
    'SWEEPER_CODE_CHANGED', 'Deployed worker code or manifest pointer differs from this build.');
  const schedule = await aws.call('scheduler', 'get-schedule', { Name: sweeperStackName(runId) });
  requireThat(schedule.State === 'ENABLED' && schedule.ScheduleExpression === 'rate(5 minutes)' && schedule.Target?.Arn === fn.FunctionArn, 'SWEEPER_SCHEDULE_CHANGED', 'Schedule state, rate or target differs.');
  const nonce = randomBytes(16).toString('hex');
  const proof = await aws.invoke(sweeperStackName(runId), { mode: 'probe', nonce });
  const stored = await aws.getObject(bucket, `labs/${runId}/probes/${nonce}.json`);
  requireThat(proof.nonce === nonce && stored && JSON.parse(stored.body).nonce === nonce && proof.manifest_version === manifest.version,
    'SWEEPER_PROBE_FAILED', 'The deployed worker did not write the expected probe receipt.');
  return { verified: true, stack_id: stack.StackId, code_sha256: fn.CodeSha256, manifest_version: manifest.version, schedule: schedule.State, probe: nonce };
}

async function update(aws, runId, parameters, { roleArn, pollMs, maxMs, renew }) {
  const name = sweeperStackName(runId);
  try { await aws.call('cloudformation', 'update-stack', { StackName: name, UsePreviousTemplate: true, Parameters: asList(parameters), RoleARN: roleArn, Capabilities: ['CAPABILITY_NAMED_IAM'] }); }
  catch (e) { if (e.code !== 'ValidationError') throw e; } // nothing to change, or an update still running; the caller compares every parameter
  const start = Date.now();
  for (;;) {
    const s = await describe(aws, name);
    if (s.StackStatus === 'UPDATE_COMPLETE' || s.StackStatus === 'CREATE_COMPLETE') return { ok: true, stack: s };
    if (['UPDATE_ROLLBACK_COMPLETE', 'UPDATE_ROLLBACK_FAILED', 'UPDATE_FAILED'].includes(s.StackStatus)) return { ok: false, stack: s };
    requireThat(Date.now() - start < maxMs, 'SWEEPER_UPDATE_TIMEOUT', 'Sweeper update did not finish in time.');
    await renew(); // the lease is shorter than a slow update
    await sleep(pollMs);
  }
}

// Takes the lease, updates and probes. The schedule stays on throughout: a run that stops here at any
// point leaves a sweeper that deletes at its time, with the previous settings or with the new ones.
// The lease keeps a scheduled run from deleting while its settings change; a failed update is rolled
// back by CloudFormation to the previous settings, which are probed again.
export async function rearm(aws, { runId, bucket, roleArn, previous, next, pollMs = 10000, maxMs = 1800000, lease = new Lease(aws, bucket, runId) }) {
  for (let waited = 0; ; waited += pollMs) {
    if (await lease.acquire('rearm')) break;
    requireThat(waited < maxMs, 'LEASE_WAIT_TIMEOUT', 'An in-flight sweeper run held the lease past the wait bound.');
    await sleep(Math.min(pollMs, Math.max(1000, (await lease.waitSeconds()) * 1000)));
  }
  try {
    const changed = await update(aws, runId, next.parameters, { roleArn, pollMs, maxMs, renew: () => lease.acquire('rearm') });
    const target = changed.ok ? next : previous;
    const proof = await verifySweeper(aws, { runId, bucket, ...target });
    return { applied: changed.ok, active: changed.ok ? 'next' : 'previous', proof };
  } finally { await lease.release(); }
}

export { asList, asMap, releaseProfile };
