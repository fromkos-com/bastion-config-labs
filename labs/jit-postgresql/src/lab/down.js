// `labs down`: agent-driven teardown (primary path) plus full restore
//. Every step observes, acts only on
// inventoried IDs, then verifies. The sweeper runs the same order at TTL.
import fs from 'node:fs';
import path from 'node:path';
import { sha, requireThat } from '../adapters/state.js';
import { done, pending, stopped } from './machine.js';
import { Lease } from './lease.js';
import { describe, sweeperStackName, workloadStackName, runPrefix, releaseProfile } from './sweeper.js';
import { snapshot, diff } from './baseline.js';
import * as approval from './approval.js';
import { pgStacks, pgStackResources, retainedByPg } from './pg.js';
import { clearActiveRun } from './run.js';
import { ACTOR_ACCOUNTS } from './secrets.js';
import { closeHosts } from './console.js';

const state = ctx => ctx.store.read().lab ?? {};
const save = (ctx, fn) => ctx.store.change(v => fn(approval.lab(v)));
const owner = ctx => `agent:${ctx.store.run.run_id}`;
const lease = ctx => new Lease(ctx.aws, state(ctx).control.bucket, ctx.store.run.run_id, { owner: owner(ctx), now: () => Math.floor(ctx.clock.now() / 1000) });
const gone = s => !s || s.StackStatus === 'DELETE_COMPLETE';

// Cleanup authority is bounded but renewable: after the deadline
// the agent presents a cleanup-only renewal for the same inventory.
function authority(ctx) {
  const l = state(ctx);
  requireThat(l.cleanup_scope, 'NO_CLEANUP_SCOPE', 'This run has no approved cleanup scope.');
  if (Date.parse(l.cleanup_scope.deadline) > ctx.clock.now()) return undefined;
  const renewal = { kind: 'cleanup_renewal', run_id: ctx.store.run.run_id, account: l.cleanup_scope.account, region: l.cleanup_scope.region,
    inventory_digest: l.inventory?.digest ?? null, renews: approval.scopeDigest(l.cleanup_scope), deadline: new Date(ctx.clock.now() + 6 * 3600000).toISOString(),
    expires_at: new Date(ctx.clock.now() + 6 * 3600000).toISOString() };
  const wait = approval.require(ctx, 'cleanup_renewal', l.renewal ?? renewal);
  if (wait) { if (!l.renewal) save(ctx, x => { x.renewal = renewal; }); return wait; }
  save(ctx, x => { x.cleanup_scope = { ...x.cleanup_scope, deadline: x.renewal.deadline }; delete x.renewal; });
  return undefined;
}

// ---- inventory (mirror of worker.inventory) ---------------------------------
async function workloadStack(ctx) {
  const l = state(ctx), s = await describe(ctx.aws, l.workload?.stack_id ?? workloadStackName(ctx.store.run.run_id));
  if (!s) return undefined;
  const tags = Object.fromEntries((s.Tags ?? []).map(t => [t.Key, t.Value]));
  requireThat(s.StackName === workloadStackName(ctx.store.run.run_id) && tags.RunId === ctx.store.run.run_id && s.RoleARN === l.sweeper.workload_role_arn &&
    (!l.workload?.stack_id || s.StackId === l.workload.stack_id), 'WORKLOAD_OWNERSHIP_CHANGED', 'Workload stack is not this run\'s.');
  return s;
}

async function acmRecord(ctx, resources) {
  const cert = resources.find(r => r.type === 'AWS::CertificateManager::Certificate' && r.id);
  if (!cert) return undefined;
  let c;
  try { c = (await ctx.aws.call('acm', 'describe-certificate', { CertificateArn: cert.id })).Certificate; }
  catch (e) { if (e.code === 'ResourceNotFoundException') return undefined; throw e; }
  const rr = c?.DomainValidationOptions?.find(o => o.ResourceRecord)?.ResourceRecord;
  if (!rr) return undefined;
  const name = rr.Name.replace(/\.$/, '');
  const protectedDns = state(ctx).baseline?.snapshot?.dns ?? {};
  if (`${name}|${rr.Type}` in protectedDns) return undefined; // existed before the lab: never ours
  return { type: 'dns_record', id: `${name}|${rr.Type}`, zone_id: state(ctx).hosted_zone_id, name, rtype: rr.Type, values: [rr.Value] };
}

// The link stack is this run's by name, RunId tag and the service role that made it.
async function linkStack(ctx) {
  const link = state(ctx).link; if (!link) return undefined;
  const s = await describe(ctx.aws, link.stack_id ?? link.stack_name);
  if (!s) return undefined;
  const tags = Object.fromEntries((s.Tags ?? []).map(t => [t.Key, t.Value]));
  requireThat(s.StackName === link.stack_name && tags.RunId === ctx.store.run.run_id && s.RoleARN === link.stack_role_arn, 'LINK_OWNERSHIP_CHANGED', 'The link stack is not this run\'s.');
  return s;
}

export async function inventory(ctx) {
  const l = state(ctx), prev = l.inventory ?? { resources: [], retained: [], dns: [], pg: [], link: [] };
  const stack = await workloadStack(ctx);
  const inv = { stack_id: stack?.StackId ?? prev.stack_id ?? null, resources: [], retained: [], dns: [], pg: l.pg?.resources ?? [], link: [] };
  const link = await linkStack(ctx);
  inv.link_stack_id = link?.StackId ?? prev.link_stack_id ?? null;
  if (link && link.StackStatus !== 'DELETE_COMPLETE') inv.link = await pgStackResources(ctx.aws, link.StackId);
  inv.pg_stacks = await pgStacks(ctx.aws, l.link);
  for (const s of inv.pg_stacks) inv.pg = [...inv.pg, ...await pgStackResources(ctx.aws, s.stack_id)];
  if (stack && stack.StackStatus !== 'DELETE_COMPLETE') {
    inv.resources = ((await ctx.aws.call('cloudformation', 'list-stack-resources', { StackName: stack.StackId })).StackResourceSummaries ?? [])
      .map(r => ({ logical_id: r.LogicalResourceId, type: r.ResourceType, id: r.PhysicalResourceId ?? null }));
    for (const r of inv.resources) {
      const expected = releaseProfile.retained[r.logical_id];
      if (expected && r.id) { requireThat(expected === r.type, 'RETAINED_TYPE_CHANGED', 'Retained resource type changed.'); inv.retained.push({ type: r.type, id: r.id, logical_id: r.logical_id }); }
    }
    const dns = await acmRecord(ctx, inv.resources);
    if (dns) inv.dns.push(dns);
  }
  const merge = (k, f) => Object.values(Object.fromEntries([...(prev[k] ?? []), ...inv[k]].map(x => [f(x), x])));
  inv.resources = merge('resources', x => `${x.logical_id}|${x.id}`); inv.retained = merge('retained', x => `${x.type}|${x.id}`);
  inv.dns = merge('dns', x => x.id); inv.pg = merge('pg', x => `${x.type}|${x.id}`); inv.link = merge('link', x => `${x.type}|${x.id}`);
  inv.digest = sha(JSON.stringify({ ...inv, digest: undefined }));
  const put = await ctx.aws.putObject(l.control.bucket, `labs/${ctx.store.run.run_id}/inventory.json`, Buffer.from(JSON.stringify(inv)));
  inv.version = put.version;
  save(ctx, x => { x.inventory = inv; });
  return inv;
}

// ---- deletion helpers -------------------------------------------------------
async function volumeGone(ctx, id) {
  const v = (await ctx.aws.call('ec2', 'describe-volumes', { Filters: [{ Name: 'volume-id', Values: [id] }] })).Volumes?.[0];
  if (!v) return true;
  if (v.State === 'available') await ctx.aws.call('ec2', 'delete-volume', { VolumeId: id });
  return false;
}
async function bucketGone(ctx, name) {
  const owner = ctx.aws.config.account_id;
  let listed;
  try { listed = await ctx.aws.call('s3api', 'list-object-versions', { Bucket: name, ExpectedBucketOwner: owner }); }
  catch (e) { if (e.code === 'NoSuchBucket') return true; throw e; }
  const objects = [...(listed.Versions ?? []), ...(listed.DeleteMarkers ?? [])].map(o => ({ Key: o.Key, VersionId: o.VersionId }));
  for (let i = 0; i < objects.length; i += 1000) {
    const r = await ctx.aws.call('s3api', 'delete-objects', { Bucket: name, ExpectedBucketOwner: owner, Delete: { Objects: objects.slice(i, i + 1000), Quiet: true } });
    requireThat(!r.Errors?.length, 'BUCKET_OBJECT_DELETE_FAILED', 'Some object versions could not be deleted.');
  }
  if (objects.length) return false;
  await ctx.aws.call('s3api', 'delete-bucket', { Bucket: name, ExpectedBucketOwner: owner });
  return false;
}
async function logGroupGone(ctx, name) {
  const found = ((await ctx.aws.call('logs', 'describe-log-groups', { logGroupNamePrefix: name })).logGroups ?? []).some(g => g.logGroupName === name);
  if (!found) return true;
  await exportLogs(ctx, name);
  await ctx.aws.call('logs', 'delete-log-group', { logGroupName: name });
  return false;
}
async function dnsGone(ctx, r) {
  const rows = (await ctx.aws.call('route53', 'list-resource-record-sets', { HostedZoneId: r.zone_id, StartRecordName: r.name, StartRecordType: r.rtype, MaxItems: '1' })).ResourceRecordSets ?? [];
  const found = rows.find(x => x.Name.replace(/\.$/, '') === r.name && x.Type === r.rtype);
  if (!found) return true;
  const actual = (found.ResourceRecords ?? []).map(v => v.Value.replace(/\.$/, '')).sort();
  requireThat(JSON.stringify(actual) === JSON.stringify(r.values.map(v => v.replace(/\.$/, '')).sort()), 'DNS_RECORD_CHANGED', 'Record value differs from the inventoried value; not deleted.');
  await ctx.aws.call('route53', 'change-resource-record-sets', { HostedZoneId: r.zone_id, ChangeBatch: { Changes: [{ Action: 'DELETE', ResourceRecordSet: found }] } });
  return false;
}
const remover = { 'AWS::EC2::Volume': (c, r) => volumeGone(c, r.id), 'AWS::S3::Bucket': (c, r) => bucketGone(c, r.id), 'AWS::Logs::LogGroup': (c, r) => logGroupGone(c, r.id), dns_record: dnsGone };

// Evidence goes to the local, Git-ignored run directory before anything that
// holds it is deleted.
function exportDir(ctx) { const d = path.join(ctx.store.dir, 'export'); fs.mkdirSync(d, { recursive: true, mode: 0o700 }); return d; }
function writeExport(ctx, rel, bytes) {
  requireThat(/^[A-Za-z0-9/_.-]+$/.test(rel) && !rel.includes('..'), 'EXPORT_PATH_DENIED', 'Unsafe export path.');
  const file = path.join(exportDir(ctx), rel); fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, bytes, { mode: 0o600 });
  return { path: rel, sha256: sha(bytes), bytes: bytes.length };
}
async function exportLogs(ctx, name) {
  let token, page = 0; const from = Date.parse(state(ctx).started_at ?? '1970-01-01T00:00:00Z');
  do {
    const r = await ctx.aws.call('logs', 'filter-log-events', { logGroupName: name, startTime: from, ...(token ? { nextToken: token } : {}) });
    writeExport(ctx, `logs/${sha(name).slice(0, 16)}-${page++}.json`, Buffer.from(JSON.stringify({ group: name, events: r.events ?? [] })));
    token = r.nextToken;
  } while (token && page < 1000);
}
export async function exportEvidence(ctx) {
  const l = state(ctx), prefix = `labs/${ctx.store.run.run_id}/`, index = [];
  const listed = await ctx.aws.call('s3api', 'list-object-versions', { Bucket: l.control.bucket, Prefix: prefix, ExpectedBucketOwner: ctx.aws.config.account_id });
  for (const v of listed.Versions ?? []) {
    const o = await ctx.aws.getObject(l.control.bucket, v.Key, v.VersionId);
    requireThat(o, 'EVIDENCE_UNAVAILABLE', 'An evidence object could not be read.');
    // S3 version IDs may contain dots, including `..`, which writeExport refuses as
    // path traversal.
    const version = v.IsLatest ? '' : `.v-${String(v.VersionId).replace(/[^A-Za-z0-9_-]/g, '_')}`;
    const rel = `bucket/${v.Key.slice(prefix.length)}${version}`.replace(/[^A-Za-z0-9/_.-]/g, '_');
    index.push({ key: v.Key, version: v.VersionId, latest: Boolean(v.IsLatest), ...writeExport(ctx, rel, o.body) });
  }
  for (const f of fs.readdirSync(ctx.store.dir).filter(f => /^(run|execution)\.json$|^APPROVAL-.*\.md$/.test(f)))
    index.push({ key: `local/${f}`, ...writeExport(ctx, `local/${f}`, fs.readFileSync(path.join(ctx.store.dir, f))) });
  for (const e of index) requireThat(sha(fs.readFileSync(path.join(exportDir(ctx), e.path))) === e.sha256, 'EXPORT_HASH_MISMATCH', 'Exported evidence failed its hash check.');
  writeExport(ctx, 'INDEX.json', Buffer.from(JSON.stringify(index, null, 2)));
  return { files: index.length, index_sha256: sha(JSON.stringify(index)) };
}

async function waitDelete(ctx, stackName, roleArn, label) {
  const s = await describe(ctx.aws, stackName);
  if (gone(s)) return done({ [label]: 'DELETE_COMPLETE', stack_id: s?.StackId ?? null });
  if (s.StackStatus === 'DELETE_IN_PROGRESS') return pending(label);
  await ctx.aws.call('cloudformation', 'delete-stack', { StackName: s.StackId, ...(roleArn ? { RoleARN: roleArn } : {}) });
  return pending(label, { requested: true, previous_status: s.StackStatus });
}

function attribution(ctx) {
  const l = state(ctx), inv = l.inventory ?? {};
  return { runId: ctx.store.run.run_id, prefix: runPrefix(ctx.store.run.run_id),
    knownIds: [...(inv.retained ?? []).map(r => r.id), ...(inv.dns ?? []).map(r => r.id), ...(inv.pg ?? []).map(r => r.id), ...(inv.link ?? []).map(r => r.id.split('/').pop())],
    controlNames: l.control?.created_by_run ? [l.control.stack_name, l.control.bucket, l.control.role_name].filter(Boolean) : [] };
}

// ---- steps ------------------------------------------------------------------
export const downSteps = {
  lease: { name: 'lease', act: async ctx => {
    if (!state(ctx).control?.bucket) return done({ note: 'no control bucket recorded; nothing was deployed' });
    const wait = authority(ctx); if (wait) return wait;
    return (await lease(ctx).acquire('down')) ? done({ owner: owner(ctx) }) : pending('lease', { wait_seconds: await lease(ctx).waitSeconds() });
  } },
  // The actors' console windows are useless once the workload goes; close the ones this run opened.
  browsers: { name: 'browsers', act: async ctx => {
    const windows = await closeHosts(ctx.store, ctx.hostControl);
    fs.rmSync(path.join(ctx.store.dir, 'browser'), { recursive: true, force: true }); // the profiles hold signed-in sessions
    return done({ windows });
  } },
  export: { name: 'export', act: async ctx => (state(ctx).control?.bucket ? done(await exportEvidence(ctx)) : done({ files: 0 })) },
  inventory: { name: 'inventory', act: async ctx => (state(ctx).sweeper ? done({ digest: (await inventory(ctx)).digest }) : done({ note: 'no sweeper; nothing deployed' })) },
  // PostgreSQL first, while the service role its stack uses still exists: logs, the
  // stacks (CloudFormation deletes each with its own role), then what they keep.
  pg_delete: { name: 'pg_delete', act: async ctx => {
    const l = state(ctx); if (!l.link) return done({ pg: 'none' });
    const inv = await inventory(ctx);
    if (!l.pg_logs_exported) {
      for (const r of inv.pg.filter(x => x.type === 'AWS::Logs::LogGroup')) if (inv.pg_stacks.some(s => s.stack_id === r.stack_id)) await exportLogs(ctx, r.id);
      save(ctx, x => { x.pg_logs_exported = true; });
    }
    for (const s of inv.pg_stacks) if (s.status === 'REVIEW_IN_PROGRESS' || !s.status.endsWith('IN_PROGRESS')) await ctx.aws.call('cloudformation', 'delete-stack', { StackName: s.stack_id });
    if (inv.pg_stacks.length) return pending('pg_delete', { stacks: inv.pg_stacks.map(s => ({ name: s.name, status: s.status })) });
    const kept = inv.pg.filter(retainedByPg), results = [];
    for (const r of kept) results.push(await remover[r.type](ctx, r));
    return results.every(Boolean) ? done({ removed: kept.length }) : pending('pg_delete', { retained_pending: results.filter(x => !x).length });
  } },
  link_delete: { name: 'link_delete', act: async ctx => {
    const l = state(ctx); if (!l.link) return done({ link: 'never_created' });
    // Asked for in the console after pg_delete looked: its role lives in the link, so it goes first.
    if ((await pgStacks(ctx.aws, l.link)).length) return stopped('PG_STACK_APPEARED', 'A PostgreSQL deployment was created during cleanup. Delete it in the console, then run labs down again.');
    const s = await linkStack(ctx);
    return waitDelete(ctx, s?.StackId ?? l.link.stack_name, l.link.stack_role_arn, 'link_delete');
  } },
  workload_delete: { name: 'workload_delete', act: async ctx => {
    const l = state(ctx); if (!l.sweeper) return done({ workload: 'never_created' });
    await workloadStack(ctx); // ownership check before any delete
    return waitDelete(ctx, l.workload?.stack_id ?? workloadStackName(ctx.store.run.run_id), l.sweeper.workload_role_arn, 'workload_delete');
  } },
  retained: { name: 'retained', act: async ctx => {
    const inv = state(ctx).inventory; if (!inv) return done({ retained: 'none' });
    const results = [];
    for (const r of [...inv.retained, ...inv.dns]) results.push({ type: r.type, id: r.id, absent: await remover[r.type](ctx, r) });
    return results.every(r => r.absent) ? done({ removed: results.length }) : pending('retained', { pending: results.filter(r => !r.absent).map(r => r.id) });
  } },
  verify_absent: { name: 'verify_absent', act: async ctx => {
    const l = state(ctx), inv = l.inventory; if (!inv) return done({ verified: 'nothing_deployed' });
    requireThat(gone(await describe(ctx.aws, inv.stack_id ?? workloadStackName(ctx.store.run.run_id))), 'WORKLOAD_PRESENT', 'Workload stack is not DELETE_COMPLETE.');
    requireThat(!(await pgStacks(ctx.aws, l.link)).length && gone(await linkStack(ctx)), 'PG_PRESENT', 'A PostgreSQL or link stack of this run still exists.');
    const left = [];
    for (const r of [...inv.retained, ...inv.dns, ...(inv.pg ?? []).filter(retainedByPg)]) {
      const absent = r.type === 'AWS::EC2::Volume' ? !(await ctx.aws.call('ec2', 'describe-volumes', { Filters: [{ Name: 'volume-id', Values: [r.id] }] })).Volumes?.length
        : r.type === 'AWS::S3::Bucket' ? !((await ctx.aws.call('s3api', 'list-buckets', {})).Buckets ?? []).some(b => b.Name === r.id)
        : r.type === 'AWS::Logs::LogGroup' ? !((await ctx.aws.call('logs', 'describe-log-groups', { logGroupNamePrefix: r.id })).logGroups ?? []).some(g => g.logGroupName === r.id)
        : !((await ctx.aws.call('route53', 'list-resource-record-sets', { HostedZoneId: r.zone_id, StartRecordName: r.name, StartRecordType: r.rtype, MaxItems: '1' })).ResourceRecordSets ?? [])
          .some(x => x.Name.replace(/\.$/, '') === r.name && x.Type === r.rtype);
      if (!absent) left.push(r.id);
    }
    if (left.length) return stopped('RESOURCES_PRESENT', 'Inventoried resources are still present.', { left });
    // Product gone: retire the owner's replacement password and every actor password.
    if (ctx.secrets) for (const account of ['admin', ...ACTOR_ACCOUNTS]) await ctx.secrets.delete(ctx.store.run.run_id, account);
    const receipt = { run_id: ctx.store.run.run_id, actor: 'agent', status: 'workload_absent', inventory_digest: inv.digest, at: new Date(ctx.clock.now()).toISOString() };
    await ctx.aws.putObject(l.control.bucket, `labs/${ctx.store.run.run_id}/receipt-agent.json`, Buffer.from(JSON.stringify(receipt)));
    return done(receipt);
  } },
  sweeper_delete: { name: 'sweeper_delete', act: async ctx => {
    const l = state(ctx); if (!l.sweeper) return done({ sweeper: 'never_created' });
    const out = await waitDelete(ctx, l.sweeper.stack_id ?? sweeperStackName(ctx.store.run.run_id), l.control.sweeper_cfn_role_arn, 'sweeper_delete');
    if (out.status === 'done') await lease(ctx).release();
    return out;
  } },
  residue_diff: { name: 'residue_diff', act: async ctx => {
    const l = state(ctx); if (!l.baseline && !l.control?.bucket) return done({ residue: [], note: 'nothing deployed' });
    if (!l.baseline) return stopped('NO_BASELINE', 'No pre-lab baseline was recorded; full restore cannot be verified.');
    const d = diff(l.baseline.snapshot, await snapshot(ctx.aws, { hostedZoneId: l.hosted_zone_id }), attribution(ctx));
    const controlIds = new Set(attribution(ctx).controlNames);
    const residue = d.residue.filter(r => !controlIds.has(r.id));
    save(ctx, x => { x.residue = residue; });
    return done({ residue, baseline_changed: d.baseline_changed, unattributed: d.unattributed });
  } },
  control_decision: { name: 'control_decision', act: async ctx => {
    const l = state(ctx);
    if (!l.control?.bucket) return done({ choice: 'nothing_to_remove' });
    const others = ((await ctx.aws.call('s3api', 'list-objects-v2', { Bucket: l.control.bucket, Prefix: 'labs/', Delimiter: '/', ExpectedBucketOwner: ctx.aws.config.account_id })).CommonPrefixes ?? [])
      .map(p => p.Prefix.split('/')[1]).filter(id => id !== ctx.store.run.run_id);
    const removable = l.control.created_by_run && others.length === 0;
    const scope = { kind: 'end_of_lab', run_id: ctx.store.run.run_id, choices: removable ? ['delete_everything', 'keep_control_30_days'] : ['keep_control'],
      control: { stack: l.control.stack_name, bucket: l.control.bucket, role: l.control.role_name, created_by_run: Boolean(l.control.created_by_run), other_runs: others.length },
      residue: l.residue ?? [], never_touched: ['baseline resources', 'buyer hosted zone', 'Marketplace subscription (buyer-managed)'] };
    const wait = approval.require(ctx, 'end_of_lab', scope);
    if (wait) return wait;
    const picked = approval.choice(ctx.store, 'end_of_lab', scope);
    save(ctx, x => { x.end_choice = picked; x.end_scope = scope; });
    return done({ choice: picked });
  } },
  control_remove: { name: 'control_remove', act: async ctx => {
    const l = state(ctx);
    if (!l.control?.bucket) return done({ control: 'none' });
    const residue = [];
    for (const r of l.end_scope.residue) {
      if (r.kind === 'dns') { const [name, rtype] = r.id.split('|'); residue.push(await dnsGone(ctx, { zone_id: l.hosted_zone_id, name, rtype, values: (l.inventory?.dns.find(d => d.id === r.id) ?? { values: [] }).values })); }
      else if (r.kind === 'log_group') residue.push(await logGroupGone(ctx, r.id));
      else if (r.kind === 'volume') residue.push(await volumeGone(ctx, r.id));
      else if (r.kind === 'bucket' && (/^bastion-wal-/.test(r.id) || (l.inventory?.pg ?? []).some(x => x.type === 'AWS::S3::Bucket' && x.id === r.id))) residue.push(await bucketGone(ctx, r.id));
      else if (r.kind === 'stack' && r.id.startsWith(`labs-${ctx.store.run.run_id}-`)) residue.push(gone(await describe(ctx.aws, r.id)) || (await ctx.aws.call('cloudformation', 'delete-stack', { StackName: r.id }), false));
      else return stopped('RESIDUE_UNSUPPORTED', 'A residue item has no supported, exact-ID removal; it is reported, not deleted.', { item: r });
    }
    if (!residue.every(Boolean)) return pending('control_remove', { residue_pending: residue.filter(x => !x).length });
    if (l.end_choice !== 'delete_everything') {
      if (l.end_choice === 'keep_control_30_days' && !l.kept) {
        await ctx.aws.call('iam', 'delete-role-policy', { RoleName: l.control.role_name, PolicyName: 'sweeper-stacks' });
        await ctx.aws.call('s3api', 'put-bucket-lifecycle-configuration', { Bucket: l.control.bucket, ExpectedBucketOwner: ctx.aws.config.account_id,
          LifecycleConfiguration: { Rules: [{ ID: 'labs-expire', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: 30 }, NoncurrentVersionExpiration: { NoncurrentDays: 30 } }] } });
        save(ctx, x => { x.kept = { until: new Date(ctx.clock.now() + 30 * 86400000).toISOString() }; });
      }
      return done({ control: 'kept', until: state(ctx).kept?.until ?? null });
    }
    if (!l.final_export) { const e = await exportEvidence(ctx); save(ctx, x => { x.final_export = e; }); }
    if (!(await bucketGone(ctx, l.control.bucket))) return pending('control_remove', { emptying: l.control.bucket });
    return waitDelete(ctx, l.control.stack_id ?? l.control.stack_name, undefined, 'control_remove');
  } },
  baseline_diff: { name: 'baseline_diff', act: async ctx => {
    const l = state(ctx); if (!l.baseline) return done({ clean: true, note: 'nothing deployed' });
    const d = diff(l.baseline.snapshot, await snapshot(ctx.aws, { hostedZoneId: l.hosted_zone_id }), attribution(ctx));
    if (l.end_choice !== 'delete_everything') {
      // A kept control stack is reported with its expiry, not counted as residue.
      d.residue = d.residue.filter(r => !attribution(ctx).controlNames.includes(r.id));
      d.clean = d.residue.length === 0 && d.baseline_changed.length === 0;
    }
    save(ctx, x => { x.final_diff = d; });
    return d.clean ? done({ clean: true, unattributed: d.unattributed }) : stopped('RESIDUE', 'The account differs from its pre-lab baseline.', { residue: d.residue, baseline_changed: d.baseline_changed });
  } },
  receipt: { name: 'receipt', act: async ctx => {
    const l = state(ctx);
    const report = { run_id: ctx.store.run.run_id, cleanup: 'restored', final_diff: l.final_diff, export: l.final_export ?? null, control: l.end_choice ?? 'none',
      kept_until: l.kept?.until ?? null, subscription: 'buyer_managed: cancel in AWS Marketplace if no longer needed', minimum_physical_yubikeys: 2 };
    const file = path.join(exportDir(ctx), 'CLEANUP-REPORT.json'); fs.writeFileSync(file, JSON.stringify(report, null, 2), { mode: 0o600 });
    // Close the run: its approvals may still be unexpired, so the next labs up must start fresh.
    save(ctx, x => { x.closed_at ??= new Date(ctx.clock.now()).toISOString(); });
    clearActiveRun(ctx.store.root, ctx.store.run.run_id);
    return done({ report: path.relative(process.cwd(), file) });
  } },
};

// The lease lasts 15 minutes and a teardown takes longer, so every step that deletes renews it first;
// a scheduled cleanup then never works beside this one.
for (const name of ['pg_delete', 'link_delete', 'workload_delete', 'retained', 'sweeper_delete']) {
  const { act } = downSteps[name];
  downSteps[name].act = async ctx => {
    if (state(ctx).control?.bucket && !(await lease(ctx).acquire(name))) return pending(name, { wait_seconds: await lease(ctx).waitSeconds() });
    return act(ctx);
  };
}
