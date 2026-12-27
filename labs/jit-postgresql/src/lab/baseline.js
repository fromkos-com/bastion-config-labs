// Pre-lab baseline and the full-restore diff.
// Records IDs plus digests of attributes Labs could affect; never secrets or
// object contents.
import { sha } from '../adapters/state.js';

const LIVE_STACK = ['CREATE_IN_PROGRESS', 'CREATE_FAILED', 'CREATE_COMPLETE', 'ROLLBACK_IN_PROGRESS', 'ROLLBACK_FAILED', 'ROLLBACK_COMPLETE', 'DELETE_IN_PROGRESS', 'DELETE_FAILED',
  'UPDATE_IN_PROGRESS', 'UPDATE_COMPLETE_CLEANUP_IN_PROGRESS', 'UPDATE_COMPLETE', 'UPDATE_FAILED', 'UPDATE_ROLLBACK_IN_PROGRESS', 'UPDATE_ROLLBACK_FAILED',
  'UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS', 'UPDATE_ROLLBACK_COMPLETE', 'REVIEW_IN_PROGRESS', 'IMPORT_IN_PROGRESS', 'IMPORT_COMPLETE', 'IMPORT_ROLLBACK_IN_PROGRESS', 'IMPORT_ROLLBACK_FAILED', 'IMPORT_ROLLBACK_COMPLETE'];

export const KINDS = ['stack', 'role', 'bucket', 'dns', 'schedule', 'log_group', 'volume'];

// Returns { kind: { id: digest } } for the account/region and buyer zone.
export async function snapshot(aws, { hostedZoneId }) {
  const s = Object.fromEntries(KINDS.map(k => [k, {}]));
  for (const st of (await aws.call('cloudformation', 'list-stacks', { StackStatusFilter: LIVE_STACK })).StackSummaries ?? [])
    s.stack[st.StackName] = sha({ id: st.StackId });
  for (const r of (await aws.call('iam', 'list-roles', {})).Roles ?? []) s.role[r.RoleName] = sha({ id: r.RoleId });
  for (const b of (await aws.call('s3api', 'list-buckets', {})).Buckets ?? []) s.bucket[b.Name] = sha({ created: b.CreationDate });
  for (const r of (await aws.call('route53', 'list-resource-record-sets', { HostedZoneId: hostedZoneId })).ResourceRecordSets ?? [])
    s.dns[`${r.Name.replace(/\.$/, '')}|${r.Type}`] = sha({ values: (r.ResourceRecords ?? []).map(v => v.Value).sort(), alias: r.AliasTarget ?? null, ttl: r.TTL ?? null });
  for (const r of (await aws.call('scheduler', 'list-schedules', {})).Schedules ?? []) s.schedule[`${r.GroupName}/${r.Name}`] = sha({ arn: r.Arn });
  for (const g of (await aws.call('logs', 'describe-log-groups', {})).logGroups ?? []) s.log_group[g.logGroupName] = sha({ arn: g.arn ?? g.logGroupArn ?? g.logGroupName });
  for (const v of (await aws.call('ec2', 'describe-volumes', {})).Volumes ?? []) s.volume[v.VolumeId] = sha({ created: v.CreateTime });
  return s;
}

// An added item is attributable to this run if its name carries the run ID or
// prefix, or it is one of the IDs the run recorded (inventory, ACM record).
export function attributable(kind, id, { runId, prefix, knownIds = [], controlNames = [] }) {
  return id.includes(runId) || id.includes(prefix) || knownIds.includes(id) || controlNames.includes(id);
}

// Compares two snapshots. `residue`: run-attributable leftovers (candidates for
// the end-of-lab decision). `baseline_changed`: pre-existing items missing or
// modified. `unattributed`: other additions, reported and never touched.
export function diff(before, after, attribution) {
  const out = { residue: [], baseline_changed: [], unattributed: [] };
  for (const kind of KINDS) {
    const a = before[kind] ?? {}, b = after[kind] ?? {};
    for (const [id, d] of Object.entries(a)) if (b[id] !== d) out.baseline_changed.push({ kind, id, change: id in b ? 'modified' : 'missing' });
    for (const id of Object.keys(b)) if (!(id in a)) (attributable(kind, id, attribution) ? out.residue : out.unattributed).push({ kind, id });
  }
  out.clean = out.residue.length === 0 && out.baseline_changed.length === 0;
  return out;
}
