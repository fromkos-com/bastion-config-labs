// Independent evidence export: before teardown, copy the records a
// customer can check without trusting the agent -- Bastion's hash-chained audit
// trail, CloudFormation stack events, the PostgreSQL agent log and CloudTrail
// management events -- into the run's local export, with SHA-256 per file.
// Read-only AWS calls on the run's own resources; nothing is uploaded.
import fs from 'node:fs';
import path from 'node:path';
import { manifest } from '../labs.js';
import { sha, requireThat } from '../adapters/state.js';
import { sweeperStackName, workloadStackName, runPrefix } from './sweeper.js';
import { ACTION_LOG, readActions, personOnlyLedger } from './person-only.js';
import { runRelease } from './expectations.js';
import { runExpectations } from './carried.js';
import { PRINCIPAL_ACTIONS } from './doctor.js';

const state = ctx => ctx.store.read().lab ?? {};

// Checks that each audit record's prevHash is the previous record's hash, per chain epoch.
export function auditChain(records) {
  const sorted = [...records].sort((a, b) => (a.chainEpoch - b.chainEpoch) || (a.seq - b.seq));
  const breaks = [];
  for (let i = 1; i < sorted.length; i++) {
    const p = sorted[i - 1], r = sorted[i];
    if (r.chainEpoch !== p.chainEpoch) continue;
    if (r.seq === p.seq + 1 && r.prevHash !== p.hash) breaks.push({ seq: r.seq, reason: 'prevHash does not match the previous hash' });
    if (r.seq !== p.seq + 1) breaks.push({ seq: r.seq, reason: `gap after ${p.seq} (records outside the exported window or missing)` });
  }
  return { records: sorted.length, first_seq: sorted[0]?.seq ?? null, last_seq: sorted.at(-1)?.seq ?? null, linked: breaks.length === 0, breaks: breaks.slice(0, 50) };
}

async function logEvents(aws, group, start, streams) {
  const r = await aws.call('logs', 'filter-log-events', { logGroupName: group, startTime: start, ...(streams ? { logStreamNames: streams } : {}) });
  return (r.events ?? []).map(e => ({ timestamp: e.timestamp, stream: e.logStreamName, message: e.message }));
}

// The run's Bastion audit records since the run started, read-only from the workload's
// AuditLogGroup. Used by the export and by the JIT-07/JIT-08 case tools.
export async function readAudit(ctx, since) {
  const l = state(ctx);
  requireThat(l.workload?.stack_id, 'WORKLOAD_NOT_BOUND', 'No workload stack to read the audit from.');
  const resources = (await ctx.aws.call('cloudformation', 'list-stack-resources', { StackName: l.workload.stack_id })).StackResourceSummaries ?? [];
  const group = resources.find(r => r.LogicalResourceId === 'AuditLogGroup')?.PhysicalResourceId;
  if (!group) return { group: null, records: [] };
  const events = await logEvents(ctx.aws, group, since ?? Date.parse(l.started_at ?? l.baseline?.captured_at));
  return { group, records: events.map(e => { try { return JSON.parse(e.message); } catch { return null; } }).filter(r => r && Number.isInteger(r.seq)) };
}

// AWS calls a service makes with the run principal's own rights, on a call the principal was approved for. CloudFormation
// creates and deletes the labs-control stack this way (it has no role of its own yet), and Lambda reads the worker's
// settings. The export names the calling service; the same call made directly is still outside the approved set.
export const SERVICE_CALLS = {
  'cloudformation.amazonaws.com': ['s3:CreateBucket', 's3:PutBucketEncryption', 's3:PutBucketPolicy', 's3:PutBucketPublicAccessBlock', 's3:PutBucketVersioning', 's3:PutBucketLifecycle',
    's3:PutBucketTagging', 's3:PutBucketOwnershipControls', 's3:DeleteBucketPolicy', 's3:DeleteBucket', 'iam:CreateRole', 'iam:TagRole', 'iam:PutRolePolicy', 'iam:DeleteRolePolicy', 'iam:DeleteRole'],
  'lambda.amazonaws.com': ['kms:Decrypt'],
};
export function callingService(event) {
  let d; try { d = JSON.parse(event.CloudTrailEvent); } catch { return null; }
  const service = d.userIdentity?.invokedBy ?? d.sourceIPAddress;
  return /^[a-z0-9.-]+\.amazonaws\.com$/.test(service ?? '') ? service : null;
}
export async function exportEvidence(ctx) {
  const l = state(ctx), runId = ctx.store.run.run_id, aws = ctx.aws;
  requireThat(l.workload?.stack_id, 'WORKLOAD_NOT_BOUND', 'No workload stack to collect evidence from.');
  const dir = path.join(ctx.store.dir, 'export', 'evidence'); fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const start = Date.parse(l.started_at ?? l.baseline?.captured_at);
  const files = [];
  const write = (name, value) => {
    const body = typeof value === 'string' ? value : JSON.stringify(value, null, 1) + '\n';
    fs.writeFileSync(path.join(dir, name), body, { mode: 0o600 });
    files.push({ path: `evidence/${name}`, sha256: sha(Buffer.from(body)), bytes: Buffer.byteLength(body) });
  };
  const { group: auditGroup, records } = await readAudit(ctx);
  // Bastion audit trail: one JSON record per event, hash-chained.
  let chain = { records: 0, linked: false, breaks: [{ reason: 'audit log group not found' }] };
  if (auditGroup) {
    write('bastion-audit.jsonl', records.map(r => JSON.stringify(r)).join('\n') + '\n');
    chain = auditChain(records);
  }
  write('bastion-audit-chain.json', { log_group: auditGroup ?? null, ...chain });
  // CloudFormation: what was created and deleted, by which role.
  for (const name of ['labs-control', sweeperStackName(runId), workloadStackName(runId)]) {
    try { const ev = (await aws.call('cloudformation', 'describe-stack-events', { StackName: name })).StackEvents ?? [];
      write(`cfn-events-${name}.json`, ev.map(e => ({ at: e.Timestamp, logical: e.LogicalResourceId, type: e.ResourceType, physical: e.PhysicalResourceId, status: e.ResourceStatus, reason: e.ResourceStatusReason }))); }
    catch (e) { write(`cfn-events-${name}.json`, { error: e.code ?? 'UNAVAILABLE' }); }
  }
  // PostgreSQL agent: enrollment, role bootstrap, reports, backups.
  const pgGroup = (l.pg?.resources ?? []).find(r => r.type === 'AWS::Logs::LogGroup')?.id;
  if (!pgGroup) write('pg-agent-log.json', { error: 'NO_POSTGRESQL_LOG_GROUP' });
  else try { write('pg-agent-log.json', await logEvents(aws, pgGroup, start)); } catch (e) { write('pg-agent-log.json', { error: e.code ?? 'UNAVAILABLE' }); }
  // CloudTrail management events by the run principal (who changed what in AWS).
  const principal = l.run_scope?.deployment?.principal ?? '';
  const user = principal.split('/').pop();
  try {
    const ct = await aws.call('cloudtrail', 'lookup-events', { LookupAttributes: [{ AttributeKey: 'Username', AttributeValue: user }], StartTime: new Date(start).toISOString() });
    write('cloudtrail-run-principal.json', (ct.Events ?? []).map(e => ({ at: e.EventTime, name: e.EventName, source: e.EventSource, via: callingService(e), resources: (e.Resources ?? []).map(r => r.ResourceName) })));
  } catch (e) { write('cloudtrail-run-principal.json', { error: e.code ?? 'UNAVAILABLE' }); }
  // Cases: each case's assertions and the product observations behind them, each observation
  // citing the Bastion audit records that carry its trace id, so labs verify can check them independently.
  const v = ctx.store.read(), traces = new Map();
  for (const r of records) { let p; try { p = JSON.parse(r.payload); } catch { continue; } if (p?.traceId) traces.set(p.traceId, [...(traces.get(p.traceId) ?? []), r.seq]); }
  const artifact = name => { try { return JSON.parse(fs.readFileSync(path.join(ctx.store.dir, path.basename(name)), 'utf8')); } catch { return { missing: name }; } };
  const optional = manifest().execution.optional_cases, ids = ctx.store.run.cases.map(c => c.id);
  write('cases.json', {
    required: ids.filter(id => !optional.includes(id)), optional: ids.filter(id => optional.includes(id)),
    cases: Object.fromEntries(Object.entries(v.cases ?? {}).map(([id, c]) => [id, { result: c.result, missing: c.missing ?? [], assertions: (c.evidence ?? []).map(e => artifact(e.path)) }])),
    observations: (v.observations ?? []).map(o => ({ operation_id: o.operation_id ?? null, role: o.role, action: o.action, session: o.session ?? null, status: o.status, code: o.code ?? null,
      deny_code: o.deny_code ?? null, trace_id: o.trace_id ?? null, observed_at: o.observed_at, audit_seq: traces.get(o.trace_id) ?? [] })),
  });
  // What the run was judged against: the report, the release pins and the action set the principal was approved for.
  const release = runRelease(ctx.store);
  write('report.json', fs.existsSync(path.join(ctx.store.dir, 'report.json')) ? JSON.parse(fs.readFileSync(path.join(ctx.store.dir, 'report.json'), 'utf8')) : { missing: 'report.json (labs up did not reach the report step)' });
  write('release.json', { release, provenance: l.run_scope?.deployment?.release_provenance ?? null, template_sha256: l.run_scope?.deployment?.template_sha256 ?? null,
    carried: l.run_scope?.deployment?.carried ?? null, expectations: runExpectations(l, release), approved_actions: PRINCIPAL_ACTIONS, approved_service_calls: SERVICE_CALLS });
  // Person-only evidence: every agent/CLI console action and the ledger of submits people made.
  write(ACTION_LOG, readActions(ctx.store).map(a => JSON.stringify(a)).join('\n') + '\n');
  write('person-only-ledger.json', personOnlyLedger(ctx.store));
  const index = { run_id: runId, exported_at: new Date(ctx.clock.now()).toISOString(), minimum_physical_yubikeys: 2, files };
  fs.writeFileSync(path.join(dir, 'INDEX.json'), JSON.stringify(index, null, 1) + '\n', { mode: 0o600 });
  ctx.store.change(v => { v.lab.evidence_export = { at: index.exported_at, files: files.length, index_sha256: sha(fs.readFileSync(path.join(dir, 'INDEX.json'))), audit_chain_linked: chain.linked }; });
  return { dir, files: files.length, audit: { records: chain.records, first_seq: chain.first_seq, last_seq: chain.last_seq, linked: chain.linked, breaks: chain.breaks?.length ?? 0 } };
}
