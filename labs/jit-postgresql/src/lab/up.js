// `labs up` steps. Each step observes first
// and is a no-op when AWS already shows its result. Only the deployment path
// lives here.
import fs from 'node:fs';
import path from 'node:path';
import { evaluate } from '../labs.js';
import { requireThat, sha } from '../adapters/state.js';
import { downloadPinned } from '../adapters/aws.js';
import { templateObject, buyerParameters, contractHash, templateIntrinsics, createsPostgres } from './template.js';
import { done, pending, stopped, waitingHuman } from './machine.js';
import { linkContract, linkStackName, linkRoleArn, pgStacks, pgStackResources, LINK_DEPLOY_POLICY, LINK_OUTPUTS } from './pg.js';
import { snapshot } from './baseline.js';
import * as approval from './approval.js';
import { CONTROL_TEMPLATE_FILE, SWEEPER_TEMPLATE_FILE, CONTROL_VERSION } from '../sweeper/templates.js';
import { rearm } from './sweeper.js';
import { expectPerson, personOnlyLedger, personOnlyViolations } from './person-only.js';
import { readDoctor } from './doctor.js';
import { releaseChoice, resolveRelease, activeRelease } from './release.js';
import { carriedSources } from './carried.js';
import { buildManifest, publish, workerZip, walBucket, sweeperParameters, verifySweeper, describe, sweeperStackName, workloadStackName, releaseProfile, asList, asMap, lambdaCodeSha } from './sweeper.js';

const state = ctx => ctx.store.read().lab ?? {};
const save = (ctx, fn) => ctx.store.change(v => fn(approval.lab(v)));
const deployment = ctx => { const d = ctx.store.run.config.deployment; requireThat(d, 'DEPLOYMENT_CONFIG_REQUIRED', 'The evaluation config needs a deployment section (zone, domain, network, CIDR, TTL, cost lines).'); return d; };
const CLEANUP_GRACE_MS = 6 * 3600000;
const APP_BOOT_MS = 30 * 60000; // first boot pulls the app image and initialises storage
const controlBody = () => fs.readFileSync(CONTROL_TEMPLATE_FILE, 'utf8');
const sweeperBody = () => fs.readFileSync(SWEEPER_TEMPLATE_FILE, 'utf8');
export const CONTROL_STACK = 'labs-control';

// Writes are allowed only while the approved run scope matches the current plan.
function requireRun(ctx) {
  const l = state(ctx);
  requireThat(l.run_scope && approval.approved(ctx, 'run', l.run_scope), 'APPROVAL_REQUIRED', 'The run approval is missing, expired or no longer matches the plan.');
  return l;
}
async function requireIdentity(ctx) {
  const id = await ctx.aws.identity();
  requireThat(id.Arn === state(ctx).run_scope?.deployment.principal, 'IDENTITY_CHANGED', 'The AWS identity differs from the approved principal.');
  return id;
}

// Active buyer-managed subscription for this exact account and product (read-only).
export async function entitlement(ctx) {
  const m = releaseProfile.marketplace;
  const r = await ctx.aws.call('marketplace-agreement', 'search-agreements', { catalog: 'AWSMarketplace',
    filters: [{ name: 'PartyType', values: ['Acceptor'] }, { name: 'AgreementType', values: ['PurchaseAgreement'] }] });
  const active = (r.agreementViewSummaries ?? []).find(a => a.status === 'ACTIVE' && a.acceptor?.accountId === ctx.aws.config.account_id &&
    (a.proposalSummary?.resources ?? []).some(x => x.id === m.product_id));
  return active ? { status: 'active', agreement_id: active.agreementId, product_id: m.product_id, verified_at: new Date(ctx.clock.now()).toISOString() } : { status: 'missing' };
}

async function waitStack(ctx, name, okStatus, label) {
  const s = await describe(ctx.aws, name);
  if (!s) return stopped('STACK_MISSING', `${label} stack disappeared.`);
  if (s.StackStatus === okStatus) return done({ stack_id: s.StackId });
  if (s.StackStatus.endsWith('IN_PROGRESS')) return pending(label);
  const events = (await ctx.aws.call('cloudformation', 'describe-stack-events', { StackName: s.StackId })).StackEvents ?? [];
  const failed = events.filter(e => /FAILED$/.test(e.ResourceStatus)).slice(0, 5).map(e => ({ resource: e.LogicalResourceId, status: e.ResourceStatus }));
  return stopped('STACK_FAILED', `${label} stack ended in ${s.StackStatus}; run labs down to remove it.`, { status: s.StackStatus, failed });
}

export const upSteps = {
  preflight: { name: 'preflight', act: async ctx => {
    const cfg = ctx.store.run.config;
    // labs doctor must have passed for this exact config within 24 hours, before any AWS write.
    const doc = ctx.doctor ?? readDoctor(ctx.store.root, ctx.store.run.config_sha256);
    if (!doc) return stopped('DOCTOR_REQUIRED', 'Run labs doctor --config <file> --roster <roster.json> first. Nothing is written to AWS until it passes.');
    if (doc.config_sha256 !== ctx.store.run.config_sha256) return stopped('DOCTOR_CONFIG_MISMATCH', 'The doctor result is for a different evaluation config. Run labs doctor again.');
    if (doc.result !== 'pass') return stopped('DOCTOR_FAILED', 'labs doctor found blocking problems. Fix each one and run it again.', { failed: doc.failed });
    if (Date.parse(doc.expires_at) <= ctx.clock.now()) return stopped('DOCTOR_EXPIRED', 'The doctor result is older than 24 hours. Run labs doctor again.');
    requireThat(cfg.yubikeys.declared_available >= 2 && cfg.yubikeys.compatible_models_confirmed === true, 'YUBIKEYS_REQUIRED', 'Every lab requires at least two compatible physical YubiKeys.');
    deployment(ctx);
    const id = await ctx.aws.identity();
    if (doc.principal !== id.Arn) return stopped('DOCTOR_IDENTITY_CHANGED', 'The AWS identity differs from the one labs doctor checked. Run labs doctor again with this identity.');
    const ent = await entitlement(ctx);
    if (ent.status !== 'active') return stopped('NO_ENTITLEMENT', 'No active Marketplace subscription for this account and product. The buyer subscribes; the agent never does.');
    // The release this run evaluates (config bastion.release), resolved and checked before any AWS write.
    let resolved;
    try { resolved = await resolveRelease(releaseChoice(cfg), { aws: ctx.aws, region: ctx.aws.config.region, fetcher: ctx.fetch ?? fetch }); }
    catch (e) { if (e.code) return stopped(e.code, e.message, e.details ?? {}); throw e; }
    const release = resolved.profile.release;
    if (doc.release && doc.release !== release) return stopped('RELEASE_CHANGED', `labs doctor checked release ${doc.release}, but ${release} resolves now. Run labs doctor again.`, { doctor: doc.release, now: release });
    const ami = resolved.provenance.ami;
    requireThat(ami, 'REGION_UNSUPPORTED', `Release ${release} has no Marketplace AMI for this region.`);
    const image = (await ctx.aws.call('ec2', 'describe-images', { ImageIds: [ami] })).Images?.[0];
    requireThat(image?.State === 'available' && image.ProductCodes?.some(p => p.ProductCodeId === releaseProfile.marketplace.product_code), 'MARKETPLACE_IMAGE_NOT_VERIFIED', `The ${release} AMI is not available with the expected product code.`);
    save(ctx, l => { l.release = resolved.provenance.source === 'resolved' ? resolved : { provenance: resolved.provenance }; });
    const prerequisites = { principal: id.Arn, account: id.Account, region: ctx.aws.config.region, entitlement: ent, ami, release: resolved.provenance,
      yubikeys: { minimum: 2, declared: cfg.yubikeys.declared_available, physical_proof: 'not_tested' },
      doctor: { digest: doc.digest, checked_at: doc.checked_at, expires_at: doc.expires_at, roster_sha256: doc.roster_sha256 } };
    save(ctx, l => { l.prerequisites = prerequisites; });
    return done(prerequisites);
  } },
  baseline: { name: 'baseline',
    observe: async ctx => (state(ctx).baseline ? done({ captured_at: state(ctx).baseline.captured_at }) : undefined),
    act: async ctx => {
      const zone = deployment(ctx).hosted_zone_id;
      const snap = await snapshot(ctx.aws, { hostedZoneId: zone });
      const captured_at = new Date(ctx.clock.now()).toISOString();
      save(ctx, l => { l.baseline = { snapshot: snap, captured_at }; l.hosted_zone_id = zone; });
      return done({ captured_at, counts: Object.fromEntries(Object.entries(snap).map(([k, v]) => [k, Object.keys(v).length])) });
    } },
  plan: { name: 'plan', observe: async ctx => (state(ctx).run_scope ? done({ digest: approval.scopeDigest(state(ctx).run_scope) }) : undefined), act: async ctx => {
    const d = deployment(ctx), l = state(ctx), runId = ctx.store.run.run_id, account = ctx.aws.config.account_id, region = ctx.aws.config.region;
    const rp = activeRelease(ctx); // the release resolved at preflight; tests substitute a synthetic template
    const bytes = await downloadPinned(rp.template_url, rp.template_sha256, ctx.fetch ?? fetch);
    const template = templateObject(bytes.toString());
    if (!createsPostgres(template)) return stopped('RELEASE_WITHOUT_PG_CREATE', `Release ${rp.release} cannot build PostgreSQL itself. This lab needs a release whose installation template has the PostgresDeployments parameter.`, { release: rp.release });
    const undeclared = templateIntrinsics(template).filter(f => !(rp.template_intrinsics ?? []).includes(f));
    requireThat(!undeclared.length, 'TEMPLATE_INTRINSIC_UNDECLARED', `The template uses ${undeclared.join(', ')}, which the workload role does not cover; update the release profile.`);
    const parameters = buyerParameters(template, { ...releaseProfile.fixed_parameters, DomainName: d.domain_name, HostedZoneId: d.hosted_zone_id,
      AllowedCidr: d.allowed_cidr, VpcId: d.vpc_id, PublicSubnetIds: d.public_subnet_ids.join(','), PrivateSubnetIds: d.private_subnet_ids.join(','),
      InternalZoneName: d.internal_zone_name ?? `lab-${runId.slice(0, 8)}.internal`, ImageId: l.prerequisites.ami, MarketplaceProductCode: releaseProfile.marketplace.product_code });
    const now = ctx.clock.now(), expires_at = new Date(now + d.ttl_minutes * 60000).toISOString(), deadline = new Date(now + d.ttl_minutes * 60000 + CLEANUP_GRACE_MS).toISOString();
    const hours = d.ttl_minutes / 60;
    const scope = {
      run_id: runId, minimum_physical_yubikeys: 2, expires_at: deadline, doctor: l.prerequisites.doctor ?? null,
      deployment: { principal: l.prerequisites.principal, account, region, release: rp.release, release_provenance: l.release?.provenance ?? null,
        carried: carriedSources(rp.release), template_url: rp.template_url, template_sha256: rp.template_sha256,
        template_contract: contractHash(template), ami: l.prerequisites.ami, product_code: releaseProfile.marketplace.product_code, parameters,
        control_template_sha256: sha(controlBody()), sweeper_template_sha256: sha(sweeperBody()), worker_zip_sha256: sha(workerZip()),
        stacks: [CONTROL_STACK, sweeperStackName(runId), workloadStackName(runId)], ttl_expires_at: expires_at,
        cost: { kind: 'estimate_not_cap', currency: 'USD', hours, lines: d.cost_lines, estimated_usd: Number(d.cost_lines.reduce((a, c) => a + c.hourly_usd * hours, 0).toFixed(2)) } },
      cleanup: { account, region, deadline, renewable: true, primary: 'labs down (DeleteStack)', backstop: `sweeper ${sweeperStackName(runId)} at ${expires_at}`,
        inventory_classes: ['workload stack resources', 'retained data volume, WAL bucket, audit log group (by name)', 'ACM validation CNAME', 'synthetic PostgreSQL and the account link (after their own approval)'],
        retained_by_name: releaseProfile.retained, exclusions: ['baseline resources', 'buyer hosted zone', 'network', 'other stacks', 'Marketplace subscription'] },
      product_configuration: { session_manager_first_run_secret_read: 'AppInstance of the approved workload stack', bastion_restarts_for_expired_token: 1,
        password_rotation: 'generated per run, OS secret store', domain_activation_restart: true },
    };
    save(ctx, x => { x.run_scope = scope; x.cleanup_scope = scope.cleanup; x.started_at = new Date(now).toISOString(); });
    return done({ digest: approval.scopeDigest(scope), estimated_usd: scope.deployment.cost.estimated_usd });
  } },
  approval: { name: 'approval', act: async ctx => approval.require(ctx, 'run', state(ctx).run_scope) ?? done({ digest: approval.scopeDigest(state(ctx).run_scope) }) },
  control: { name: 'control',
    observe: async ctx => {
      const s = await describe(ctx.aws, CONTROL_STACK);
      if (!s || s.StackStatus !== 'CREATE_COMPLETE' && s.StackStatus !== 'UPDATE_COMPLETE') return undefined;
      const out = Object.fromEntries((s.Outputs ?? []).map(o => [o.OutputKey, o.OutputValue]));
      if (!out.SweeperCfnRoleArn) return stopped('CONTROL_STACK_INCOMPATIBLE', 'An older labs-control stack exists without the sweeper service role. It is baseline and is not modified; remove it deliberately or choose another region.');
      if (out.ControlVersion !== CONTROL_VERSION) return stopped('CONTROL_STACK_INCOMPATIBLE', `The labs-control stack in this account is version ${out.ControlVersion ?? 'unknown'}; this lab needs ${CONTROL_VERSION}. The lab does not modify it: delete it deliberately (its evidence bucket keeps earlier runs), then run labs up again.`);
      const created = !(CONTROL_STACK in (state(ctx).baseline?.snapshot.stack ?? {}));
      save(ctx, l => { l.control = { stack_name: CONTROL_STACK, stack_id: s.StackId, bucket: out.BucketName, sweeper_cfn_role_arn: out.SweeperCfnRoleArn,
        role_name: out.SweeperCfnRoleArn.split('/').pop(), created_by_run: created }; });
      return done({ bucket: out.BucketName, created_by_run: created });
    },
    act: async ctx => {
      requireRun(ctx); await requireIdentity(ctx);
      const s = await describe(ctx.aws, CONTROL_STACK);
      if (!s) await ctx.aws.call('cloudformation', 'create-stack', { StackName: CONTROL_STACK, TemplateBody: controlBody(), Capabilities: ['CAPABILITY_NAMED_IAM'],
        OnFailure: 'DELETE', Tags: [{ Key: 'LabId', Value: 'LAB-001' }] });
      return waitStack(ctx, CONTROL_STACK, 'CREATE_COMPLETE', 'control');
    } },
  sweeper: { name: 'sweeper',
    observe: async ctx => { const s = await describe(ctx.aws, sweeperStackName(ctx.store.run.run_id)); return s?.StackStatus === 'CREATE_COMPLETE' && state(ctx).sweeper?.stack_id ? done({ stack_id: s.StackId }) : undefined; },
    act: async ctx => {
      const l = requireRun(ctx); await requireIdentity(ctx);
      const runId = ctx.store.run.run_id, name = sweeperStackName(runId), account = ctx.aws.config.account_id;
      const workloadRoleArn = `arn:aws:iam::${account}:role/labs-${runId}-workload-cfn`;
      if (!l.sweeper?.parameters) {
        const code = await publish(ctx.aws, l.control.bucket, runId, 'sweeper', workerZip(), 'zip');
        const manifest = buildManifest({ runId, account, region: ctx.aws.config.region, bucket: l.control.bucket, hostedZoneId: l.hosted_zone_id, workloadRoleArn,
          expiresAt: l.run_scope.deployment.ttl_expires_at, deadline: l.cleanup_scope.deadline,
          protectedDns: Object.keys(l.baseline.snapshot.dns).map(k => { const [name, type] = k.split('|'); return { name, type }; }) });
        const m = await publish(ctx.aws, l.control.bucket, runId, 'manifest', Buffer.from(JSON.stringify(manifest)), 'json');
        const parameters = sweeperParameters({ runId, bucket: l.control.bucket, code, manifest: m, hostedZoneId: l.hosted_zone_id, sweeperCfnRoleArn: l.control.sweeper_cfn_role_arn });
        save(ctx, x => { x.sweeper = { code, manifest: m, parameters, workload_role_arn: workloadRoleArn }; });
      }
      const sw = state(ctx).sweeper;
      const s = await describe(ctx.aws, name);
      if (!s) await ctx.aws.call('cloudformation', 'create-stack', { StackName: name, TemplateBody: sweeperBody(), Parameters: asList(sw.parameters), RoleARN: l.control.sweeper_cfn_role_arn,
        Capabilities: ['CAPABILITY_NAMED_IAM'], OnFailure: 'DELETE', Tags: [{ Key: 'LabId', Value: 'LAB-001' }, { Key: 'RunId', Value: runId }] });
      const out = await waitStack(ctx, name, 'CREATE_COMPLETE', 'sweeper');
      if (out.status === 'done') save(ctx, x => { x.sweeper.stack_id = out.result.stack_id; });
      return out;
    } },
  // Install and verify buyer-owned cleanup before paid launch (AGENTS.md).
  sweeper_verified: { name: 'sweeper_verified', act: async ctx => {
    const l = state(ctx), sw = l.sweeper;
    const proof = await verifySweeper(ctx.aws, { runId: ctx.store.run.run_id, bucket: l.control.bucket, code: sw.code, manifest: sw.manifest, parameters: sw.parameters });
    requireThat(proof.code_sha256 === lambdaCodeSha(workerZip()), 'SWEEPER_CODE_CHANGED', 'Worker hash changed.');
    save(ctx, x => { x.sweeper.proof = proof; });
    return done(proof);
  } },
  workload: { name: 'workload',
    observe: async ctx => {
      const s = await describe(ctx.aws, workloadStackName(ctx.store.run.run_id));
      if (s?.StackStatus !== 'CREATE_COMPLETE') return undefined;
      save(ctx, x => { x.workload = { stack_id: s.StackId }; });
      return done({ stack_id: s.StackId });
    },
    act: async ctx => {
      const l = requireRun(ctx); await requireIdentity(ctx);
      requireThat(l.sweeper?.proof?.verified, 'SWEEPER_NOT_VERIFIED', 'The sweeper must be verified before paid launch.');
      const runId = ctx.store.run.run_id, name = workloadStackName(runId), dep = l.run_scope.deployment;
      const ent = await entitlement(ctx);
      requireThat(ent.status === 'active', 'NO_ENTITLEMENT', 'Active Marketplace entitlement is required at launch.');
      let s = await describe(ctx.aws, name);
      if (!s) {
        const cs = await ctx.aws.call('cloudformation', 'create-change-set', { StackName: name, ChangeSetName: `labs-${runId.slice(0, 8)}`, ChangeSetType: 'CREATE',
          TemplateURL: dep.template_url, RoleARN: l.sweeper.workload_role_arn, Capabilities: ['CAPABILITY_NAMED_IAM'], Parameters: asList(dep.parameters),
          Tags: [{ Key: 'LabId', Value: 'LAB-001' }, { Key: 'RunId', Value: runId }, { Key: 'ExpiresAt', Value: dep.ttl_expires_at }] });
        save(ctx, x => { x.workload = { stack_id: cs.StackId }; });
        return pending('workload', { change_set: 'creating' });
      }
      if (state(ctx).workload?.stack_id !== s.StackId) save(ctx, x => { x.workload = { stack_id: s.StackId }; });
      if (s.StackStatus === 'REVIEW_IN_PROGRESS') {
        // By name: a run stopped right after asking for the change set still finds it.
        const changeSet = { StackName: s.StackId, ChangeSetName: `labs-${runId.slice(0, 8)}` };
        const cs = await ctx.aws.call('cloudformation', 'describe-change-set', changeSet);
        if (cs.Status === 'CREATE_PENDING' || cs.Status === 'CREATE_IN_PROGRESS') return pending('workload', { change_set: cs.Status });
        requireThat(cs.Status === 'CREATE_COMPLETE', 'CHANGE_SET_FAILED', 'The workload change set could not be created.');
        const t = await ctx.aws.call('cloudformation', 'get-template', changeSet);
        // DescribeChangeSet returns parameters in its own order and no role; the role is on the review stack.
        const approvedParams = Object.fromEntries(Object.entries(dep.parameters).map(([k, v]) => [k, String(v)]));
        requireThat(contractHash(templateObject(t.TemplateBody)) === dep.template_contract && contractHash(asMap(cs.Parameters)) === contractHash(approvedParams) &&
          s.RoleARN === l.sweeper.workload_role_arn && !(cs.NotificationARNs ?? []).length && !(cs.RollbackConfiguration?.RollbackTriggers ?? []).length,
          'CHANGE_SET_DIFFERS', 'The change set differs from the approved template, parameters, role or notification targets.');
        // Nothing is created before the cleanup may delete this stack's backup bucket, and only that one.
        const sw = state(ctx).sweeper, bucket = walBucket(s.StackId);
        if (sw.parameters.WalBucket !== bucket) {
          const next = { ...sw, parameters: { ...sw.parameters, WalBucket: bucket } };
          const result = await rearm(ctx.aws, { runId, bucket: l.control.bucket, roleArn: l.control.sweeper_cfn_role_arn, previous: sw, next, pollMs: ctx.pollMs ?? 10000 });
          if (!result.applied) return stopped('WORKLOAD_REARM_FAILED', 'The cleanup kept its previous settings; nothing was created.', { proof: result.proof });
          save(ctx, x => { x.sweeper = { ...next, proof: result.proof }; });
        }
        await ctx.aws.call('cloudformation', 'execute-change-set', changeSet);
        return pending('workload', { executing: true });
      }
      return waitStack(ctx, name, 'CREATE_COMPLETE', 'workload');
    } },
  bound: { name: 'bound', act: async ctx => {
    const l = state(ctx), s = await describe(ctx.aws, l.workload.stack_id);
    const out = Object.fromEntries((s.Outputs ?? []).map(o => [o.OutputKey, o.OutputValue]));
    const resources = (await ctx.aws.call('cloudformation', 'list-stack-resources', { StackName: s.StackId })).StackResourceSummaries ?? [];
    const app = resources.find(r => r.LogicalResourceId === 'AppInstance' && r.ResourceType === 'AWS::EC2::Instance');
    requireThat(app?.PhysicalResourceId && out.ConsoleUrl, 'WORKLOAD_OUTPUTS_MISSING', 'Workload has no AppInstance or ConsoleUrl.');
    const binding = { stack_id: s.StackId, instance_id: app.PhysicalResourceId, console_origin: out.ConsoleUrl.replace(/\/$/, '') };
    save(ctx, x => { x.workload = { ...x.workload, ...binding }; });
    // CREATE_COMPLETE precedes the app serving: wait until the console target group is healthy (other listeners, such as delivery, may start only after setup).
    const groups = resources.filter(r => r.ResourceType === 'AWS::ElasticLoadBalancingV2::TargetGroup' && r.LogicalResourceId === releaseProfile.console_target_group).map(r => r.PhysicalResourceId);
    const states = (await Promise.all(groups.map(arn => ctx.aws.call('elbv2', 'describe-target-health', { TargetGroupArn: arn }))))
      .flatMap(h => (h.TargetHealthDescriptions ?? []).map(d => d.TargetHealth?.State));
    if (!states.length || states.some(x => x !== 'healthy')) {
      const since = Date.parse(s.LastUpdatedTime ?? s.CreationTime);
      if (ctx.clock.now() - since > APP_BOOT_MS) return stopped('CONSOLE_NOT_HEALTHY', 'Console targets are not healthy long after the workload completed; run labs down.', { states });
      return pending('bound', { console_targets: states });
    }
    return done(binding);
  } },
};

// ---- synthetic PostgreSQL: Bastion builds it through the AWS account link ----
const linkFile = ctx => path.join(ctx.store.dir, 'aws-link-template.yaml');
const PG_WORKING = ['CREATE_IN_PROGRESS', 'UPDATE_IN_PROGRESS', 'UPDATE_COMPLETE_CLEANUP_IN_PROGRESS'];
const PG_READY = ['CREATE_COMPLETE', 'UPDATE_COMPLETE'];

// The sweeper learns the link and the domain before the link exists, so nothing Bastion builds is ever unknown to it.
async function armSweeper(ctx) {
  const l = state(ctx), runId = ctx.store.run.run_id, armed = approval.scopeDigest(l.link_scope);
  if (l.link.armed_scope === armed) return undefined;
  const manifest = buildManifest({ runId, account: ctx.aws.config.account_id, region: ctx.aws.config.region, bucket: l.control.bucket, hostedZoneId: l.hosted_zone_id,
    workloadRoleArn: l.sweeper.workload_role_arn, expiresAt: l.run_scope.deployment.ttl_expires_at, deadline: l.cleanup_scope.deadline,
    protectedDns: Object.keys(l.baseline.snapshot.dns).map(k => { const [name, type] = k.split('|'); return { name, type }; }), link: l.link });
  const m = await publish(ctx.aws, l.control.bucket, runId, 'manifest', Buffer.from(JSON.stringify(manifest)), 'json');
  const next = { code: l.sweeper.code, manifest: m, parameters: sweeperParameters({ runId, bucket: l.control.bucket, code: l.sweeper.code, manifest: m, hostedZoneId: l.hosted_zone_id,
    sweeperCfnRoleArn: l.control.sweeper_cfn_role_arn, domain: l.link.domain, workloadStackId: l.workload.stack_id }) };
  const result = await rearm(ctx.aws, { runId, bucket: l.control.bucket, roleArn: l.control.sweeper_cfn_role_arn, previous: l.sweeper, next, pollMs: ctx.pollMs ?? 10000 });
  if (!result.applied) return stopped('LINK_REARM_FAILED', 'The sweeper kept its previous manifest; the account link was not created.', { proof: result.proof });
  save(ctx, x => { x.sweeper = { ...x.sweeper, ...next, proof: result.proof }; x.link.armed_scope = armed; });
  return undefined;
}

Object.assign(upSteps, {
  link_plan: { name: 'link_plan',
    observe: async ctx => (state(ctx).link_scope ? done({ digest: approval.scopeDigest(state(ctx).link_scope) }) : undefined),
    act: async ctx => {
      const l = state(ctx), runId = ctx.store.run.run_id, account = ctx.aws.config.account_id, region = ctx.aws.config.region;
      requireThat(l.domain_uuid, 'DOMAIN_NOT_BOUND', 'Bind the evaluation domain first with labs up --domain <uuid>.');
      const s = await describe(ctx.aws, l.workload.stack_id), out = Object.fromEntries((s.Outputs ?? []).map(o => [o.OutputKey, o.OutputValue]));
      const hosts = { address: out.InternalAppAddress ?? null, security_group: out.BastionClientSecurityGroupId ?? null };
      if (!ctx.linkTemplate) {
        expectPerson(ctx.store, { key: 'aws_link_create', step: 'link_plan', role: 'SECURITY_ADMIN', what: 'AWS account link for this account' });
        return waitingHuman('SECURITY_ADMIN', 'link this AWS account in the console and download the link template; the agent passes the file with labs up --link-template <file>', { person_only: true, account, postgresql_hosts: hosts });
      }
      const contract = linkContract(ctx.linkTemplate, { domain: l.domain_uuid });
      const zone = ((await ctx.aws.call('cloudformation', 'list-stack-resources', { StackName: s.StackId })).StackResourceSummaries ?? [])
        .filter(r => r.ResourceType === 'AWS::Route53::HostedZone' && r.PhysicalResourceId);
      requireThat(zone.length === 1, 'INTERNAL_ZONE_MISSING', 'The workload stack has no single private hosted zone for the database name.');
      const now = ctx.clock.now();
      const scope = { kind: 'link', run_id: runId, account, region, principal: l.run_scope.deployment.principal, minimum_physical_yubikeys: 2, stack: linkStackName(runId), template_sha256: contract.template_sha256, resources: contract.resources,
        parameters: { DeployPolicyArns: LINK_DEPLOY_POLICY, HostedZoneId: zone[0].PhysicalResourceId.split('/').pop() }, stack_role: linkRoleArn(account, runId),
        lets_bastion: 'create, change and delete PostgreSQL stacks named bastion-pg-* in this account; each one only after a Domain Admin reads its change set and approves it with a security key',
        domain: contract.domain, database: 'synthetic payments only',
        cleanup: { deadline: l.cleanup_scope.deadline, order: ['PostgreSQL stacks of this domain', 'their retained data volume and backup bucket', 'the link stack'], by: 'labs down, or the sweeper at the TTL' },
        expires_at: l.run_scope.deployment.ttl_expires_at };
      requireThat(Date.parse(scope.expires_at) > now, 'RUN_TTL_EXPIRED', 'The run is past its TTL; run labs down.');
      fs.writeFileSync(linkFile(ctx), ctx.linkTemplate, { mode: 0o600 });
      save(ctx, x => { x.link_scope = scope; x.link = { domain: contract.domain, stack_name: scope.stack, stack_role_arn: scope.stack_role, template_sha256: contract.template_sha256,
        service_role_arn: `arn:aws:iam::${account}:role/${contract.service_role_name}` }; });
      return done({ digest: approval.scopeDigest(scope) });
    } },
  link_approval: { name: 'link_approval', act: async ctx => approval.require(ctx, 'link', state(ctx).link_scope) ?? done({ digest: approval.scopeDigest(state(ctx).link_scope) }) },
  link_stack: { name: 'link_stack', act: async ctx => {
    const l = requireRun(ctx), scope = l.link_scope, runId = ctx.store.run.run_id;
    let s = await describe(ctx.aws, scope.stack);
    if (!s) {
      await requireIdentity(ctx);
      requireThat(approval.approved(ctx, 'link', scope), 'APPROVAL_REQUIRED', 'The account link approval is missing, expired or no longer matches.');
      const blocked = await armSweeper(ctx); if (blocked) return blocked;
      const body = fs.readFileSync(linkFile(ctx), 'utf8');
      requireThat(sha(Buffer.from(body)) === scope.template_sha256, 'LINK_TEMPLATE_CHANGED', 'The saved link template differs from the approved one.');
      await ctx.aws.call('cloudformation', 'create-stack', { StackName: scope.stack, TemplateBody: body, Parameters: asList(scope.parameters), RoleARN: scope.stack_role, Capabilities: ['CAPABILITY_NAMED_IAM'],
        Tags: [{ Key: 'LabId', Value: 'LAB-001' }, { Key: 'RunId', Value: runId }] });
      return pending('link_stack', { creating: scope.stack });
    }
    requireThat(asMap(s.Tags?.map(t => ({ ParameterKey: t.Key, ParameterValue: t.Value }))).RunId === runId && s.RoleARN === scope.stack_role, 'LINK_OWNERSHIP_CHANGED', 'The link stack is not this run\'s.');
    const waited = await waitStack(ctx, scope.stack, 'CREATE_COMPLETE', 'link_stack');
    if (waited.status !== 'done') return waited;
    s = await describe(ctx.aws, scope.stack);
    const outputs = Object.fromEntries((s.Outputs ?? []).map(o => [o.OutputKey, o.OutputValue]));
    requireThat(LINK_OUTPUTS.every(o => outputs[o]), 'LINK_OUTPUTS_MISSING', 'The link stack returned no complete set of outputs.');
    const file = path.join(ctx.store.dir, 'aws-link-outputs.txt');
    fs.writeFileSync(file, Object.entries(outputs).map(([k, v]) => `${k}\t${v}`).join('\n') + '\n', { mode: 0o600 });
    save(ctx, x => { x.link.stack_id = s.StackId; });
    return done({ stack_id: s.StackId, outputs_file: path.basename(file) });
  } },
  // Read-only: Bastion creates the stack. A Domain Admin asked for it and approves its change set with a key.
  pg_create: { name: 'pg_create', act: async ctx => {
    const stacks = await pgStacks(ctx.aws, state(ctx).link);
    if (stacks.length > 1) return stopped('PG_STACKS_MORE_THAN_ONE', 'This lab uses one PostgreSQL deployment. Ask the Domain Admin to cancel or delete the extra one in the console.', { stacks: stacks.map(s => s.name) });
    const [s] = stacks;
    if (!s) {
      expectPerson(ctx.store, { key: 'aws_link_outputs', step: 'pg_create', role: 'SECURITY_ADMIN', what: 'paste the link outputs and check the link' });
      expectPerson(ctx.store, { key: 'aws_link_activate', step: 'pg_create', role: 'DOMAIN_ADMIN', what: 'activate the account link with a security key' });
      expectPerson(ctx.store, { key: 'pg_stack_create', step: 'pg_create', role: 'DOMAIN_ADMIN', what: 'create the PostgreSQL deployment' });
      return waitingHuman('DOMAIN_ADMIN', 'after the Security Admin pasted the link outputs and pressed Check: activate the link with your key, then create the PostgreSQL deployment named payments', { person_only: true, outputs_file: 'aws-link-outputs.txt' });
    }
    if (s.status === 'REVIEW_IN_PROGRESS') {
      expectPerson(ctx.store, { key: `pg_stack_approve:${s.run}`, step: 'pg_create', role: 'DOMAIN_ADMIN', what: 'approve the PostgreSQL change set with a security key' });
      return waitingHuman('DOMAIN_ADMIN', 'read the prepared change in the console and approve it with your key; your approval also covers the new host\'s enrollment', { person_only: true, stack: s.name });
    }
    if (PG_WORKING.includes(s.status)) return pending('pg_create', { stack: s.name, status: s.status });
    if (!PG_READY.includes(s.status)) return stopped('PG_STACK_FAILED', `CloudFormation ended the PostgreSQL stack in ${s.status}. Its reason is in the console; delete it there, or run labs down.`, { stack: s.name, status: s.status });
    const resources = await pgStackResources(ctx.aws, s.stack_id);
    save(ctx, x => { x.pg = { stack_id: s.stack_id, name: s.name, resources }; });
    return done({ stack: s.name, resources: resources.length });
  } },
});

// Evaluation report. `passed` only when every required case passed and no case failed on an
// identified Marketplace release; missing evidence stays not_tested, and an optional case left so is named.
Object.assign(upSteps, {
  report: { name: 'report', act: async ctx => {
    const l = state(ctx), v = ctx.store.read(), ids = ctx.store.run.cases.map(c => c.id);
    // An agent submit on a person-only control invalidates every case: separation of duties was not exercised.
    const violations = personOnlyViolations(ctx.store), ledger = personOnlyLedger(ctx.store);
    const cases = Object.fromEntries(ids.map(id => [id, violations.length ? 'invalid' : v.cases?.[id]?.result ?? 'not_tested']));
    const report = { schema: 'labs-one-command-report/1', run_id: ctx.store.run.run_id, lab: 'LAB-001', minimum_physical_yubikeys: 2,
      release: l.run_scope?.deployment.release, template_sha256: l.run_scope?.deployment.template_sha256, account: l.prerequisites?.account, region: l.prerequisites?.region,
      prerequisites: l.prerequisites, physical_key_proof: 'only as server-confirmed key interactions below; never simulated',
      key_interactions: (v.key_interactions ?? []).length, cases,
      ...evaluate(cases),
      person_only: { expected_submits: ledger.entries.length, refused_agent_attempts: ledger.refused_agent_attempts, agent_person_only_submits: ledger.agent_person_only_submits,
        attribution: 'from the agent action log' },
      blockers: Object.values(l.console?.blockers ?? {}), pg: l.pg?.resources ? { resources: l.pg.resources.length } : 'not_created',
      cleanup: 'pending: run labs down (full restore by default)', subscription: 'buyer_managed', generated_at: new Date(ctx.clock.now()).toISOString() };
    const file = `${ctx.store.dir}/report.json`;
    fs.writeFileSync(file, JSON.stringify(report, null, 2), { mode: 0o600 });
    return { ...done({ report: file, evaluation: report.evaluation, optional_not_tested: report.optional_not_tested }), report: file };
  } },
});
