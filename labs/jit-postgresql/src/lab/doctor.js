// `labs doctor`: prerequisites checked before any AWS write.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
//
// Read-only. Locally it runs fixed version commands; in AWS it makes only
// Describe/Get/List calls and one IAM policy simulation. Each check reports
// pass, fail, warn or not_checked with a one-line fix. Any fail blocks the run:
// `labs up` refuses to start without a passing, unexpired doctor result for
// the same config, and binds its digest into the run approval.
//
// Declared YubiKeys are not proof: physical keys are proven only at the real
// product ceremonies. The result records role names the buyer entered, never
// key serials or secrets.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { requireThat, sha } from '../adapters/state.js';
import { digest, validate } from '../labs.js';
import { READ_OPS, WRITE_OPS } from './aws.js';
import { chromePath } from './console.js';
import { entitlement } from './up.js';
import { releaseProfile } from './sweeper.js';
import { workloadPolicy } from '../sweeper/templates.js';
import { loadExpectations } from './expectations.js';
import { releaseChoice, resolveRelease, downloadTemplate } from './release.js';
import { templateObject, createsPostgres } from './template.js';
import { bucketReady } from './object-lock.js';

export const DOCTOR_TTL_MS = 24 * 3600000;
const DN_MAX = 46; // domain CA common name "Bastion Domain CA <DN>" must fit 64 characters
// Minutes people are needed: deployment and owner
// setup, domain and identities, PostgreSQL creation, cases, the grace after the JIT-07 window (the release minimum is
// added to it) and the buyer's review. The agent tears everything down alone afterwards.
export const PLANNED_MINUTES = { deploy_and_setup: 25, domain_and_identities: 30, postgres_create: 35, cases: 25, expiry_grace: 5, review: 10 };
export const TEARDOWN_MINUTES = 35;
const ROLES = ['INSTALLATION_OWNER', 'DOMAIN_ADMIN', 'SECURITY_ADMIN', 'KEY_ADMIN', 'DBA_DIAGNOSTICS'];
// Duties that must be held by different people.
const SEPARATED = [['DOMAIN_ADMIN', 'DBA_DIAGNOSTICS', 'the approver cannot be the requester'], ['SECURITY_ADMIN', 'DBA_DIAGNOSTICS', 'the revoker cannot be the beneficiary']];

const check = (category, name, result, fix, detail = {}) => ({ category, name, result, ...(result === 'pass' ? {} : { fix }), ...detail });
const version = (text, re) => (String(text).match(re) ?? [])[1];
const atLeast = (v, min) => { if (!v) return false; const a = v.split('.').map(Number), b = min.split('.').map(Number);
  for (let i = 0; i < b.length; i++) { if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) > b[i]; } return true; };
const defaultExec = (cmd, args) => execFileSync(cmd, args, { timeout: 15000, encoding: 'utf8', maxBuffer: 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
  env: { ...process.env, AWS_PAGER: '', AWS_CLI_AUTO_PROMPT: 'off' } });

// ---- local tools --------------------------------------------------------------
export function localChecks({ exec = defaultExec, platform = process.platform, nodeVersion = process.versions.node, exists = fs.existsSync } = {}) {
  const out = [];
  const tool = (name, min, cmd, args, re, fix) => {
    let v; try { v = version(exec(cmd, args), re); } catch { /* missing */ }
    out.push(check('local_tools', name, atLeast(v, min) ? 'pass' : 'fail', fix, { found: v ?? null, minimum: min }));
  };
  out.push(check('local_tools', 'node', atLeast(nodeVersion, '22.0') ? 'pass' : 'fail', 'Install Node.js 22 or later.', { found: nodeVersion, minimum: '22.0' }));
  tool('python', '3.12', 'python3', ['--version'], /Python (\d+\.\d+(?:\.\d+)?)/, 'Install Python 3.12 or later as python3.');
  tool('aws_cli', '2.0', 'aws', ['--version'], /aws-cli\/(\d+\.\d+(?:\.\d+)?)/, 'Install AWS CLI v2.');
  tool('session_manager_plugin', '1.0', 'session-manager-plugin', ['--version'], /(\d+\.\d+(?:\.\d+)*)/, 'Install the AWS Session Manager plugin; first-run secrets are read through it.');
  const chrome = chromePath(platform);
  let chromeOk = false;
  try { chromeOk = path.isAbsolute(chrome) ? exists(chrome) : !!version(exec(chrome, ['--version']), /(\d+\.\d+)/); } catch { /* missing */ }
  out.push(check('local_tools', 'chrome', chromeOk ? 'pass' : 'fail', 'Install Google Chrome, or set LABS_CHROME to its path. Each actor gets a private lab window.'));
  let store = false;
  try { if (platform === 'darwin') { exec('security', ['list-keychains']); store = true; } else if (platform === 'linux') { exec('which', ['secret-tool']); store = true; } } catch { /* missing */ }
  out.push(check('local_tools', 'secret_store', store ? 'pass' : 'fail', 'Use macOS Keychain or a Linux Secret Service (secret-tool); generated actor passwords live there, never in files.'));
  return out;
}

// ---- configuration (no AWS) ------------------------------------------------------
const ipv4 = s => { const m = String(s).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
  if (!m || m.slice(1, 5).some(o => Number(o) > 255) || (m[5] !== undefined && Number(m[5]) > 32)) return null;
  return { n: m.slice(1, 5).reduce((a, o) => a * 256 + Number(o), 0), bits: m[5] === undefined ? 32 : Number(m[5]) }; };
export const cidrContains = (cidr, ip) => { const c = ipv4(cidr), a = ipv4(ip); if (!c || !a) return false;
  const size = 2 ** (32 - c.bits); return Math.floor(c.n / size) === Math.floor(a.n / size); };

export function configChecks(config, { runPrefixLength = 8 } = {}) {
  const d = config.deployment, out = [];
  if (!d) return [check('network', 'deployment_config', 'fail', 'Add a deployment section to the evaluation config (zone, domain, network, CIDR, TTL, cost lines).')];
  const c = ipv4(d.allowed_cidr);
  out.push(check('network', 'allowed_cidr', c && c.bits >= 8 && !(c.n === 0 && c.bits === 0) ? 'pass' : 'fail',
    'Use a valid IPv4 CIDR no wider than /8 that contains your egress address; never 0.0.0.0/0.', { value: d.allowed_cidr }));
  const zone = d.internal_zone_name ?? `lab-${'x'.repeat(runPrefixLength)}.internal`;
  const dn = d.customer_domain_dn;
  if (dn) out.push(check('network', 'customer_domain_dn', (dn === zone || dn.endsWith('.' + zone)) && dn.length <= DN_MAX ? 'pass' : 'fail',
    `The customer domain DN must be under the private zone ${zone} and at most ${DN_MAX} characters; it cannot change later.`, { length: dn.length, zone }));
  else out.push(check('network', 'customer_domain_dn', zone.length + 2 <= DN_MAX ? 'warn' : 'fail',
    `Choose the customer domain DN in the console under ${zone}, at most ${DN_MAX} characters (or set deployment.customer_domain_dn to check it now).`, { zone_length: zone.length }));
  return out;
}

// ---- people and time ------------------------------------------------------------
export function peopleChecks(roster, config, { now, expectations }) {
  const out = [];
  if (!roster) return [check('people', 'roster', 'fail', 'Write a roster (labs doctor --roster <file>) naming one person per role, their YubiKeys and the agreed time window.')];
  try { validate('roster', roster); } catch (e) { return [check('people', 'roster', 'fail', `Fix the roster: ${e.message}`)]; }
  out.push(check('people', 'roster', 'pass'));
  const p = roster.people, name = r => p[r]?.name?.trim().toLowerCase();
  const unnamed = ROLES.filter(r => !name(r));
  out.push(check('people', 'named_person_per_role', unnamed.length ? 'fail' : 'pass', `Name a person for: ${unnamed.join(', ')}.`, { roles: ROLES.length }));
  const ownerKeys = p.INSTALLATION_OWNER?.physical_yubikeys ?? 0;
  out.push(check('people', 'owner_two_yubikeys', ownerKeys >= 2 ? 'pass' : 'fail',
    'The installation owner needs two physical Bastion-compatible YubiKeys for setup and unlock. Every lab requires at least two.', { declared: ownerKeys, minimum: 2 }));
  const keyless = ROLES.filter(r => r !== 'INSTALLATION_OWNER' && (p[r]?.physical_yubikeys ?? 0) < 1);
  const total = ROLES.reduce((a, r) => a + (p[r]?.physical_yubikeys ?? 0), 0);
  out.push(check('people', 'actor_keys', keyless.length ? 'fail' : 'pass', `Each administrator enrols their own key; missing for: ${keyless.join(', ')}.`,
    { declared_total: total, physical_proof: 'at product ceremonies only' }));
  out.push(check('people', 'config_declares_keys', (config.yubikeys?.declared_available ?? 0) >= Math.max(2, ownerKeys) ? 'pass' : 'fail',
    'The evaluation config must declare at least two compatible YubiKeys (and at least the owner\'s count).'));
  const clashes = SEPARATED.filter(([a, b]) => name(a) && name(a) === name(b)).map(([a, b, why]) => `${a}/${b}: ${why}`);
  const cert = roster.certificate;
  if (cert && name(cert.issuer_role) && name(cert.issuer_role) === name(cert.installer_role)) clashes.push('certificate issuer/installer: two different people');
  out.push(check('people', 'separation_of_duties', clashes.length ? 'fail' : 'pass', `Give these duties to different people: ${clashes.join('; ')}.`));
  out.push(check('people', 'certificate_roles', cert ? 'pass' : 'warn', 'Name which roles issue and install the PostgreSQL certificate (two different people).'));
  // Time: everyone confirmed, the window fits the plan, and the TTL covers it.
  const w = roster.window ?? {}, start = Date.parse(w.start), end = Date.parse(w.end);
  const expiry = expectations?.window?.min_minutes ?? null;
  const planned = Object.values(PLANNED_MINUTES).reduce((a, b) => a + b, 0) + (expiry ?? 0);
  const length = (end - start) / 60000;
  out.push(check('time', 'everyone_confirmed', w.all_confirmed === true ? 'pass' : 'fail', 'Confirm with every named person that they are available for the whole window.'));
  out.push(check('time', 'window_not_past', Number.isFinite(end) && end > now ? 'pass' : 'fail', 'Pick a window that has not ended.'));
  out.push(check('time', 'window_fits_plan', expiry === null ? 'not_checked' : Number.isFinite(length) && length >= planned ? 'pass' : 'fail',
    expiry === null ? 'No expectations file for this release: the JIT-07 expiry wait is unknown.' : `Plan at least ${planned} minutes (includes the ${expiry}-minute JIT-07 expiry wait). People are not needed for the teardown after it, about ${TEARDOWN_MINUTES} minutes.`,
    { window_minutes: Number.isFinite(length) ? Math.round(length) : null, planned_minutes: planned, teardown_minutes: TEARDOWN_MINUTES }));
  const ttl = config.deployment?.ttl_minutes;
  out.push(check('time', 'ttl_covers_window', ttl && Number.isFinite(length) && ttl >= length ? 'pass' : 'fail',
    'Set deployment.ttl_minutes to at least the window length; the scheduled cleanup fires at TTL.', { ttl_minutes: ttl ?? null }));
  return out;
}

// ---- AWS (read-only) ---------------------------------------------------------------
// IAM actions the run principal needs, derived from the runner's own AWS allowlist.
const SERVICE = { s3api: 's3', 'marketplace-agreement': 'aws-marketplace', elbv2: 'elasticloadbalancing' };
const SPECIAL = { 'sts/get-caller-identity': null, 'iam/simulate-principal-policy': null, 's3api/list-objects-v2': 's3:ListBucket', 's3api/list-object-versions': 's3:ListBucketVersions',
  's3api/list-buckets': 's3:ListAllMyBuckets', 's3api/get-bucket-encryption': 's3:GetEncryptionConfiguration', 's3api/delete-objects': 's3:DeleteObjectVersion',
  's3api/put-bucket-lifecycle-configuration': 's3:PutLifecycleConfiguration' };
export const iamAction = op => { if (op in SPECIAL) return SPECIAL[op]; const [svc, name] = op.split('/');
  return `${SERVICE[svc] ?? svc}:${name.split('-').map(w => w[0].toUpperCase() + w.slice(1)).join('')}`; };
export const PRINCIPAL_ACTIONS = [...new Set([...READ_OPS, ...WRITE_OPS].map(iamAction).filter(Boolean)
  .concat(['s3:PutObject', 's3:GetObject', 'lambda:InvokeFunction', 'ssm:StartSession', 'iam:PassRole']))].sort();

const roleArn = async (aws, arn) => {
  const m = arn.match(/^arn:aws[a-z-]*:sts::(\d{12}):assumed-role\/([^/]+)\//);
  if (!m) return arn;
  return (await aws.call('iam', 'get-role', { RoleName: m[2] })).Role.Arn;
};
async function safe(fn, onError) { try { return await fn(); } catch (e) { return onError(e.code ?? 'AWS_OPERATION_FAILED'); } }

export async function awsChecks(config, { aws, now, fetchIp, fetcher = fetch, readTemplate = rp => downloadTemplate(rp, fetcher) }) {
  const out = [], d = config.deployment ?? {};
  const id = await safe(() => aws.identity(), code => ({ error: code }));
  if (id.error) {
    out.push(check('aws', 'identity', 'fail', `The resolved AWS identity is not usable for account ${config.aws.account_id} (${id.error}). Use the configured profile or SSO session.`));
    return { checks: out, identity: null };
  }
  out.push(check('aws', 'identity', 'pass', null, { account: id.Account, region: config.aws.region }));
  const ent = await safe(() => entitlement({ aws, clock: { now: () => now } }), code => ({ status: 'error', code }));
  out.push(check('aws', 'marketplace_entitlement', ent.status === 'active' ? 'pass' : 'fail',
    'The buyer subscribes to Bastion on AWS Marketplace and accepts its terms; the agent never does.', { status: ent.status }));
  // The release the run will evaluate (config bastion.release): pinned, latest or exact, resolved the same way labs up does.
  let resolved = null;
  try {
    resolved = await resolveRelease(releaseChoice(config), { aws, region: config.aws.region, fetcher });
    out.push(check('aws', 'release_resolved', 'pass', null, { choice: resolved.provenance.choice, release: resolved.provenance.release, source: resolved.provenance.source }));
  } catch (e) {
    out.push(check('aws', 'release_resolved', 'fail', e.code ? e.message : 'The configured Bastion release could not be resolved.', { code: e.code ?? 'RELEASE_UNRESOLVED', ...(e.details ?? {}) }));
  }
  // Bastion builds this lab's PostgreSQL itself; a release that cannot is refused before anything is written.
  if (resolved) {
    const creates = await safe(async () => createsPostgres(templateObject((await readTemplate(resolved.profile)).toString())), () => null);
    out.push(check('aws', 'release_creates_postgres', creates ? 'pass' : 'fail', creates === null ? 'The release\'s installation template could not be read.'
      : `Release ${resolved.profile.release} cannot build PostgreSQL itself; choose a release whose installation template has the PostgresDeployments parameter.`, { release: resolved.profile.release }));
  }
  const release = resolved?.profile.release ?? null, ami = resolved?.provenance.ami ?? null;
  if (resolved && !ami) out.push(check('aws', 'release_in_region', 'fail', `Release ${release} has no Marketplace image recorded for ${config.aws.region}; choose a supported region.`));
  else if (ami) {
    const image = await safe(async () => (await aws.call('ec2', 'describe-images', { ImageIds: [ami] })).Images?.[0], () => null);
    out.push(check('aws', 'release_in_region', image?.State === 'available' && image.ProductCodes?.some(p => p.ProductCodeId === releaseProfile.marketplace.product_code) ? 'pass' : 'fail',
      `The release ${release} image is not available with the expected product code in this region.`, { release }));
  }
  // Permissions: simulate the runner's action set for this principal.
  const sim = await safe(async () => {
    const r = await aws.call('iam', 'simulate-principal-policy', { PolicySourceArn: await roleArn(aws, id.Arn), ActionNames: PRINCIPAL_ACTIONS });
    return (r.EvaluationResults ?? []).filter(x => x.EvalDecision !== 'allowed').map(x => x.EvalActionName);
  }, code => ({ error: code }));
  if (sim.error) out.push(check('aws', 'principal_permissions', 'not_checked', `Could not simulate permissions (${sim.error}); allow iam:SimulatePrincipalPolicy or compare the principal with the actions this check names in PRINCIPAL_ACTIONS (src/lab).`));
  else out.push(check('aws', 'principal_permissions', sim.length ? 'fail' : 'pass', `Grant the run principal: ${sim.slice(0, 12).join(', ')}${sim.length > 12 ? ', …' : ''}.`,
    { simulated: PRINCIPAL_ACTIONS.length, denied: sim.length }));
  const role = JSON.stringify(workloadPolicy());
  out.push(check('aws', 'workload_role_covers_template', role.includes('ec2:DescribeAvailabilityZones') ? 'pass' : 'fail',
    'The generated workload role must cover the template intrinsics (Fn::GetAZs needs ec2:DescribeAvailabilityZones).'));
  out.push(check('aws', 'service_quotas', 'not_checked', 'This check does not read quotas; a quota stop rolls the stack back and labs down restores the account.'));
  const residue = await safe(async () => ((await aws.call('cloudformation', 'list-stacks', { StackStatusFilter: ['CREATE_COMPLETE', 'UPDATE_COMPLETE', 'ROLLBACK_COMPLETE', 'CREATE_IN_PROGRESS', 'DELETE_FAILED', 'UPDATE_ROLLBACK_COMPLETE'] })).StackSummaries ?? [])
    .map(s => s.StackName).filter(n => /^labs-[0-9a-f-]{36}-/.test(n)), () => null);
  out.push(check('aws', 'no_earlier_run_residue', residue === null ? 'not_checked' : residue.length ? 'fail' : 'pass',
    `Finish the earlier run with labs down (or wait for its scheduled cleanup): ${(residue ?? []).join(', ')}.`, { stacks: residue?.length ?? null }));
  // Network.
  if (d.hosted_zone_id) {
    const zone = await safe(async () => (await aws.call('route53', 'get-hosted-zone', { Id: d.hosted_zone_id })).HostedZone, () => null);
    const zoneName = zone?.Name?.replace(/\.$/, '');
    out.push(check('network', 'hosted_zone', zone && !zone.Config?.PrivateZone ? 'pass' : 'fail', 'Use an existing public hosted zone in this account.'));
    out.push(check('network', 'console_hostname_in_zone', zoneName && (d.domain_name === zoneName || d.domain_name.endsWith('.' + zoneName)) ? 'pass' : 'fail',
      'deployment.domain_name must be inside the hosted zone.'));
    if (zone) {
      const taken = await safe(async () => ((await aws.call('route53', 'list-resource-record-sets', { HostedZoneId: d.hosted_zone_id, StartRecordName: d.domain_name, MaxItems: '1' })).ResourceRecordSets ?? [])
        .some(r => r.Name.replace(/\.$/, '') === d.domain_name), () => null);
      out.push(check('network', 'console_hostname_free', taken === null ? 'not_checked' : taken ? 'fail' : 'pass', `${d.domain_name} already has a record; choose an unused name.`));
    }
  }
  if (d.vpc_id) {
    const vpc = await safe(async () => (await aws.call('ec2', 'describe-vpcs', { VpcIds: [d.vpc_id] })).Vpcs?.[0], () => null);
    out.push(check('network', 'vpc', vpc?.State === 'available' ? 'pass' : 'fail', `VPC ${d.vpc_id} is not available in ${config.aws.region}.`));
    const ids = [...(d.public_subnet_ids ?? []), ...(d.private_subnet_ids ?? [])];
    const subnets = await safe(async () => (await aws.call('ec2', 'describe-subnets', { SubnetIds: ids })).Subnets ?? [], () => []);
    const inVpc = subnets.filter(s => s.VpcId === d.vpc_id), azs = new Set(inVpc.filter(s => d.public_subnet_ids.includes(s.SubnetId)).map(s => s.AvailabilityZone));
    out.push(check('network', 'subnets', inVpc.length === ids.length && azs.size >= 2 ? 'pass' : 'fail', 'All subnets must be in the VPC, with public subnets in at least two Availability Zones.',
      { found: inVpc.length, expected: ids.length, public_azs: azs.size }));
    const tables = await safe(async () => (await aws.call('ec2', 'describe-route-tables', { Filters: [{ Name: 'vpc-id', Values: [d.vpc_id] }] })).RouteTables ?? [], () => null);
    if (tables === null) out.push(check('network', 'public_subnet_internet_route', 'not_checked', 'Could not read route tables.'));
    else {
      const main = tables.find(t => t.Associations?.some(a => a.Main));
      const routeOf = sid => tables.find(t => t.Associations?.some(a => a.SubnetId === sid)) ?? main;
      const noIgw = (d.public_subnet_ids ?? []).filter(sid => !routeOf(sid)?.Routes?.some(r => r.DestinationCidrBlock === '0.0.0.0/0' && r.GatewayId?.startsWith('igw-')));
      out.push(check('network', 'public_subnet_internet_route', noIgw.length ? 'fail' : 'pass', `Public subnets need a 0.0.0.0/0 route to an internet gateway: ${noIgw.join(', ')}.`));
    }
  }
  const lock = config.evidence?.object_lock;
  if (lock) {
    const ready = await bucketReady(aws, lock.bucket);
    out.push(check('aws', 'object_lock_bucket', ready.ok ? 'pass' : 'fail', `Bucket ${lock.bucket}: ${ready.reason}. Use an existing bucket of your own with Object Lock and versioning; the lab never creates or changes it.`,
      { mode: lock.mode, retention_days: lock.retention_days }));
  }
  if (d.allowed_cidr && fetchIp) {
    const ip = await safe(fetchIp, () => null);
    out.push(check('network', 'cidr_contains_egress', ip === null ? 'not_checked' : cidrContains(d.allowed_cidr, ip) ? 'pass' : 'fail',
      'deployment.allowed_cidr must contain the address your browser reaches the console from.'));
  }
  return { checks: out, identity: id.Arn, release };
}

// Runs every check and returns the result with its digest and expiry.
export async function doctor({ config, roster, aws, now = Date.now(), local = localChecks, fetchIp, fetcher, readTemplate, release: forced } = {}) {
  const a = await awsChecks(config, { aws, now, fetchIp, fetcher, readTemplate });
  // A release without its own expectations is checked against the pinned ones it would carry.
  const release = forced ?? a.release ?? releaseProfile.release;
  const expectations = loadExpectations(release) ?? loadExpectations(releaseProfile.release);
  const checks = [...local(), ...configChecks(config), ...peopleChecks(roster, config, { now, expectations }), ...a.checks];
  const failed = checks.filter(c => c.result === 'fail').map(c => `${c.category}/${c.name}`);
  const body = { schema: 'labs-doctor/1', lab: 'LAB-001', minimum_physical_yubikeys: 2,
    prerequisite: 'Every lab requires at least two physical YubiKeys compatible with Bastion.', release, config_sha256: digest(config),
    roster_sha256: roster ? sha(roster) : null, principal: a.identity, checked_at: new Date(now).toISOString(), expires_at: new Date(now + DOCTOR_TTL_MS).toISOString(),
    result: failed.length ? 'fail' : 'pass', failed, checks,
    note: 'Read-only. Declared YubiKeys are not physical proof; keys are proven only at the product ceremonies.' };
  return { ...body, digest: sha(body) };
}

// The latest result per config, kept in the private state root (0600).
const doctorDir = stateRoot => path.join(stateRoot, 'doctor');
export function saveDoctor(stateRoot, result) {
  fs.mkdirSync(doctorDir(stateRoot), { recursive: true, mode: 0o700 });
  const file = path.join(doctorDir(stateRoot), `${result.config_sha256}.json`);
  fs.writeFileSync(file, JSON.stringify(result, null, 1) + '\n', { mode: 0o600 });
  return file;
}
export function readDoctor(stateRoot, configSha) {
  requireThat(/^[a-f0-9]{64}$/.test(configSha ?? ''), 'INVALID_CONFIG_DIGEST', 'Config digest required.');
  const file = path.join(doctorDir(stateRoot), `${configSha}.json`);
  if (!fs.existsSync(file)) return null;
  const r = JSON.parse(fs.readFileSync(file, 'utf8'));
  const { digest: d, ...body } = r;
  return d === sha(body) ? r : { ...r, result: 'fail', failed: ['doctor/tampered'] };
}
