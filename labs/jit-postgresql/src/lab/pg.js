// Synthetic PostgreSQL that Bastion builds itself, through the AWS account link.
//
// A Security Admin links the account in the console and downloads the link's
// CloudFormation template. The CLI checks that template, shows it to the buyer as
// an exact approval, and creates the link stack with a role bounded to it. From
// then on Bastion creates PostgreSQL: a Domain Admin asks for it and approves the
// change set with a security key. The CLI only observes that stack.
//
// A PostgreSQL stack is this run's only when three facts agree: its name starts
// with `bastion-pg-`, its `bastion-domain` tag is the run's own domain, and
// CloudFormation acts on it as the service role the run's link stack made.
import { requireThat, sha } from '../adapters/state.js';
import { templateObject } from './template.js';
import { LINK_TYPES } from '../sweeper/templates.js';

export const linkStackName = runId => `labs-${runId}-link`;
export const linkRoleArn = (account, runId) => `arn:aws:iam::${account}:role/labs-${runId}-link-cfn`;
export const PG_STACK_PREFIX = 'bastion-pg-';
// What a PostgreSQL stack keeps when it is deleted; the lab removes it by exact ID.
export const PG_RETAINED = { DataVolume: 'AWS::EC2::Volume', BackupBucket: 'AWS::S3::Bucket' };
// Bastion reads the account's VPCs, subnets and routes to offer a subnet; the lab runs no other deployment through the link.
export const LINK_DEPLOY_POLICY = 'arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess';
export const LINK_OUTPUTS = ['TrustAnchorArn', 'PlanProfileArn', 'ApplyProfileArn', 'PlanRoleArn', 'ApplyRoleArn'];
export const MAX_LINK_TEMPLATE = 51200; // CloudFormation's limit for an inline template

export const bucketPrefix = domain => `${PG_STACK_PREFIX}${domain.replaceAll('-', '')}-`;

// Checks the downloaded link template against the only shape the lab approves and
// returns the names cleanup depends on. The bytes themselves are bound by digest.
export function linkContract(body, { domain }) {
  requireThat(typeof body === 'string' && Buffer.byteLength(body) > 0 && Buffer.byteLength(body) <= MAX_LINK_TEMPLATE, 'LINK_TEMPLATE_INVALID', 'The link template is empty or larger than CloudFormation accepts inline.');
  let t; try { t = templateObject(body); } catch { t = null; }
  requireThat(t?.Resources && !t.Transform, 'LINK_TEMPLATE_INVALID', 'This file is not the AWS account link template Bastion offers for download.');
  const counts = {};
  for (const r of Object.values(t.Resources)) counts[r.Type] = (counts[r.Type] ?? 0) + 1;
  requireThat(Object.keys({ ...counts, ...LINK_TYPES }).every(k => counts[k] === LINK_TYPES[k]), 'LINK_TEMPLATE_CHANGED', 'The link template creates other resources than the lab was built for. Use a lab version made for this release.');
  requireThat(Object.keys(t.Parameters ?? {}).sort().join() === 'DeployPolicyArns,HostedZoneId', 'LINK_TEMPLATE_CHANGED', 'The link template asks for other parameters than the lab was built for.');
  requireThat(LINK_OUTPUTS.every(o => t.Outputs?.[o]), 'LINK_TEMPLATE_CHANGED', 'The link template lacks an output Bastion needs back.');
  const service = t.Resources.PgStacksService?.Properties, host = t.Resources.PgHost?.Properties, profile = t.Resources.PgHostProfile?.Properties;
  const id = String(service?.RoleName ?? '').match(/^bastion-pg-stacks-([0-9a-f]{12})$/)?.[1];
  requireThat(id && host?.RoleName === `bastion-pg-host-${id}` && profile?.InstanceProfileName === host.RoleName && [service, host, profile].every(p => p.Path === '/bastion/'),
    'LINK_TEMPLATE_CHANGED', 'The link template names its PostgreSQL roles in a way the lab cannot clean up.');
  const tagged = (t.Resources.TrustAnchor?.Properties?.Tags ?? []).find(x => x.Key === 'bastion-domain')?.Value;
  requireThat(tagged === domain, 'LINK_TEMPLATE_OTHER_DOMAIN', 'The link template belongs to another Bastion domain than the one this run is bound to.');
  return { template_sha256: sha(Buffer.from(body)), domain, service_role_name: `bastion/${service.RoleName}`,
    resources: Object.entries(t.Resources).map(([logical_id, r]) => ({ logical_id, type: r.Type })).sort((a, b) => (a.logical_id < b.logical_id ? -1 : 1)) };
}

const tagsOf = s => Object.fromEntries((s.Tags ?? []).map(t => [t.Key, t.Value]));

// This run's PostgreSQL stacks that still exist, or [] before the link is approved.
export async function pgStacks(aws, link) {
  if (!link?.domain) return [];
  const mine = ((await aws.call('cloudformation', 'describe-stacks', {})).Stacks ?? [])
    .filter(s => s.StackName.startsWith(PG_STACK_PREFIX) && tagsOf(s)['bastion-domain'] === link.domain && s.StackStatus !== 'DELETE_COMPLETE');
  for (const s of mine) requireThat(s.RoleARN === link.service_role_arn, 'PG_STACK_OWNERSHIP_CHANGED', 'A PostgreSQL stack carries this run\'s domain but not the role its link made; nothing was changed.');
  return mine.map(s => ({ stack_id: s.StackId, name: s.StackName, status: s.StackStatus, run: tagsOf(s)['bastion-stack-run'] ?? null }));
}

export async function pgStackResources(aws, stackId) {
  return ((await aws.call('cloudformation', 'list-stack-resources', { StackName: stackId })).StackResourceSummaries ?? [])
    .map(r => ({ type: r.ResourceType, id: r.PhysicalResourceId ?? null, logical_id: r.LogicalResourceId, stack_id: stackId })).filter(r => r.id);
}

export const retainedByPg = r => PG_RETAINED[r.logical_id] === r.type;
