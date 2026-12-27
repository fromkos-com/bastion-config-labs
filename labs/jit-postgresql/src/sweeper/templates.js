#!/usr/bin/env node
// Generates the checked-in static CloudFormation templates for the control and
// sweeper stacks. Per-run values are
// parameters only; there are no custom resources, no time-window properties
// and no date-valued schedule fields, so create, update, rollback and delete
// cannot fail because a timestamp has passed.
//
// The workload service-role policy is generated from the pinned release's
// resource types. The checked-in JSON is this file's
// output, and every resource type of the release has a mapping.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = new URL('../../iac/lab1/', import.meta.url);
export const releaseProfile = JSON.parse(fs.readFileSync(new URL('release-profile.json', here), 'utf8'));
export const handlerPermissions = JSON.parse(fs.readFileSync(new URL('handler-permissions.json', here), 'utf8'));
export const CONTROL_TEMPLATE_FILE = fileURLToPath(new URL('control.json', here));
export const SWEEPER_TEMPLATE_FILE = fileURLToPath(new URL('sweeper.json', here));
export const LEASE_SECONDS = 900;
export const WORKER_TIMEOUT_SECONDS = 840;
export const CONTROL_VERSION = '4'; // raised when the control stack's rights change

const sub = s => ({ 'Fn::Sub': s });
const ref = r => ({ Ref: r });
const att = (r, a) => ({ 'Fn::GetAtt': [r, a] });
const allow = (Action, Resource, Condition) => ({ Effect: 'Allow', Action: [...Action].sort(), Resource, ...(Condition ? { Condition } : {}) });
const trust = service => ({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: service }, Action: 'sts:AssumeRole',
  Condition: { StringEquals: { 'aws:SourceAccount': ref('AWS::AccountId') } } }] });
const doc = Statement => ({ Version: '2012-10-17', Statement });
const region = { StringEquals: { 'aws:RequestedRegion': ref('AWS::Region') } };

// Create, update and delete-handler permissions per CloudFormation type. The
// delete-path entries that it needs are marked.
export const TYPE_ACTIONS = {
  'AWS::CertificateManager::Certificate': ['acm:RequestCertificate', 'acm:DescribeCertificate', 'acm:DeleteCertificate', 'acm:AddTagsToCertificate', 'acm:RemoveTagsFromCertificate', 'acm:ListTagsForCertificate',
    'route53:ChangeResourceRecordSets', 'route53:ListResourceRecordSets', 'route53:GetChange'],
  'AWS::CloudWatch::Alarm': ['cloudwatch:PutMetricAlarm', 'cloudwatch:DescribeAlarms', 'cloudwatch:DeleteAlarms', 'cloudwatch:TagResource', 'cloudwatch:UntagResource', 'cloudwatch:ListTagsForResource'],
  'AWS::CloudWatch::Dashboard': ['cloudwatch:PutDashboard', 'cloudwatch:GetDashboard', 'cloudwatch:DeleteDashboards'],
  'AWS::EC2::Instance': ['ec2:RunInstances', 'ec2:DescribeInstances', 'ec2:TerminateInstances', 'ec2:CreateTags', 'ec2:DeleteTags', 'ec2:ModifyInstanceAttribute', 'ec2:DescribeImages',
    'ec2:DescribeSubnets', 'ec2:DescribeVpcs', 'ec2:DescribeNetworkInterfaces', 'ec2:AttachVolume', 'ec2:DetachVolume', 'ec2:DescribeVolumes', 'iam:PassRole', 'ssm:GetParameters'],
  'AWS::EC2::SecurityGroup': ['ec2:CreateSecurityGroup', 'ec2:DeleteSecurityGroup', 'ec2:DescribeSecurityGroups', 'ec2:DescribeSecurityGroupRules', 'ec2:AuthorizeSecurityGroupEgress', 'ec2:RevokeSecurityGroupEgress', 'ec2:CreateTags'],
  'AWS::EC2::SecurityGroupIngress': ['ec2:AuthorizeSecurityGroupIngress', 'ec2:RevokeSecurityGroupIngress', 'ec2:DescribeSecurityGroups', 'ec2:DescribeSecurityGroupRules'],
  'AWS::EC2::Volume': ['ec2:CreateVolume', 'ec2:DeleteVolume', 'ec2:DescribeVolumes', 'ec2:CreateTags', 'ec2:DescribeVolumeAttribute', 'kms:CreateGrant', 'kms:DescribeKey', 'kms:GenerateDataKeyWithoutPlaintext'],
  'AWS::ElasticLoadBalancingV2::Listener': ['elasticloadbalancing:CreateListener', 'elasticloadbalancing:DeleteListener', 'elasticloadbalancing:DescribeListeners', 'elasticloadbalancing:ModifyListener', 'elasticloadbalancing:AddTags'],
  'AWS::ElasticLoadBalancingV2::ListenerRule': ['elasticloadbalancing:CreateRule', 'elasticloadbalancing:DeleteRule', 'elasticloadbalancing:DescribeRules', 'elasticloadbalancing:ModifyRule', 'elasticloadbalancing:AddTags'],
  'AWS::ElasticLoadBalancingV2::LoadBalancer': ['elasticloadbalancing:CreateLoadBalancer', 'elasticloadbalancing:DeleteLoadBalancer', 'elasticloadbalancing:DescribeLoadBalancers', 'elasticloadbalancing:DescribeLoadBalancerAttributes',
    'elasticloadbalancing:ModifyLoadBalancerAttributes', 'elasticloadbalancing:AddTags', 'elasticloadbalancing:RemoveTags', 'elasticloadbalancing:DescribeTags', 'elasticloadbalancing:SetSecurityGroups', 'iam:CreateServiceLinkedRole'],
  'AWS::ElasticLoadBalancingV2::TargetGroup': ['elasticloadbalancing:CreateTargetGroup', 'elasticloadbalancing:DeleteTargetGroup', 'elasticloadbalancing:DescribeTargetGroups', 'elasticloadbalancing:DescribeTargetGroupAttributes',
    'elasticloadbalancing:ModifyTargetGroup', 'elasticloadbalancing:ModifyTargetGroupAttributes', 'elasticloadbalancing:RegisterTargets', 'elasticloadbalancing:DeregisterTargets', 'elasticloadbalancing:DescribeTargetHealth', 'elasticloadbalancing:AddTags'],
  'AWS::Events::Rule': ['events:PutRule', 'events:DescribeRule', 'events:DeleteRule', 'events:PutTargets', 'events:RemoveTargets', 'events:ListTargetsByRule', 'events:TagResource', 'events:UntagResource'],
  'AWS::IAM::InstanceProfile': ['iam:CreateInstanceProfile', 'iam:DeleteInstanceProfile', 'iam:GetInstanceProfile', 'iam:AddRoleToInstanceProfile', 'iam:RemoveRoleFromInstanceProfile', 'iam:TagInstanceProfile'],
  'AWS::IAM::Role': ['iam:CreateRole', 'iam:DeleteRole', 'iam:GetRole', 'iam:PutRolePolicy', 'iam:GetRolePolicy', 'iam:DeleteRolePolicy', 'iam:ListRolePolicies', 'iam:ListAttachedRolePolicies',
    'iam:AttachRolePolicy', 'iam:DetachRolePolicy', 'iam:TagRole', 'iam:UntagRole', 'iam:UpdateAssumeRolePolicy', 'iam:ListInstanceProfilesForRole'],
  'AWS::Logs::LogGroup': ['logs:CreateLogGroup', 'logs:DeleteLogGroup', 'logs:DescribeLogGroups', 'logs:PutRetentionPolicy', 'logs:DeleteRetentionPolicy', 'logs:TagResource', 'logs:UntagResource', 'logs:ListTagsForResource', 'logs:TagLogGroup'],
  // route53:ListQueryLoggingConfigs is required to delete a hosted zone.
  'AWS::Route53::HostedZone': ['route53:CreateHostedZone', 'route53:DeleteHostedZone', 'route53:GetHostedZone', 'route53:ListHostedZones', 'route53:ListHostedZonesByName', 'route53:ChangeTagsForResource',
    'route53:ListTagsForResource', 'route53:ListQueryLoggingConfigs', 'route53:GetChange', 'route53:AssociateVPCWithHostedZone', 'route53:DisassociateVPCFromHostedZone', 'ec2:DescribeVpcs'],
  // ChangeResourceRecordSets is needed on the delete path too.
  'AWS::Route53::RecordSet': ['route53:ChangeResourceRecordSets', 'route53:ListResourceRecordSets', 'route53:GetChange', 'route53:GetHostedZone'],
  'AWS::S3::Bucket': ['s3:CreateBucket', 's3:DeleteBucket', 's3:ListBucket', 's3:GetBucketLocation', 's3:PutBucketVersioning', 's3:GetBucketVersioning', 's3:PutEncryptionConfiguration', 's3:GetEncryptionConfiguration',
    's3:PutBucketPublicAccessBlock', 's3:GetBucketPublicAccessBlock', 's3:PutBucketOwnershipControls', 's3:GetBucketOwnershipControls', 's3:PutBucketTagging', 's3:GetBucketTagging', 's3:PutLifecycleConfiguration', 's3:GetLifecycleConfiguration'],
  'AWS::S3::BucketPolicy': ['s3:PutBucketPolicy', 's3:GetBucketPolicy', 's3:DeleteBucketPolicy'],
  // sqs:SetQueueAttributes is called when a queue policy is deleted.
  'AWS::SQS::Queue': ['sqs:CreateQueue', 'sqs:DeleteQueue', 'sqs:GetQueueAttributes', 'sqs:SetQueueAttributes', 'sqs:GetQueueUrl', 'sqs:TagQueue', 'sqs:UntagQueue', 'sqs:ListQueueTags'],
  'AWS::SQS::QueuePolicy': ['sqs:SetQueueAttributes', 'sqs:GetQueueAttributes'],
  'AWS::SSM::Parameter': ['ssm:PutParameter', 'ssm:DeleteParameter', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:AddTagsToResource', 'ssm:RemoveTagsFromResource', 'ssm:ListTagsForResource'],
};

// The AWS account link stack: exactly these resources, by type and count.
export const LINK_TYPES = { 'AWS::RolesAnywhere::TrustAnchor': 1, 'AWS::RolesAnywhere::Profile': 2, 'AWS::IAM::Role': 4, 'AWS::IAM::ManagedPolicy': 1, 'AWS::IAM::Policy': 1, 'AWS::IAM::InstanceProfile': 1 };
// Types whose registry entry is missing or incomplete, plus the attach calls the link's roles need.
const LINK_EXTRA = ['iam:GetRolePolicy', 'iam:PutRolePolicy', 'iam:DeleteRolePolicy', 'iam:ListPolicyVersions'];

// Intrinsic functions CloudFormation evaluates with the service role, so they
// appear in no resource handler list.
export const INTRINSIC_ACTIONS = { 'Fn::GetAZs': ['ec2:DescribeAvailabilityZones'], 'Fn::ImportValue': ['cloudformation:ListExports'] };
// Registry handler permissions for features this release's template never
// configures (private CA, Cognito auth, Firehose delivery, S3 Tables). Malformed
// entries such as `s3:REST.PUT.OBJECT` are not IAM actions and are dropped.
export const EXCLUDED_SERVICES = ['acm-pca', 'cognito-idp', 'firehose', 's3tables'];
const IAM_ACTION = /^[a-z0-9-]+:[A-Za-z0-9]+$/;

export function registryActions(types, snapshot = handlerPermissions) {
  const missing = types.filter(t => !(t in snapshot.types));
  if (missing.length) throw Object.assign(new Error(`Handler permissions not pinned for: ${missing.join(', ')}`), { code: 'HANDLER_PERMISSIONS_NOT_PINNED' });
  return [...new Set(types.flatMap(t => Object.values(snapshot.types[t] ?? {}).flat()))]
    .filter(a => IAM_ACTION.test(a) && !EXCLUDED_SERVICES.includes(a.split(':')[0])).sort();
}

export function workloadPolicy(profile = releaseProfile, snapshot = handlerPermissions) {
  const missing = profile.resource_types.filter(t => !TYPE_ACTIONS[t]);
  if (missing.length) throw Object.assign(new Error(`No delete-role mapping for: ${missing.join(', ')}`), { code: 'UNMAPPED_RESOURCE_TYPE' });
  const unknown = (profile.template_intrinsics ?? []).filter(f => !INTRINSIC_ACTIONS[f]);
  if (unknown.length) throw Object.assign(new Error(`No role mapping for intrinsic: ${unknown.join(', ')}`), { code: 'UNMAPPED_INTRINSIC' });
  const actions = new Set([...profile.resource_types.flatMap(t => TYPE_ACTIONS[t]), ...registryActions(profile.resource_types, snapshot),
    ...(profile.template_intrinsics ?? []).flatMap(f => INTRINSIC_ACTIONS[f])]);
  ['cloudformation:DescribeStacks', 'cloudformation:DescribeStackEvents', 'cloudformation:ListStackResources', 'cloudformation:GetTemplate'].forEach(a => actions.add(a));
  const iam = [...actions].filter(a => a.startsWith('iam:') && a !== 'iam:PassRole' && a !== 'iam:CreateServiceLinkedRole');
  const rest = [...actions].filter(a => !a.startsWith('iam:'));
  return doc([
    // AWS allocates most IDs, and CloudFormation truncates generated names, so
    // non-IAM actions are bounded by region rather than name. Ownership for
    // deletion always comes from exact stack inventory, never from this policy.
    allow(rest, '*', region),
    // IAM is global: bound it to names generated from this run's stack prefix.
    allow(iam, [sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${RunPrefix}*'), sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:instance-profile/${RunPrefix}*')]),
    allow(['iam:PassRole'], sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${RunPrefix}*'), { StringEquals: { 'iam:PassedToService': 'ec2.amazonaws.com' } }),
    allow(['iam:CreateServiceLinkedRole'], '*', { StringEquals: { 'iam:AWSServiceName': 'elasticloadbalancing.amazonaws.com' } }),
  ]);
}

// Creates and deletes this run's link stack and nothing else: IAM names come from
// the stack's own prefix or are the link's fixed `bastion-pg-*` names under /bastion/.
export function linkPolicy(snapshot = handlerPermissions) {
  const types = Object.keys(LINK_TYPES), actions = [...new Set([...registryActions(types, snapshot), ...LINK_EXTRA, ...TYPE_ACTIONS['AWS::IAM::Role'], ...TYPE_ACTIONS['AWS::IAM::InstanceProfile']])]
    .filter(a => !/(User|Group)Policy$/.test(a));
  const special = ['iam:PassRole', 'iam:CreateServiceLinkedRole', 'iam:AttachRolePolicy', 'iam:DetachRolePolicy'];
  const iamArn = s => sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:' + s);
  return doc([
    allow(actions.filter(a => a.startsWith('rolesanywhere:')), '*', region),
    allow(actions.filter(a => a.startsWith('iam:') && !special.includes(a)),
      [iamArn('role/${RunPrefix}*'), iamArn('role/bastion/bastion-pg-*'), iamArn('instance-profile/bastion/bastion-pg-*'), iamArn('policy/${RunPrefix}*')]),
    // A lookup of a role or profile that does not exist yet is authorized against its name without the path, and
    // CloudFormation looks before it creates and while it rolls back: read and delete only, never create.
    allow(actions.filter(a => /^iam:(Get|List|Delete|Remove)\w*(Role|InstanceProfile)/.test(a)), [iamArn('role/bastion-pg-*'), iamArn('instance-profile/bastion-pg-*')]),
    allow(['iam:GetPolicy', 'iam:GetPolicyVersion'], sub('arn:${AWS::Partition}:iam::aws:policy/*')),
    // The plan and apply roles may hold the two read-only policies the review names and the stack's own policy.
    allow(['iam:AttachRolePolicy', 'iam:DetachRolePolicy'], iamArn('role/${RunPrefix}*'),
      { ArnLike: { 'iam:PolicyARN': [sub('arn:${AWS::Partition}:iam::aws:policy/AmazonEC2ReadOnlyAccess'), iamArn('policy/${RunPrefix}*')] } }),
    allow(['iam:PassRole'], iamArn('role/${RunPrefix}*'), { StringEquals: { 'iam:PassedToService': 'rolesanywhere.amazonaws.com' } }),
    allow(['iam:PassRole'], iamArn('role/bastion/bastion-pg-host-*'), { StringEquals: { 'iam:PassedToService': 'ec2.amazonaws.com' } }),
    allow(['iam:CreateServiceLinkedRole'], '*', { StringEquals: { 'iam:AWSServiceName': 'rolesanywhere.amazonaws.com' } }),
    allow(['cloudformation:DescribeStacks', 'cloudformation:DescribeStackEvents', 'cloudformation:ListStackResources', 'cloudformation:GetTemplate'], '*'),
  ]);
}

function workerPolicy() {
  const ec2Arn = s => sub('arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:' + s);
  const run = 'labs/${RunId}/';
  return doc([
    allow(['sts:GetCallerIdentity', 'cloudformation:DescribeStacks', 'cloudformation:ListStackResources', 'cloudformation:DescribeStackEvents', 'ec2:DescribeInstances', 'ec2:DescribeVolumes',
      'logs:DescribeLogGroups', 'acm:DescribeCertificate'], '*'),
    allow(['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject'], sub(`arn:\${AWS::Partition}:s3:::\${ControlBucket}/${run}*`)),
    allow(['s3:ListBucket', 's3:GetBucketVersioning'], sub('arn:${AWS::Partition}:s3:::${ControlBucket}'), { StringLikeIfExists: { 's3:prefix': [sub('labs/${RunId}/*')] } }),
    allow(['cloudformation:DeleteStack'], [sub('arn:${AWS::Partition}:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/labs-${RunId}-workload/*'),
      sub('arn:${AWS::Partition}:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/labs-${RunId}-link/*'), ref('AWS::StackId')]),
    // PostgreSQL stacks Bastion built for this run's own domain; CloudFormation deletes each with its own service role.
    allow(['cloudformation:DeleteStack'], sub('arn:${AWS::Partition}:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/bastion-pg-*/*'), { StringEquals: { 'aws:ResourceTag/bastion-domain': ref('BastionDomain') } }),
    allow(['iam:PassRole'], [att('WorkloadCfnRole', 'Arn'), att('LinkCfnRole', 'Arn'), ref('SweeperCfnRoleArn')], { StringEquals: { 'iam:PassedToService': 'cloudformation.amazonaws.com' } }),
    // Hosts and volumes only of this run's workload stack or of its own Bastion domain: CloudFormation puts the stacks' tags on both.
    allow(['ec2:TerminateInstances', 'ec2:DeleteVolume'], [ec2Arn('instance/*'), ec2Arn('volume/*')], { StringEquals: { 'aws:ResourceTag/RunId': ref('RunId') } }),
    allow(['ec2:DeleteVolume'], ec2Arn('volume/*'), { StringEquals: { 'aws:ResourceTag/bastion-domain': ref('BastionDomain') } }),
    // Bastion's log groups are read, to export them; only the workload stack's groups are deleted.
    allow(['logs:FilterLogEvents'], sub('arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/bastion/*')),
    allow(['logs:DeleteLogGroup'], sub('arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/bastion/labs-${RunId}-workload/*')),
    allow(['s3:ListBucket', 's3:ListBucketVersions', 's3:ListBucketMultipartUploads', 's3:DeleteObject', 's3:DeleteObjectVersion', 's3:AbortMultipartUpload', 's3:DeleteBucket'], [sub('arn:${AWS::Partition}:s3:::${WalBucket}'), sub('arn:${AWS::Partition}:s3:::${WalBucket}/*'), sub('arn:${AWS::Partition}:s3:::${PgBucketPrefix}*'), sub('arn:${AWS::Partition}:s3:::${PgBucketPrefix}*/*')]),
    allow(['route53:ListResourceRecordSets', 'route53:GetChange'], [sub('arn:${AWS::Partition}:route53:::hostedzone/${HostedZoneId}'), 'arn:aws:route53:::change/*']),
    // The one record CloudFormation leaves in the buyer's zone is the certificate's validation CNAME.
    allow(['route53:ChangeResourceRecordSets'], sub('arn:${AWS::Partition}:route53:::hostedzone/${HostedZoneId}'),
      { 'ForAllValues:StringEquals': { 'route53:ChangeResourceRecordSetsActions': ['DELETE'], 'route53:ChangeResourceRecordSetsRecordTypes': ['CNAME'] } }),
    allow(['sqs:SendMessage'], att('DeadLetterQueue', 'Arn')),
  ]);
}

const tags = [{ Key: 'LabId', Value: 'LAB-001' }, { Key: 'RunId', Value: ref('RunId') }, { Key: 'MinimumPhysicalYubiKeys', Value: '2' }];

export function sweeperTemplate(profile = releaseProfile) {
  return {
    AWSTemplateFormatVersion: '2010-09-09',
    Description: `LAB-001 per-run sweeper (TTL backstop) for release ${profile.release}. Requires at least two compatible physical YubiKeys. No custom resources.`,
    Parameters: {
      RunId: { Type: 'String', AllowedPattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' },
      RunPrefix: { Type: 'String', AllowedPattern: '^labs-[0-9a-f]{8}$', Description: 'labs- plus the first 8 run-id characters; CloudFormation keeps it in truncated generated names.' },
      ControlBucket: { Type: 'String', AllowedPattern: '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' },
      CodeKey: { Type: 'String' }, CodeVersion: { Type: 'String' },
      ManifestKey: { Type: 'String' }, ManifestVersion: { Type: 'String' },
      HostedZoneId: { Type: 'String', AllowedPattern: '^Z[A-Z0-9]{1,31}$' },
      SweeperCfnRoleArn: { Type: 'String' },
      // Set once the buyer approves the account link; until then they match nothing.
      BastionDomain: { Type: 'String', Default: 'none', AllowedPattern: '^none$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' },
      WalBucket: { Type: 'String', Default: 'bastion-wal-none', AllowedPattern: '^bastion-wal-(none|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$', Description: 'The backup bucket of the workload stack, named after its stack id.' },
      PgBucketPrefix: { Type: 'String', Default: 'bastion-pg-none-', AllowedPattern: '^bastion-pg-(none|[0-9a-f]{32})-$' },
    },
    Resources: {
      WorkerRole: { Type: 'AWS::IAM::Role', Properties: { RoleName: sub('labs-${RunId}-sweeper'), AssumeRolePolicyDocument: trust('lambda.amazonaws.com'),
        Policies: [{ PolicyName: 'sweeper', PolicyDocument: workerPolicy() }], Tags: tags } },
      WorkloadCfnRole: { Type: 'AWS::IAM::Role', Properties: { RoleName: sub('labs-${RunId}-workload-cfn'), AssumeRolePolicyDocument: trust('cloudformation.amazonaws.com'),
        Policies: [{ PolicyName: 'workload', PolicyDocument: workloadPolicy(profile) }], Tags: tags } },
      LinkCfnRole: { Type: 'AWS::IAM::Role', Properties: { RoleName: sub('labs-${RunId}-link-cfn'), AssumeRolePolicyDocument: trust('cloudformation.amazonaws.com'),
        Policies: [{ PolicyName: 'link', PolicyDocument: linkPolicy() }], Tags: tags } },
      WorkerLogGroup: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: sub('/aws/lambda/labs-${RunId}-sweeper'), RetentionInDays: 14 } },
      Worker: { Type: 'AWS::Lambda::Function', DependsOn: 'WorkerLogGroup', Properties: { FunctionName: sub('labs-${RunId}-sweeper'), Runtime: 'python3.12', Handler: 'worker.handler',
        Role: att('WorkerRole', 'Arn'), Timeout: WORKER_TIMEOUT_SECONDS, MemorySize: 256,
        Code: { S3Bucket: ref('ControlBucket'), S3Key: ref('CodeKey'), S3ObjectVersion: ref('CodeVersion') },
        Environment: { Variables: { MANIFEST_BUCKET: ref('ControlBucket'), MANIFEST_KEY: ref('ManifestKey'), MANIFEST_VERSION: ref('ManifestVersion'),
          SWEEPER_STACK_ID: ref('AWS::StackId'), SWEEPER_CFN_ROLE_ARN: ref('SweeperCfnRoleArn'), WORKLOAD_CFN_ROLE_ARN: att('WorkloadCfnRole', 'Arn'), LEASE_SECONDS: String(LEASE_SECONDS) } },
        Tags: tags } },
      DeadLetterQueue: { Type: 'AWS::SQS::Queue', Properties: { QueueName: sub('labs-${RunId}-sweeper-dlq'), SqsManagedSseEnabled: true, MessageRetentionPeriod: 1209600, Tags: tags } },
      SchedulerRole: { Type: 'AWS::IAM::Role', Properties: { RoleName: sub('labs-${RunId}-scheduler'), AssumeRolePolicyDocument: trust('scheduler.amazonaws.com'),
        Policies: [{ PolicyName: 'invoke', PolicyDocument: doc([allow(['lambda:InvokeFunction'], att('Worker', 'Arn')), allow(['sqs:SendMessage'], att('DeadLetterQueue', 'Arn'))]) }], Tags: tags } },
      // No StartDate/EndDate: the worker checks TTL and deadline from its
      // manifest at run time, so no CloudFormation operation validates a date.
      Schedule: { Type: 'AWS::Scheduler::Schedule', Properties: { Name: sub('labs-${RunId}-sweeper'), State: 'ENABLED', ScheduleExpression: 'rate(5 minutes)',
        FlexibleTimeWindow: { Mode: 'OFF' }, Target: { Arn: att('Worker', 'Arn'), RoleArn: att('SchedulerRole', 'Arn'), Input: '{"mode":"scheduled"}',
          RetryPolicy: { MaximumRetryAttempts: 2, MaximumEventAgeInSeconds: 600 }, DeadLetterConfig: { Arn: att('DeadLetterQueue', 'Arn') } } } },
    },
    Outputs: {
      WorkerArn: { Value: att('Worker', 'Arn') }, WorkloadCfnRoleArn: { Value: att('WorkloadCfnRole', 'Arn') },
      ScheduleName: { Value: ref('Schedule') }, DeadLetterQueueUrl: { Value: ref('DeadLetterQueue') }, MinimumPhysicalYubiKeys: { Value: '2' },
    },
  };
}

// Per-account control stack: versioned evidence bucket and the CloudFormation
// service role that creates and deletes sweeper stacks (a role cannot delete
// the stack that owns its own policy).
export function controlTemplate() {
  const bucket = sub('labs-control-${AWS::AccountId}-${AWS::Region}');
  const sweeperResources = [sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/labs-*-sweeper'), sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/labs-*-workload-cfn'),
    sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/labs-*-link-cfn'), sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/labs-*-scheduler')];
  return {
    AWSTemplateFormatVersion: '2010-09-09',
    Description: 'Bastion Labs control stack: versioned buyer evidence bucket and sweeper service role. Every lab requires at least two compatible physical YubiKeys.',
    Resources: {
      ControlBucket: { Type: 'AWS::S3::Bucket', Properties: { BucketName: bucket, VersioningConfiguration: { Status: 'Enabled' },
        BucketEncryption: { ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
        PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
        OwnershipControls: { Rules: [{ ObjectOwnership: 'BucketOwnerEnforced' }] }, Tags: [{ Key: 'LabId', Value: 'LAB-001' }] } },
      ControlBucketPolicy: { Type: 'AWS::S3::BucketPolicy', Properties: { Bucket: ref('ControlBucket'), PolicyDocument: doc([{ Effect: 'Deny', Principal: '*', Action: 's3:*',
        Resource: [att('ControlBucket', 'Arn'), sub('${ControlBucket.Arn}/*')], Condition: { Bool: { 'aws:SecureTransport': 'false' } } }]) } },
      SweeperCfnRole: { Type: 'AWS::IAM::Role', Properties: { RoleName: sub('labs-control-sweeper-cfn-${AWS::Region}'), AssumeRolePolicyDocument: trust('cloudformation.amazonaws.com'),
        Policies: [{ PolicyName: 'sweeper-stacks', PolicyDocument: doc([
          allow(['iam:CreateRole', 'iam:DeleteRole', 'iam:GetRole', 'iam:PutRolePolicy', 'iam:GetRolePolicy', 'iam:DeleteRolePolicy', 'iam:TagRole', 'iam:UntagRole', 'iam:ListRolePolicies', 'iam:ListAttachedRolePolicies', 'iam:UpdateAssumeRolePolicy'], sweeperResources),
          allow(['iam:PassRole'], sweeperResources, { StringEquals: { 'iam:PassedToService': ['lambda.amazonaws.com', 'scheduler.amazonaws.com'] } }),
          allow(['lambda:CreateFunction', 'lambda:DeleteFunction', 'lambda:GetFunction', 'lambda:GetFunctionConfiguration', 'lambda:UpdateFunctionCode', 'lambda:UpdateFunctionConfiguration', 'lambda:TagResource', 'lambda:UntagResource', 'lambda:ListTags'],
            sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:labs-*-sweeper')),
          allow(['s3:GetObject', 's3:GetObjectVersion'], sub('${ControlBucket.Arn}/labs/*')),
          allow(['logs:CreateLogGroup', 'logs:DeleteLogGroup', 'logs:PutRetentionPolicy', 'logs:DescribeLogGroups', 'logs:TagResource', 'logs:ListTagsForResource'], '*', region),
          allow(['sqs:CreateQueue', 'sqs:DeleteQueue', 'sqs:GetQueueAttributes', 'sqs:SetQueueAttributes', 'sqs:TagQueue', 'sqs:UntagQueue', 'sqs:ListQueueTags'], sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:labs-*-sweeper-dlq')),
          allow(['scheduler:CreateSchedule', 'scheduler:UpdateSchedule', 'scheduler:DeleteSchedule', 'scheduler:GetSchedule'], sub('arn:${AWS::Partition}:scheduler:${AWS::Region}:${AWS::AccountId}:schedule/default/labs-*-sweeper')),
          allow(['cloudformation:DescribeStacks', 'cloudformation:DescribeStackEvents'], '*'),
        ]) }] } },
    },
    Outputs: { BucketName: { Value: ref('ControlBucket') }, SweeperCfnRoleArn: { Value: att('SweeperCfnRole', 'Arn') }, ControlVersion: { Value: CONTROL_VERSION }, MinimumPhysicalYubiKeys: { Value: '2' } },
  };
}

export const render = value => JSON.stringify(value, null, 2) + '\n';

