// AWS access for the one-command lab. Standard credential chain only: the AWS
// CLI resolves AWS_PROFILE/SSO or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY/
// AWS_SESSION_TOKEN. Every operation is on a fixed allowlist; there is no
// general shell and no arbitrary IAM editing.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { requireThat } from '../adapters/state.js';

const run = promisify(execFile);
const READ = ['sts/get-caller-identity', 'cloudformation/describe-stacks', 'cloudformation/list-stack-resources', 'cloudformation/describe-stack-events',
  'cloudformation/get-template', 'cloudformation/describe-change-set', 'cloudformation/list-stacks', 'cloudformation/validate-template',
  'lambda/get-function', 'lambda/get-function-configuration', 'scheduler/get-schedule', 'scheduler/list-schedule-groups', 'scheduler/list-schedules',
  'iam/list-roles', 'iam/get-role', 's3api/list-buckets', 's3api/get-bucket-versioning', 's3api/get-bucket-encryption', 's3api/list-object-versions',
  's3api/list-objects-v2', 'route53/list-resource-record-sets', 'route53/get-hosted-zone', 'logs/describe-log-groups', 'ec2/describe-volumes',
  'ec2/describe-instances', 'ec2/describe-images', 'logs/filter-log-events', 'acm/describe-certificate', 'marketplace-agreement/search-agreements',
  'elbv2/describe-target-health', 'cloudtrail/lookup-events',
  // labs doctor: network reads and one IAM policy simulation, all read-only.
  'iam/simulate-principal-policy', 'ec2/describe-vpcs', 'ec2/describe-subnets', 'ec2/describe-route-tables',
  // Object Lock evidence export: read the buyer bucket's lock settings and an object's retention.
  's3api/get-object-lock-configuration', 's3api/get-object-retention'];
const WRITE = ['cloudformation/create-stack', 'cloudformation/update-stack', 'cloudformation/delete-stack', 'cloudformation/create-change-set',
  'cloudformation/execute-change-set', 'ec2/delete-volume', 's3api/delete-objects', 's3api/delete-bucket', 's3api/abort-multipart-upload',
  's3api/put-bucket-lifecycle-configuration', 'route53/change-resource-record-sets', 'logs/delete-log-group', 'iam/delete-role-policy'];
export const READ_OPS = Object.freeze([...READ]);
export const WRITE_OPS = Object.freeze([...WRITE]);
export const ALLOWED = new Set([...READ, ...WRITE]);
export const WRITES = new Set(WRITE);

const fail = (code, message) => Object.assign(new Error(message), { code });
const awsCode = e => (String(e?.stderr ?? '').match(/\(([A-Za-z0-9.]+)\) when calling/) ?? [])[1] ?? 'AWS_OPERATION_FAILED';

export class LabAws {
  constructor(config, executor = run) { this.config = config; this.exec = executor; }
  base() { return ['--profile', this.config.profile, '--region', this.config.region, '--output', 'json', '--no-cli-pager']; }
  async cli(args, timeout = 120000) {
    try {
      const r = await this.exec('aws', [...args, ...this.base()], { timeout, maxBuffer: 32 * 1024 * 1024, env: { ...process.env, AWS_PAGER: '', AWS_CLI_AUTO_PROMPT: 'off' } });
      return r.stdout?.trim() ? JSON.parse(r.stdout) : {};
    } catch (e) {
      // Keep only the AWS error code; stderr can hold ARNs or request details.
      throw fail(awsCode(e), 'AWS operation failed; only the error code was retained.');
    }
  }
  async call(service, operation, input = {}) {
    requireThat(ALLOWED.has(`${service}/${operation}`), 'AWS_OPERATION_DENIED', 'AWS operation is outside the Labs allowlist.');
    return this.cli([service, operation, '--cli-input-json', JSON.stringify(input)]);
  }
  async identity() {
    const id = await this.call('sts', 'get-caller-identity');
    requireThat(id.Account === this.config.account_id, 'AWS_ACCOUNT_MISMATCH', 'The resolved AWS identity is not in the configured account.');
    return id;
  }
  scratch(prefix) { const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix)); fs.chmodSync(d, 0o700); return d; }
  // Returns { body: Buffer, etag, version } or undefined. Absence is proven by
  // an exact-prefix listing, not by a 403/404 on GET.
  async getObject(bucket, key, version) {
    const listed = await this.call('s3api', 'list-objects-v2', { Bucket: bucket, Prefix: key, MaxKeys: 1, ExpectedBucketOwner: this.config.account_id });
    if (!version && !listed.Contents?.some(o => o.Key === key)) return undefined;
    const dir = this.scratch('labs-get-'); const file = path.join(dir, 'body');
    try {
      const meta = await this.cli(['s3api', 'get-object', '--bucket', bucket, '--key', key, ...(version ? ['--version-id', version] : []), '--expected-bucket-owner', this.config.account_id, file]);
      return { body: fs.readFileSync(file), etag: meta.ETag, version: meta.VersionId };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  async putObject(bucket, key, bytes, { ifNoneMatch, ifMatch, contentType = 'application/json' } = {}) {
    requireThat(/^labs\/[0-9a-f-]{36}\/[A-Za-z0-9/_.-]+$/.test(key) && !key.includes('..'), 'CONTROL_KEY_DENIED', 'Only the run prefix in the control bucket may be written.');
    const dir = this.scratch('labs-put-'); const file = path.join(dir, 'body');
    fs.writeFileSync(file, bytes, { mode: 0o600 });
    try {
      const r = await this.cli(['s3api', 'put-object', '--bucket', bucket, '--key', key, '--body', file, '--expected-bucket-owner', this.config.account_id,
        '--server-side-encryption', 'AES256', '--content-type', contentType, ...(ifNoneMatch ? ['--if-none-match', ifNoneMatch] : []), ...(ifMatch ? ['--if-match', ifMatch] : [])]);
      requireThat(r.VersionId && r.VersionId !== 'null', 'CONTROL_BUCKET_NOT_VERSIONED', 'Control writes must create object versions.');
      return { etag: r.ETag, version: r.VersionId };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  // Writes one evidence object with Object Lock retention to the buyer's own bucket
  //. Only under bastion-labs/<run-id>/ and only with an explicit lock.
  async putLocked(bucket, key, bytes, { mode, retainUntil }) {
    requireThat(/^bastion-labs\/[0-9a-f-]{36}\/[A-Za-z0-9/_.-]+$/.test(key) && !key.includes('..'), 'LOCKED_KEY_DENIED', 'Only the run prefix bastion-labs/<run-id>/ may be written.');
    requireThat(['GOVERNANCE', 'COMPLIANCE'].includes(mode) && Number.isFinite(Date.parse(retainUntil)), 'OBJECT_LOCK_REQUIRED', 'Every evidence object needs an Object Lock mode and retain-until date.');
    const dir = this.scratch('labs-lock-'); const file = path.join(dir, 'body');
    fs.writeFileSync(file, bytes, { mode: 0o600 });
    try {
      const r = await this.cli(['s3api', 'put-object', '--bucket', bucket, '--key', key, '--body', file, '--expected-bucket-owner', this.config.account_id,
        '--object-lock-mode', mode, '--object-lock-retain-until-date', retainUntil, '--checksum-algorithm', 'SHA256', '--if-none-match', '*']);
      requireThat(r.VersionId && r.VersionId !== 'null', 'BUCKET_NOT_VERSIONED', 'The Object Lock bucket must be versioned.');
      return { version: r.VersionId, etag: r.ETag };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  async invoke(functionName, payload) {
    requireThat(/^labs-[0-9a-f-]{36}-sweeper$/.test(functionName), 'FUNCTION_SCOPE_DENIED', 'Only this run\'s sweeper may be invoked.');
    const dir = this.scratch('labs-invoke-'); const file = path.join(dir, 'out');
    try {
      const meta = await this.cli(['lambda', 'invoke', '--function-name', functionName, '--payload', JSON.stringify(payload), '--cli-binary-format', 'raw-in-base64-out', file], 900000);
      requireThat(meta.StatusCode === 200 && !meta.FunctionError, 'SWEEPER_INVOCATION_FAILED', 'Sweeper returned an execution error.');
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
}
