// Agent side of the single S3 lease shared with the sweeper.
// Mirrors src/sweeper/worker.py Lease exactly: create with If-None-Match,
// take over or renew with If-Match on the observed ETag.
import { randomUUID } from 'node:crypto';
import { LEASE_SECONDS } from '../sweeper/templates.js';

const CONFLICT = new Set(['PreconditionFailed', 'ConditionalRequestConflict', '412']);

export class Lease {
  constructor(aws, bucket, runId, { owner = `agent:${randomUUID()}`, now = () => Math.floor(Date.now() / 1000) } = {}) {
    Object.assign(this, { aws, bucket, owner, now, key: `labs/${runId}/lease.json` });
  }
  async read() {
    const o = await this.aws.getObject(this.bucket, this.key);
    return o ? { value: JSON.parse(o.body), etag: o.etag } : { value: undefined, etag: undefined };
  }
  async acquire(step = 'start') {
    const { value, etag } = await this.read();
    const body = Buffer.from(JSON.stringify({ owner: this.owner, expires_at: this.now() + LEASE_SECONDS, step }));
    try {
      if (!value) { await this.aws.putObject(this.bucket, this.key, body, { ifNoneMatch: '*' }); return true; }
      if (value.owner === null || value.owner === this.owner || value.expires_at <= this.now()) {
        await this.aws.putObject(this.bucket, this.key, body, { ifMatch: etag }); return true;
      }
    } catch (e) { if (CONFLICT.has(e.code)) return false; throw e; }
    return false;
  }
  // Seconds until the current holder's lease expires (0 if free or ours).
  async waitSeconds() {
    const { value } = await this.read();
    if (!value || value.owner === null || value.owner === this.owner) return 0;
    return Math.max(0, value.expires_at - this.now());
  }
  async release() {
    const { value, etag } = await this.read();
    if (value?.owner !== this.owner) return;
    try { await this.aws.putObject(this.bucket, this.key, Buffer.from(JSON.stringify({ owner: null, expires_at: 0, step: 'released' })), { ifMatch: etag }); }
    catch (e) { if (!CONFLICT.has(e.code)) throw e; }
  }
}
