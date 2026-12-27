"""LAB-001 sweeper: the TTL backstop for `labs down`.

Runs in the buyer's AWS account with no local agent, vendor endpoint or product
credentials. It deletes only IDs present in its own inventory: the run's
workload and link stacks (bound by name, RunId tag and service role), the
PostgreSQL stacks Bastion built through that link (bound by name prefix, the
run's domain and the service role the link made) and the ACM validation record.
One S3 lease, shared with `labs down`, serialises all destructive work; whoever
does not hold it does nothing.

There are no time checks on any CloudFormation path. TTL and the cleanup
deadline are read from the versioned manifest at run time only.
"""
import datetime
import gzip
import hashlib
import json
import os
import re
import time
import uuid

LEASE_SECONDS = int(os.environ.get('LEASE_SECONDS', '900'))
SETTLE_SECONDS = 300
PG_STACK_PREFIX = 'bastion-pg-'
PG_RETAINED = {'DataVolume': 'AWS::EC2::Volume', 'BackupBucket': 'AWS::S3::Bucket'}
ABSENT_CODES = {'NoSuchKey', '404', 'NotFound', 'NoSuchEntity', 'NoSuchBucket', 'ResourceNotFoundException', 'NoSuchHostedZone'}


class Refusal(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def code(error):
    if isinstance(error, Refusal):
        return str(error)
    return getattr(error, 'response', {}).get('Error', {}).get('Code', 'INTERNAL_' + type(error).__name__)


def tags_of(stack):
    return {t['Key']: t['Value'] for t in stack.get('Tags', [])}


def instant(value):
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


class Store:
    """Run-prefixed access to the versioned control bucket."""

    def __init__(self, s3, manifest):
        self.s3, self.m, self.prefix = s3, manifest, manifest['prefix']

    def _kw(self, key):
        return {'Bucket': self.m['bucket'], 'Key': self.prefix + key, 'ExpectedBucketOwner': self.m['account']}

    def exists(self, key):
        # Missing objects can return 403 without ListBucket; an exact prefix list proves absence.
        exact = self.prefix + key
        listed = self.s3.list_objects_v2(Bucket=self.m['bucket'], Prefix=exact, MaxKeys=1, ExpectedBucketOwner=self.m['account'])
        return any(x['Key'] == exact for x in listed.get('Contents', []))

    def get(self, key):
        """Returns (value, etag) or (None, None)."""
        if not self.exists(key):
            return None, None
        obj = self.s3.get_object(**self._kw(key))
        return json.loads(obj['Body'].read()), obj.get('ETag')

    def put(self, key, value, **conditions):
        return self.s3.put_object(Body=canonical(value).encode(), ServerSideEncryption='AES256', ContentType='application/json',
                                  **self._kw(key), **conditions)


class Lease:
    """Conditional-write lease at <prefix>lease.json, shared with `labs down`."""

    def __init__(self, store, owner, now):
        self.store, self.owner, self.now = store, owner, now

    def acquire(self, step='start'):
        current, etag = self.store.get('lease.json')
        body = {'owner': self.owner, 'expires_at': int(self.now()) + LEASE_SECONDS, 'step': step}
        try:
            if current is None:
                self.store.put('lease.json', body, IfNoneMatch='*')
                return True
            if current.get('owner') in (None, self.owner) or current.get('expires_at', 0) <= self.now():
                self.store.put('lease.json', body, IfMatch=etag)
                return True
        except Exception as e:
            if code(e) in ('PreconditionFailed', 'ConditionalRequestConflict', '412'):
                return False
            raise
        return False

    def release(self):
        current, etag = self.store.get('lease.json')
        if current and current.get('owner') == self.owner:
            try:
                self.store.put('lease.json', {'owner': None, 'expires_at': 0, 'step': 'released'}, IfMatch=etag)
            except Exception as e:
                if code(e) not in ('PreconditionFailed', 'ConditionalRequestConflict', '412'):
                    raise


class Sweeper:
    def __init__(self, manifest, client, now=time.time, env=None):
        self.m, self.client, self.now = manifest, client, now
        self.env = os.environ if env is None else env
        self.store = Store(client('s3'), manifest)

    def call(self, service, method, **kw):
        return getattr(self.client(service), method)(**kw)

    def verify(self):
        if self.call('sts', 'get_caller_identity')['Account'] != self.m['account']:
            raise Refusal('WRONG_AWS_ACCOUNT')
        if self.env.get('AWS_REGION', self.m['region']) != self.m['region']:
            raise Refusal('WRONG_AWS_REGION')
        versioning = self.call('s3', 'get_bucket_versioning', Bucket=self.m['bucket'], ExpectedBucketOwner=self.m['account'])
        if versioning.get('Status') != 'Enabled':
            raise Refusal('VERSIONED_CONTROL_BUCKET_REQUIRED')
        return {'verified': True, 'manifest_digest': digest(self.m), 'account': self.m['account'], 'region': self.m['region']}

    # ---- inventory -------------------------------------------------------
    def bound_stack(self, name, role, known_id, refusal):
        """Bind by name, RunId tag and the run's own service role. Parameters and
        template are deliberately not compared: a failed update must
        not leave the stack undeletable."""
        try:
            stacks = self.call('cloudformation', 'describe_stacks', StackName=known_id or name)['Stacks']
        except Exception as e:
            if 'does not exist' in str(e) and not known_id:
                return None
            raise
        stack = stacks[0]
        if (stack['StackName'] != name or tags_of(stack).get('RunId') != self.m['run_id']
                or stack.get('RoleARN') != role or (known_id and stack['StackId'] != known_id)):
            raise Refusal(refusal)
        return stack

    def workload_stack(self, known_id):
        return self.bound_stack(self.m['workload_stack_name'], self.m['workload_role_arn'], known_id, 'WORKLOAD_OWNERSHIP_CHANGED')

    def link_stack(self, known_id):
        if not self.m.get('link_stack_name'):
            return None
        return self.bound_stack(self.m['link_stack_name'], self.m['link_role_arn'], known_id, 'LINK_OWNERSHIP_CHANGED')

    def pg_stacks(self):
        """PostgreSQL stacks of this run's domain that still exist. One that carries the
        domain without the link's service role is refused, never deleted."""
        if not self.m.get('domain'):
            return []
        found, token = [], None
        while True:
            page = self.call('cloudformation', 'describe_stacks', **({'NextToken': token} if token else {}))
            for s in page.get('Stacks', []):
                if (s['StackName'].startswith(PG_STACK_PREFIX) and tags_of(s).get('bastion-domain') == self.m['domain']
                        and s['StackStatus'] != 'DELETE_COMPLETE'):
                    if s.get('RoleARN') != self.m['pg_service_role_arn']:
                        raise Refusal('PG_STACK_OWNERSHIP_CHANGED')
                    found.append({'id': s['StackId'], 'name': s['StackName'], 'status': s['StackStatus']})
            token = page.get('NextToken')
            if not token:
                return found

    def delete_stack(self, stack, role=None):
        """Requests the delete unless CloudFormation is busy. A stack left in review was never created and is not busy."""
        status = stack['StackStatus']
        if status == 'REVIEW_IN_PROGRESS' or not status.endswith('IN_PROGRESS'):
            self.call('cloudformation', 'delete_stack', StackName=stack['StackId'], **({'RoleARN': role} if role else {}))

    def stack_resources(self, stack_id):
        rows, token = [], None
        while True:
            page = self.call('cloudformation', 'list_stack_resources', StackName=stack_id, **({'NextToken': token} if token else {}))
            rows += [{'logical_id': r['LogicalResourceId'], 'type': r['ResourceType'], 'id': r.get('PhysicalResourceId')}
                     for r in page.get('StackResourceSummaries', [])]
            token = page.get('NextToken')
            if not token:
                return rows

    def acm_record(self, resources):
        """The certificate's DNS validation CNAME lives outside the stack."""
        for r in resources:
            if r['type'] == 'AWS::CertificateManager::Certificate' and r['id']:
                try:
                    cert = self.call('acm', 'describe_certificate', CertificateArn=r['id'])['Certificate']
                except Exception as e:
                    if code(e) in ABSENT_CODES:
                        return None
                    raise
                for option in cert.get('DomainValidationOptions', []):
                    rr = option.get('ResourceRecord')
                    if rr:
                        return {'type': 'dns_record', 'id': rr['Name'].rstrip('.') + '|' + rr['Type'],
                                'zone_id': self.m['hosted_zone_id'], 'name': rr['Name'].rstrip('.'), 'rtype': rr['Type'], 'values': [rr['Value']]}
        return None

    def inventory(self):
        """Builds and persists a new inventory version. Earlier IDs are kept even
        if AWS stops returning them, so a failed delete never loses a candidate."""
        previous, _ = self.store.get('inventory.json')
        previous = previous or {'stack_id': None, 'resources': [], 'retained': [], 'dns': [], 'pg': []}
        previous.setdefault('link_stack_id', None)
        stack = self.workload_stack(previous.get('stack_id'))
        inv = {'stack_id': previous.get('stack_id'), 'resources': [], 'retained': [], 'dns': [], 'pg': [],
               'link_stack_id': previous['link_stack_id'], 'pg_stacks': self.pg_stacks()}
        link = self.link_stack(previous['link_stack_id'])
        if link:
            inv['link_stack_id'] = link['StackId']
        for s in inv['pg_stacks']:
            inv['pg'] += [dict(r, stack_id=s['id']) for r in self.stack_resources(s['id']) if r['id']]
        if stack:
            inv['stack_id'] = stack['StackId']
            if stack['StackStatus'] != 'DELETE_COMPLETE':
                inv['resources'] = self.stack_resources(stack['StackId'])
                for r in inv['resources']:
                    expected = self.m['retained'].get(r['logical_id'])
                    if expected and r['id']:
                        if expected != r['type']:
                            raise Refusal('RETAINED_TYPE_CHANGED')
                        inv['retained'].append({'type': r['type'], 'id': r['id'], 'logical_id': r['logical_id']})
                record = self.acm_record(inv['resources'])
                if record and not any(record['name'] == p['name'] and record['rtype'] == p['type'] for p in self.m.get('protected_dns', [])):
                    inv['dns'].append(record)

        def merge(key, ident):
            return list({ident(x): x for x in previous.get(key, []) + inv[key]}.values())

        inv['resources'] = merge('resources', lambda x: (x['logical_id'], x['id']))
        inv['retained'] = merge('retained', lambda x: (x['type'], x['id']))
        inv['dns'] = merge('dns', lambda x: x['id'])
        inv['pg'] = merge('pg', lambda x: (x['type'], x['id']))
        result = self.store.put('inventory.json', inv)
        inv['version'] = result.get('VersionId')
        return inv

    # ---- deletion ----------------------------------------------------------
    def remove(self, r):
        """True only after the service shows absence. A delete request is not absence."""
        t, rid = r['type'], r.get('id')
        try:
            if t == 'AWS::EC2::Instance':
                rows = self.call('ec2', 'describe_instances', Filters=[{'Name': 'instance-id', 'Values': [rid]}]).get('Reservations', [])
                live = [i for x in rows for i in x.get('Instances', []) if i['InstanceId'] == rid and i['State']['Name'] != 'terminated']
                if not live:
                    return True
                self.call('ec2', 'terminate_instances', InstanceIds=[rid])
                return False
            if t == 'AWS::EC2::Volume':
                rows = self.call('ec2', 'describe_volumes', Filters=[{'Name': 'volume-id', 'Values': [rid]}]).get('Volumes', [])
                if not rows:
                    return True
                if rows[0]['State'] != 'available':
                    return False
                self.call('ec2', 'delete_volume', VolumeId=rid)
                return False
            if t == 'dns_record':
                zone, name, rtype, values = r['zone_id'], r['name'].rstrip('.'), r['rtype'], r['values']
                rows = self.call('route53', 'list_resource_record_sets', HostedZoneId=zone, StartRecordName=name, StartRecordType=rtype, MaxItems='1').get('ResourceRecordSets', [])
                found = [x for x in rows if x['Name'].rstrip('.') == name and x['Type'] == rtype]
                if not found:
                    return True
                actual = sorted(v['Value'].rstrip('.') for v in found[0].get('ResourceRecords', []))
                if actual != sorted(v.rstrip('.') for v in values):
                    raise Refusal('DNS_RECORD_CHANGED')
                self.call('route53', 'change_resource_record_sets', HostedZoneId=zone,
                          ChangeBatch={'Changes': [{'Action': 'DELETE', 'ResourceRecordSet': found[0]}]})
                return False
            if t == 'AWS::Logs::LogGroup':
                rows = self.call('logs', 'describe_log_groups', logGroupNamePrefix=rid).get('logGroups', [])
                if not any(g['logGroupName'] == rid for g in rows):
                    return True
                self.call('logs', 'delete_log_group', logGroupName=rid)
                return False
            if t == 'AWS::S3::Bucket':
                owner = self.m['account']
                try:
                    self.call('s3', 'head_bucket', Bucket=rid, ExpectedBucketOwner=owner)
                except Exception as e:
                    if code(e) in ABSENT_CODES:
                        return True
                    raise
                versions = self.call('s3', 'list_object_versions', Bucket=rid, ExpectedBucketOwner=owner, MaxKeys=1000)
                entries = [{'Key': x['Key'], 'VersionId': x['VersionId']} for k in ('Versions', 'DeleteMarkers') for x in versions.get(k, [])]
                if entries:
                    result = self.call('s3', 'delete_objects', Bucket=rid, ExpectedBucketOwner=owner, Delete={'Objects': entries, 'Quiet': True})
                    if result.get('Errors'):
                        raise Refusal('RETAINED_OBJECT_DELETE_FAILED')
                    return False
                uploads = self.call('s3', 'list_multipart_uploads', Bucket=rid, ExpectedBucketOwner=owner, MaxUploads=1000).get('Uploads', [])
                for u in uploads:
                    self.call('s3', 'abort_multipart_upload', Bucket=rid, Key=u['Key'], UploadId=u['UploadId'], ExpectedBucketOwner=owner)
                if uploads:
                    return False
                self.call('s3', 'delete_bucket', Bucket=rid, ExpectedBucketOwner=owner)
                return False
            raise Refusal('UNSUPPORTED_RESOURCE_TYPE')
        except Refusal:
            raise
        except Exception as e:
            # Dependency waits stay pending. Access and unknown errors never mean absent.
            if code(e) in ('DependencyViolation', 'VolumeInUse', 'DeleteConflict', 'InvalidVolume.NotFound', 'InvalidInstanceID.NotFound', 'Throttling', 'ThrottlingException'):
                return False
            raise

    def export_logs(self, names, progress_key='log-progress.json'):
        """Persists bounded log pages before log groups are deleted; resumable."""
        progress, _ = self.store.get(progress_key)
        progress = progress or {}
        end = progress.setdefault('_end', int(self.now() * 1000))
        complete = True
        for name in names:
            entry = progress.setdefault(name, {})
            if entry.get('complete'):
                continue
            for _ in range(30):
                try:
                    page = self.call('logs', 'filter_log_events', logGroupName=name, startTime=self.m['from_ms'], endTime=end, limit=1000,
                                     **({'nextToken': entry['token']} if entry.get('token') else {}))
                except Exception as e:
                    if code(e) in ABSENT_CODES:
                        entry.update(complete=True, missing=True)
                        break
                    raise
                data = canonical({'group': name, 'window_end': end, 'events': page.get('events', [])}).encode()
                self.call('s3', 'put_object', Bucket=self.m['bucket'], Key=self.store.prefix + 'logs/' + hashlib.sha256(data).hexdigest() + '.json.gz',
                          ExpectedBucketOwner=self.m['account'], Body=gzip.compress(data), ServerSideEncryption='AES256', ContentEncoding='gzip', ContentType='application/json')
                token = page.get('nextToken')
                if token and token == entry.get('token'):
                    raise Refusal('LOG_PAGINATION_STALLED')
                entry.update(token=token, complete=not token)
                self.store.put(progress_key, progress)
                if entry['complete']:
                    break
            complete = complete and bool(entry.get('complete'))
        self.store.put(progress_key, progress)
        return complete

    def teardown_pg(self, inv, receipt):
        """PostgreSQL first, while its service role still exists: logs, the stacks, what they
        keep, then the link. Returns the stage to wait at, or None when all of it is gone."""
        groups = sorted({r['id'] for r in inv['pg'] if r['type'] == 'AWS::Logs::LogGroup'})
        if groups and not self.export_logs(groups, 'log-progress-pg.json'):
            return 'exporting_pg_logs'
        for s in inv['pg_stacks']:
            self.delete_stack({'StackId': s['id'], 'StackStatus': s['status']})
        if inv['pg_stacks']:
            return 'deleting_pg'
        kept = [r for r in inv['pg'] if PG_RETAINED.get(r['logical_id']) == r['type']]
        results = [(r, self.remove(r)) for r in kept]
        receipt['resources'] = [{'type': r['type'], 'id': r['id'], 'result': 'absent' if gone else 'pending'} for r, gone in results]
        if not all(gone for _, gone in results):
            return 'deleting_pg_retained'
        if inv['link_stack_id']:
            link = self.link_stack(inv['link_stack_id'])
            if link['StackStatus'] != 'DELETE_COMPLETE':
                self.delete_stack(link, self.m['link_role_arn'])
                return 'deleting_link'
        return None

    def teardown(self, receipt):
        """The same ordered step list `labs down` runs. Returns receipt with a stage."""
        inv = self.inventory()
        receipt.update(stack_id=inv['stack_id'], inventory_version=inv.get('version'))
        stage = self.teardown_pg(inv, receipt)
        if stage:
            return dict(receipt, stage=stage)
        hosts = [{'type': r['type'], 'id': r['id']} for r in inv['resources'] if r['type'] == 'AWS::EC2::Instance' and r['id']]
        if not all([self.remove(r) for r in hosts]):
            return dict(receipt, stage='terminating_hosts')
        stopped, _ = self.store.get('producers-stopped.json')
        if not stopped:
            self.store.put('producers-stopped.json', {'at': self.now()})
            return dict(receipt, stage='log_delivery_settle')
        if self.now() - stopped['at'] < SETTLE_SECONDS:
            return dict(receipt, stage='log_delivery_settle')
        groups = sorted({r['id'] for r in inv['resources'] if r['type'] == 'AWS::Logs::LogGroup' and r['id']})
        if not self.export_logs(groups):
            return dict(receipt, stage='exporting_logs')
        if inv['stack_id']:
            stack = self.workload_stack(inv['stack_id'])
            if stack['StackStatus'] != 'DELETE_COMPLETE':
                self.delete_stack(stack, self.m['workload_role_arn'])
                return dict(receipt, stage='deleting_workload')
        results = [(r, self.remove(r)) for r in inv['retained'] + inv['dns']]
        receipt['resources'] += [{'type': r['type'], 'id': r['id'], 'result': 'absent' if gone else 'pending'} for r, gone in results]
        if not all(gone for _, gone in results):
            return dict(receipt, stage='deleting_retained')
        return dict(receipt, status='workload_absent', stage='workload_absent')

    def run(self, event):
        mode = event.get('mode')
        verification = self.verify()
        if mode == 'probe':
            nonce = event.get('nonce', '')
            if set(event) != {'mode', 'nonce'} or not re.fullmatch('[a-f0-9]{32}', nonce):
                raise Refusal('PROBE_CHANGED')
            proof = dict(verification, nonce=nonce, manifest_version=self.env.get('MANIFEST_VERSION'), at=self.now())
            self.store.put('probes/' + nonce + '.json', proof)
            return proof
        if mode != 'scheduled' or set(event) != {'mode'}:
            raise Refusal('INVOCATION_CHANGED')
        previous, _ = self.store.get('receipt.json')
        if previous and previous.get('status') == 'complete' and previous.get('manifest_digest') == digest(self.m):
            return previous
        if self.now() < instant(self.m['expires_at']):
            return {'status': 'waiting_for_ttl', 'manifest_digest': digest(self.m)}
        receipt = {'manifest_digest': digest(self.m), 'run_id': self.m['run_id'], 'at': self.now(), 'actor': 'sweeper',
                   'status': 'pending', 'resources': [], 'subscription': 'buyer_managed'}
        if self.now() >= instant(self.m['cleanup_deadline']):
            receipt.update(status='blocked', stage='authority', error_code='CLEANUP_AUTHORITY_EXPIRED')
            self.store.put('receipt.json', receipt)
            return receipt
        lease = Lease(self.store, 'sweeper:' + uuid.uuid4().hex, self.now)
        if not lease.acquire('teardown'):
            return {'status': 'lease_busy', 'manifest_digest': digest(self.m)}
        try:
            receipt = self.teardown(receipt)
            if receipt['status'] == 'workload_absent':
                receipt['status'] = 'complete'
                self.store.put('receipt.json', receipt)  # durable before requesting our own deletion
                self.call('cloudformation', 'delete_stack', StackName=self.env['SWEEPER_STACK_ID'], RoleARN=self.env['SWEEPER_CFN_ROLE_ARN'])
                return receipt
        except Exception as e:
            receipt.update(status='blocked', error_code=code(e), stage=receipt.get('stage', 'inventory'))
        finally:
            lease.release()
        self.store.put('receipt.json', receipt)
        return receipt


def load_manifest(s3, env):
    raw = s3.get_object(Bucket=env['MANIFEST_BUCKET'], Key=env['MANIFEST_KEY'], VersionId=env['MANIFEST_VERSION'])['Body'].read()
    manifest = json.loads(raw)
    if not env['MANIFEST_KEY'].endswith('manifest-' + hashlib.sha256(raw).hexdigest() + '.json'):
        raise Refusal('MANIFEST_DIGEST_CHANGED')
    return manifest


def handler(event, context):
    import boto3
    region = os.environ['AWS_REGION']
    client = lambda service: boto3.client(service, region_name=region)
    return Sweeper(load_manifest(client('s3'), os.environ), client).run(event)
