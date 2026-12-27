// Which Bastion release a run evaluates: config `bastion.release` is `pinned`
// (default), `latest` or an exact version. Any release other than the pinned one
// is resolved from the public distribution and accepted only when:
//   - its Marketplace image is found by the pinned product code and the
//     `bastion-<version>-…-prod-<product id>` name;
//   - its CloudFormation template has the pinned release's shape (resource types,
//     retained resources, intrinsics, console target group, fixed parameters),
//     because the workload role, the sweeper and teardown are generated from it.
// The template has no published checksum: its digest is taken at resolution and
// bound into the run approval, then every later download must match it.
import { releaseProfile } from '../sweeper/templates.js';
import { downloadPinned } from '../adapters/aws.js';
import { requireThat, sha } from '../adapters/state.js';
import { templateObject, templateIntrinsics } from './template.js';
import { LabError } from '../labs.js';

const fail = (code, message, details) => { throw Object.assign(new LabError(code, message), { details }); };

export const DIST_ORIGIN = new URL(releaseProfile.template_url).origin;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const MAX_INDEX = 64 * 1024;

export function releaseChoice(config) {
  const c = config?.bastion?.release ?? 'pinned';
  requireThat(c === 'pinned' || c === 'latest' || VERSION.test(c), 'INVALID_RELEASE_CHOICE', `bastion.release is "pinned", "latest" or an exact version such as ${releaseProfile.release}.`);
  return c;
}

// Small text files from the distribution (latest.json), same URL rules as pinned downloads.
async function fetchText(rel, fetcher) {
  const u = new URL(rel, DIST_ORIGIN);
  requireThat(u.origin === DIST_ORIGIN, 'ARTIFACT_URL_DENIED', 'Release metadata must come from the Bastion distribution bucket.');
  const r = await fetcher(u.href, { redirect: 'error', signal: AbortSignal.timeout(30000) });
  requireThat(r.ok && r.body, 'RELEASE_METADATA_UNAVAILABLE', `Release metadata ${rel} could not be read.`);
  const chunks = []; let n = 0;
  for await (const c of r.body) { n += c.length; requireThat(n <= MAX_INDEX, 'RELEASE_METADATA_UNAVAILABLE', `Release metadata ${rel} is too large.`); chunks.push(Buffer.from(c)); }
  return Buffer.concat(chunks).toString('utf8');
}
async function fetchBytes(url, fetcher) {
  const r = await fetcher(url, { redirect: 'error', signal: AbortSignal.timeout(30000) });
  requireThat(r.ok && r.body, 'ARTIFACT_FETCH_FAILED', 'Release template could not be downloaded.');
  const chunks = []; let n = 0;
  for await (const c of r.body) { n += c.length; requireThat(n <= 32 * 1024 * 1024, 'ARTIFACT_TOO_LARGE', 'Artifact exceeds 32 MiB.'); chunks.push(Buffer.from(c)); }
  return Buffer.concat(chunks);
}

export async function latestVersion(fetcher = fetch) {
  let v;
  try { v = JSON.parse(await fetchText('release/latest.json', fetcher)).version; } catch (e) { if (e.code) throw e; v = null; }
  requireThat(typeof v === 'string' && VERSION.test(v), 'RELEASE_METADATA_UNAVAILABLE', 'release/latest.json does not name a version.');
  return v;
}

// Parameters the lab sets per run (unknown here) besides the fixed ones.
const RUN_PARAMETERS = ['DomainName', 'HostedZoneId', 'AllowedCidr', 'VpcId', 'PublicSubnetIds', 'PrivateSubnetIds', 'InternalZoneName', 'ImageId', 'MarketplaceProductCode'];

// Evaluates template Conditions with what the lab fixes: true, false or null (depends on a per-run value).
export function conditionValues(template, profile = releaseProfile, region = null) {
  const params = template.Parameters ?? {}, conds = template.Conditions ?? {}, memo = {};
  const ref = name => {
    if (name === 'AWS::Region') return region;
    if (Object.hasOwn(profile.fixed_parameters, name)) return String(profile.fixed_parameters[name]);
    if (RUN_PARAMETERS.includes(name)) return null;
    return params[name]?.Default !== undefined ? String(params[name].Default) : null;
  };
  const value = v => (v && typeof v === 'object' && 'Ref' in v ? ref(v.Ref) : v && typeof v === 'object' ? null : String(v));
  const evaluate = e => {
    if (e && typeof e === 'object') {
      if ('Condition' in e) return named(e.Condition);
      if ('Fn::Equals' in e) { const [a, b] = e['Fn::Equals'].map(value); return a === null || b === null ? null : a === b; }
      if ('Fn::Not' in e) { const x = evaluate(e['Fn::Not'][0]); return x === null ? null : !x; }
      if ('Fn::And' in e) { const xs = e['Fn::And'].map(evaluate); return xs.includes(false) ? false : xs.includes(null) ? null : true; }
      if ('Fn::Or' in e) { const xs = e['Fn::Or'].map(evaluate); return xs.includes(true) ? true : xs.includes(null) ? null : false; }
    }
    return null;
  };
  const named = n => (n in memo ? memo[n] : (memo[n] = null, memo[n] = n in conds ? evaluate(conds[n]) : null));
  return Object.fromEntries(Object.keys(conds).map(n => [n, named(n)]));
}

// Resources that can exist with the lab's fixed parameters (a condition that is false removes one).
export function activeResources(template, profile = releaseProfile, region = null) {
  const c = conditionValues(template, profile, region);
  return Object.fromEntries(Object.entries(template.Resources ?? {}).filter(([, r]) => !r.Condition || c[r.Condition] !== false));
}

// Differences that would make the generated role, sweeper or teardown wrong for this template.
export function shapeDifferences(template, profile = releaseProfile, region = null) {
  const res = activeResources(template, profile, region), diffs = [];
  const known = new Set(profile.resource_types);
  for (const t of [...new Set(Object.values(res).map(r => r.Type))].sort()) if (!known.has(t)) diffs.push({ kind: 'new_resource_type', type: t });
  const retainedNow = Object.fromEntries(Object.entries(res).filter(([, r]) => ['Retain', 'RetainExceptOnCreate', 'Snapshot'].includes(r.DeletionPolicy)).map(([k, r]) => [k, r.Type]));
  for (const [id, type] of Object.entries(profile.retained)) if (retainedNow[id] !== type) diffs.push({ kind: 'retained_changed', logical_id: id, expected: type, found: retainedNow[id] ?? null });
  for (const [id, type] of Object.entries(retainedNow)) if (!(id in profile.retained)) diffs.push({ kind: 'new_retained', logical_id: id, type });
  for (const f of templateIntrinsics(template)) if (!(profile.template_intrinsics ?? []).includes(f)) diffs.push({ kind: 'new_intrinsic', intrinsic: f });
  if (res[profile.console_target_group]?.Type !== 'AWS::ElasticLoadBalancingV2::TargetGroup') diffs.push({ kind: 'console_target_group_missing', logical_id: profile.console_target_group });
  const params = template.Parameters ?? {};
  for (const p of [...Object.keys(profile.fixed_parameters), ...RUN_PARAMETERS]) if (!(p in params)) diffs.push({ kind: 'parameter_removed', parameter: p });
  for (const [p, d] of Object.entries(params)) if (d.Default === undefined && !(p in profile.fixed_parameters) && !RUN_PARAMETERS.includes(p))
    diffs.push({ kind: 'new_required_parameter', parameter: p });
  return diffs;
}

// The Marketplace image for a release, by product code and name. Read-only.
export async function marketplaceImage(aws, version, profile = releaseProfile) {
  const m = profile.marketplace;
  const r = await aws.call('ec2', 'describe-images', { Owners: ['aws-marketplace'], Filters: [{ Name: 'product-code', Values: [m.product_code] }, { Name: 'name', Values: [`bastion-${version}-*-${m.product_id}`] }] });
  const images = (r.Images ?? []).filter(i => i.State === 'available' && i.ProductCodes?.some(p => p.ProductCodeId === m.product_code) && i.Name?.startsWith(`bastion-${version}-`))
    .sort((a, b) => (a.CreationDate < b.CreationDate ? 1 : -1));
  return images[0]?.ImageId ?? null;
}

// Resolves the configured choice to a release profile for this region.
// Returns { profile, provenance }; profile has the same fields as release-profile.json.
export async function resolveRelease(choice, { aws, region, fetcher = fetch }) {
  const pinned = releaseProfile;
  const version = choice === 'pinned' ? pinned.release : choice === 'latest' ? await latestVersion(fetcher) : choice;
  if (version === pinned.release) {
    const ami = pinned.marketplace.ami_by_region[region] ?? null;
    return { profile: pinned, provenance: { choice, release: version, source: 'pinned_profile', ami } };
  }
  const template_url = `${DIST_ORIGIN}/marketplace/${version}/bastion.yaml`;
  const templateBytes = await fetchBytes(template_url, fetcher);
  const template = templateObject(templateBytes.toString());
  const diffs = shapeDifferences(template, pinned, region);
  if (diffs.length) fail('RELEASE_SHAPE_CHANGED', `Release ${version} changes the template shape the lab is built for (${[...new Set(diffs.map(d => d.kind))].join(', ')}). Use bastion.release "pinned", or a lab version made for that release.`, { release: version, pinned: pinned.release, differences: diffs });
  const ami = await marketplaceImage(aws, version, pinned);
  if (!ami) fail('MARKETPLACE_IMAGE_NOT_FOUND', `No available Marketplace image for ${version} with the expected product code in ${region}. The buyer's subscription must cover this release.`, { release: version, region });
  const profile = { ...pinned, release: version, template_url, template_sha256: sha(templateBytes),
    marketplace: { ...pinned.marketplace, ami_by_region: { [region]: ami } } };
  return { profile, provenance: { choice, release: version, source: 'resolved', shape_from: pinned.release,
    template_digest_source: 'taken at resolution, bound by the run approval', ami } };
}

// The release profile this run uses: a test substitute, else the one resolved at preflight, else the pinned one.
export const activeRelease = ctx => ctx.release ?? ctx.store?.read().lab?.release?.profile ?? releaseProfile;

// Re-check a template download against the resolved digest (used by plan).
export const downloadTemplate = (rp, fetcher) => downloadPinned(rp.template_url, rp.template_sha256, fetcher);
