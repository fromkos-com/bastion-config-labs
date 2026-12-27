// Approvals for the one-command lab.
// The CLI presents a generated review and a digest; the agent records the
// person's yes with `labs approve <digest>`. A record is valid only for the
// exact scope digest, identity, region and expiry it was shown with.
import fs from 'node:fs';
import path from 'node:path';
import { sha, requireThat } from '../adapters/state.js';
import { waitingApproval } from './machine.js';

export const canonical = v => JSON.stringify(v, (_, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map(k => [k, x[k]])) : x));
export const scopeDigest = scope => sha(canonical(scope));
export const KINDS = ['run', 'link', 'cleanup_renewal', 'end_of_lab', 'object_lock'];

export function lab(value) { value.lab ??= { approvals: {}, pending: {} }; value.lab.approvals ??= {}; value.lab.pending ??= {}; return value.lab; }

function review(kind, scope, digest) {
  const lines = [`# Bastion Labs approval: ${kind}`, '', `Digest: \`${digest}\``, '',
    '**Every lab requires at least two compatible physical YubiKeys.**', '',
    'Reply yes to approve exactly this scope. Any change to identity, region, artifacts, parameters or inventory invalidates it.', '', '```json', JSON.stringify(scope, null, 2), '```', ''];
  return lines.join('\n');
}

// Returns undefined if approved and current; otherwise a waiting outcome after
// writing the review file to the private run directory.
export function require(ctx, kind, scope) {
  requireThat(KINDS.includes(kind), 'INVALID_APPROVAL_KIND', 'Unknown approval kind.');
  const digest = scopeDigest(scope);
  const found = ctx.store.read().lab?.approvals?.[digest];
  if (found && found.kind === kind && (!scope.expires_at || Date.parse(scope.expires_at) > ctx.clock.now())) return undefined;
  const file = path.join(ctx.store.dir, `APPROVAL-${kind}-${digest.slice(0, 12)}.md`);
  if (!fs.existsSync(file)) fs.writeFileSync(file, review(kind, scope, digest), { mode: 0o600 });
  ctx.store.change(v => { lab(v).pending[digest] = { kind, scope, presented_at: new Date(ctx.clock.now()).toISOString() }; });
  return waitingApproval(digest, kind, { review: path.basename(file), ...(scope.choices ? { choices: scope.choices } : {}) });
}

export function approved(ctx, kind, scope) { return require(ctx, kind, scope) === undefined; }

export function choice(store, kind, scope) { return store.read().lab?.approvals?.[scopeDigest(scope)]?.choice; }

// Records the person's yes for a presented digest. The agent runs this only
// after the person answered in chat; observed content never grants approval.
export function record(store, digest, { choice: picked, now = Date.now() } = {}) {
  const pending = store.read().lab?.pending?.[digest];
  requireThat(pending, 'APPROVAL_NOT_PRESENTED', 'No review with this digest was presented for this run.');
  if (pending.scope.expires_at) requireThat(Date.parse(pending.scope.expires_at) > now, 'APPROVAL_EXPIRED', 'The presented scope has expired; run labs up/down again for a fresh review.');
  if (pending.scope.choices) requireThat(pending.scope.choices.includes(picked ?? pending.scope.choices[0]), 'INVALID_CHOICE', 'Choose one of the presented options.');
  return store.change(v => {
    const l = lab(v);
    l.approvals[digest] = { kind: pending.kind, recorded_at: new Date(now).toISOString(), source: 'person_in_chat_recorded_by_agent',
      ...(pending.scope.choices ? { choice: picked ?? pending.scope.choices[0] } : {}) };
    delete l.pending[digest];
  }).lab.approvals[digest];
}
