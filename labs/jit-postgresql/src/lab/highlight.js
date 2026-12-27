// Live highlighting in an actor's own window.
//
// When a step waits on a named person, the runner draws an overlay through the
// DevTools connection it already holds for that window: a small banner naming
// the role and person the window belongs to and the current step, and an
// outline with a short label around the control that person must use.
//
// The overlay never clicks, focuses, types or dispatches any event, and it
// cannot be clicked itself (pointer-events: none, inert). It never covers
// product text: the outline is a transparent ring outside the control, and the
// banner and label take the first free position that does not overlap any
// text in the page, or are left out. It is removed when the expected state is
// observed or the step times out. If the control id is not in the release
// control map, or the page shows no single matching control, the guide records
// a control-map drift and the person follows the banner in their own window.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
import { ruleMatches, submitLike } from './person-only.js';

export const OVERLAY_ID = 'bastion-labs-guide';
export const CANDIDATES = 'button,input,select,a,[role="button"]';

export function findRule(map, control) {
  return [...(map?.agent_ok ?? []), ...(map?.person_only ?? [])].find(r => r.name === control) ?? null;
}

// Facts per candidate control, read without values (same as elementFacts).
function pageFacts(selector) {
  return [...document.querySelectorAll(selector)].slice(0, 400).map(n => {
    const tag = n.tagName.toLowerCase(), type = (n.getAttribute('type') || '').toLowerCase();
    const label = (n.getAttribute('aria-label') || (tag === 'input' && ['submit', 'button'].includes(type) ? n.value : '') || n.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 100);
    const inForm = !!(n.form || n.closest?.('form'));
    return { tag, id: n.id || undefined, testid: n.getAttribute('data-testid') || undefined, type: type || undefined, label,
      form_submit: (tag === 'button' && inForm && (!type || type === 'submit')) || (tag === 'input' && type === 'submit') };
  });
}

// Runs in the page. Draws the overlay; touches nothing else. Self-contained
// because product pages may forbid eval, so nothing is built from strings.
export function drawOverlay({ id, selector, index, banner, label }) {
  document.getElementById(id)?.remove();
  const host = document.createElement('div');
  host.id = id; host.setAttribute('aria-hidden', 'true'); host.setAttribute('inert', '');
  host.setAttribute('data-guide', 'Bastion Labs guide');
  host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
  const root = host.attachShadow({ mode: 'closed' });
  const box = css => { const d = document.createElement('div'); d.style.cssText = 'position:fixed;pointer-events:none;box-sizing:border-box;' + css; root.appendChild(d); return d; };
  const tag = 'font:600 12px/1.3 system-ui,sans-serif;color:#fff;background:#6d28d9;border-radius:4px;padding:3px 7px;white-space:nowrap;';
  const bannerEl = box(tag + 'background:#312e81;'); bannerEl.textContent = banner;
  const ring = box('border:3px solid #7c3aed;border-radius:6px;box-shadow:0 0 0 3px rgba(124,58,237,.25);display:none;');
  const labelEl = box(tag + 'display:none;'); labelEl.textContent = label;
  document.documentElement.appendChild(host);
  const target = index === null ? null : document.querySelectorAll(selector)[index] ?? null;

  const hits = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  // Rectangles of visible product text: the overlay must not cover any of them.
  const obstacles = () => {
    const out = [];
    for (const el of document.body.querySelectorAll('*')) {
      if (el === host) continue;
      const own = [...el.childNodes].some(n => n.nodeType === 3 && n.nodeValue.trim()) || /^(INPUT|TEXTAREA|SELECT|IMG|CODE|PRE)$/.test(el.tagName);
      if (!own) continue;
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) out.push(r);
    }
    return out;
  };
  const place = (el, options, avoid) => {
    const w = el.offsetWidth || 8 * el.textContent.length, h = el.offsetHeight || 20;
    for (const [left, top] of options) {
      const r = { left, top, right: left + w, bottom: top + h };
      if (left < 0 || top < 0 || r.right > innerWidth || r.bottom > innerHeight) continue;
      if (avoid.some(o => hits(r, o))) continue;
      el.style.left = left + 'px'; el.style.top = top + 'px'; el.style.display = 'block';
      return r;
    }
    el.style.display = 'none';
    return null;
  };
  let placed = { banner: false, ring: false, label: false };
  const layout = () => {
    if (!host.isConnected) return;
    const avoid = obstacles();
    placed = { banner: false, ring: false, label: false };
    if (target && target.isConnected) {
      const t = target.getBoundingClientRect(), pad = 5;
      const ringRect = { left: t.left - pad, top: t.top - pad, right: t.right + pad, bottom: t.bottom + pad };
      Object.assign(ring.style, { left: ringRect.left + 'px', top: ringRect.top + 'px', width: (t.width + 2 * pad) + 'px', height: (t.height + 2 * pad) + 'px', display: 'block' });
      placed.ring = true;
      const lw = labelEl.offsetWidth || 8 * label.length, lh = labelEl.offsetHeight || 20;
      avoid.push(t);
      placed.label = !!place(labelEl, [[ringRect.left, ringRect.top - lh - 4], [ringRect.left, ringRect.bottom + 4], [ringRect.right + 6, t.top], [ringRect.left - lw - 6, t.top]], avoid);
    } else ring.style.display = 'none';
    const bw = bannerEl.offsetWidth || 8 * banner.length, bh = bannerEl.offsetHeight || 20, m = 8;
    placed.banner = !!place(bannerEl, [[innerWidth - bw - m, innerHeight - bh - m], [m, innerHeight - bh - m], [innerWidth - bw - m, m], [m, m]], avoid);
    host.dataset.placed = JSON.stringify(placed);
  };
  layout();
  // Follow scrolling and resizing; stops by itself once the host is removed. A stage
  // change (another page, or the target control gone) removes it, so no stale label
  // stays behind.
  const where = () => globalThis.location?.pathname, startPath = where(), hadTarget = !!target;
  const tick = () => {
    if (!host.isConnected) return;
    if (where() !== startPath || (hadTarget && !target.isConnected)) { host.remove(); return; }
    layout(); setTimeout(tick, 500);
  };
  setTimeout(tick, 500);
  return { found: !!target, placed };
}

export function removeOverlay(id) {
  const el = document.getElementById(id);
  if (el) el.remove();
  return !!el;
}

// Installs the overlay in one actor's window. `page` is the Playwright page the
// runner already holds. Only page.evaluate is used: no click, fill, press,
// focus, hover, mouse or keyboard call exists in this module.
export async function showHighlight(page, { map, role, person, step, control, release, path: where }) {
  const rule = control ? findRule(map, control) : null;
  let index = null, drift = null;
  if (control && !rule) drift = 'control_not_in_map';
  else if (rule) {
    const facts = await page.evaluate(pageFacts, CANDIDATES);
    const pageHas = {};
    if (rule.page_has) pageHas[rule.page_has] = await page.evaluate(s => document.querySelectorAll(s).length > 0, rule.page_has);
    const hits = facts.map((f, i) => [f, i]).filter(([f]) => ruleMatches(rule, f, { role, path: where, pageHas, submitLike: submitLike(map, f) }));
    if (hits.length === 1) index = hits[0][1];
    else drift = hits.length ? 'control_ambiguous' : 'control_not_found';
  }
  const banner = `Bastion Labs guide · ${roleLabel(role)}${person ? ` · ${person}` : ''}${step ? ` · ${step}` : ''}`;
  const label = rule?.what ? `Your control: ${shortWhat(rule.what)}` : 'Your control';
  const drawn = await page.evaluate(drawOverlay, { id: OVERLAY_ID, selector: CANDIDATES, index, banner, label });
  const out = { role, person: person ?? null, step: step ?? null, control: control ?? null, release: release ?? map?.release ?? null,
    status: drift ? 'control_map_drift' : 'highlighted', overlay: drawn.placed, input_events: 0 };
  if (drift) out.drift = drift;
  return out;
}
const shortWhat = s => s.split(/[:(;]/)[0].trim().slice(0, 60);

export const clearHighlight = page => page.evaluate(removeOverlay, OVERLAY_ID);

// Shows the overlay until `observe()` reports the expected state or the step
// times out, then removes it. The overlay is removed on every exit path.
export async function highlightUntil(page, opts, { observe, timeoutMs = 15 * 60000, intervalMs = 2000, now = Date.now, sleep = ms => new Promise(r => setTimeout(r, ms)) }) {
  const shown = await showHighlight(page, opts);
  const start = now();
  try {
    for (;;) {
      if (await observe()) return { ...shown, outcome: 'observed' };
      if (now() - start >= timeoutMs) return { ...shown, outcome: 'timeout' };
      await sleep(intervalMs);
    }
  } finally { await clearHighlight(page); }
}

// A permanent mark of whose window this is: the tab title
// starts with the role and person, and a thin role-coloured bar runs along the top
// edge. Installed with addInitScript, so it survives navigation; inert, no events.
export const ROLE_COLOURS = { INSTALLATION_OWNER: '#b45309', DOMAIN_ADMIN: '#1d4ed8', SECURITY_ADMIN: '#b91c1c', KEY_ADMIN: '#047857', DBA_DIAGNOSTICS: '#7c3aed' };
export function roleMark({ prefix, colour }) {
  const apply = () => {
    if (document.title && !document.title.startsWith(prefix)) document.title = prefix + document.title.replace(/^\[[^\]]*\] /, '');
    if (!document.title) document.title = prefix.trim();
    if (document.documentElement && !document.getElementById('bastion-labs-role')) {
      const bar = document.createElement('div');
      bar.id = 'bastion-labs-role'; bar.setAttribute('aria-hidden', 'true'); bar.setAttribute('inert', '');
      bar.style.cssText = `position:fixed;left:0;right:0;top:0;height:4px;background:${colour};pointer-events:none;z-index:2147483646;`;
      document.documentElement.appendChild(bar);
    }
  };
  apply();
  new MutationObserver(apply).observe(document, { subtree: true, childList: true, characterData: true });
}
// People read the console's words for their role, never the internal role names.
export const ROLE_LABELS = { INSTALLATION_OWNER: 'Installation Owner', DOMAIN_ADMIN: 'Domain Admin', SECURITY_ADMIN: 'Security Admin', KEY_ADMIN: 'Key Admin', DBA_DIAGNOSTICS: 'DBA Admin' };
export const roleLabel = role => ROLE_LABELS[role] ?? role;
export const rolePrefix = (role, person) => `[${roleLabel(role)}${person ? ` · ${person}` : ''}] `;
