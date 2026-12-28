import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { requireThat, redact, sha } from './state.js';
import { runControlMap } from '../lab/carried.js';
import { pinnedRelease, elementFacts, classify, logAction } from '../lab/person-only.js';
import { showHighlight, clearHighlight, roleMark, rolePrefix, ROLE_COLOURS } from '../lab/highlight.js';
const roles = new Set(['INSTALLATION_OWNER','DOMAIN_ADMIN','SECURITY_ADMIN','KEY_ADMIN','DBA_DIAGNOSTICS']);
const uuid = '[a-f0-9-]{36}';
export function consoleOrigin(value) {
  const u = new URL(value);
  requireThat(u.protocol === 'https:' && !u.username && !u.password && u.pathname === '/' && !u.search && !u.hash,
    'INVALID_CONSOLE_ORIGIN', 'Use the exact HTTPS console origin, with no path or credentials.'); return u.origin;
}
export function installationStep(controls) {
  const keys = [
    ['enrol-key-0', 1, 'enroll'],
    ['finish-key-0', 1, 'verify'],
    ['enrol-key-1', 2, 'enroll'],
    ['finish-key-1', 2, 'verify'],
    ['unlock-with-key', null, 'unlock'],
  ];
  for (const [id, keyNumber, stage] of keys) {
    const control = controls.find(item => item.id === id);
    if (!control) continue;
    const waiting = /^waiting\b/i.test(control.label);
    return {
      stage, ...(keyNumber === null ? {} : { key_number: keyNumber }),
      status: waiting ? 'waiting_for_key' : control.disabled ? 'loading' : 'ready_to_open_prompt',
      ...(waiting || control.disabled ? {} : { selector: '#' + id }),
    };
  }
  if (controls.some(item => item.id === 'setup-token')) return { stage: 'setup_token' };
  if (controls.some(item => item.testid === 'mode-new')) return { stage: 'installation_choice' };
  if (controls.some(item => item.id === 'login-submit')) return { stage: 'admin_sign_in' };
  if (controls.some(item => item.id === 'reset-pwd-submit')) return { stage: 'password_rotation' };
  if (controls.some(item => item.id === 'domain-config-update')) {
    return { stage: 'domain_activation', requires_verified_sign_in_after_restart: true };
  }
  const keyOffer = controls.some(item => ['button', 'a'].includes(item.tag) && item.label === 'Register a security key');
  // Past every setup stage: the signed-in identity menu.
  // A signed-in admin with no security key also sees "Register a security key" under
  // "Needs you" on the landing. That is an offer on a signed-in
  // page, not a sign-in stage, so the identity menu wins.
  if (controls.some(item => item.testid === 'identity-trigger')) return { stage: 'signed_in', ...(keyOffer ? { key_offer: true } : {}) };
  if (keyOffer) return { stage: 'admin_sign_in_key_registration' };
  return { stage: 'inspect_console' };
}

export class BrowserAdapter {
  // `via` names who drives this adapter in the action log (cli or agent_mcp).
  // The control map comes from the run's approved release, else the pinned release.
  constructor(store, origin, launcher = chromium, secrets, { via = 'cli', controlMap } = {}) {
    this.store = store; this.origin = consoleOrigin(origin); this.launcher = launcher; this.secrets = secrets; this.sessions = new Map(); this.via = via;
    const lab = store.read().lab;
    this.controlMap = controlMap ?? runControlMap(lab, lab?.run_scope?.deployment?.release ?? pinnedRelease());
  }
  async session(role) {
    requireThat(roles.has(role), 'UNKNOWN_ACTOR', 'Select a configured lab role.');
    if (this.sessions.has(role)) return this.sessions.get(role);
    const dir = path.join(this.store.dir, 'browser', role); fs.mkdirSync(dir, { recursive:true,mode:0o700 });
    requireThat(!fs.lstatSync(dir).isSymbolicLink(), 'UNSAFE_BROWSER_PROFILE', 'Browser profile cannot be a symlink.');
    const context = await this.launcher.launchPersistentContext(dir, { channel:'chrome',headless:false,acceptDownloads:true,
      serviceWorkers:'block', viewport:{width:1280,height:900} });
    // No virtual authenticators, tracing, HAR, screenshots or saved passwords. Real WebAuthn UI stays visible.
    await context.route('**/*', route => {
      const u = new URL(route.request().url());
      return u.origin === this.origin ? route.continue() : route.abort('blockedbyclient');
    });
    // Whose window this is, on every page: title prefix and a role-coloured top bar.
    const mark = { prefix: rolePrefix(role, this.store.run.config.actors?.[role]), colour: ROLE_COLOURS[role] };
    if (context.addInitScript) await context.addInitScript(roleMark, mark);
    const page = context.pages()[0] ?? await context.newPage();
    if (context.addInitScript) await page.evaluate(roleMark, mark).catch(() => {});
    page.on('download',async download=>{
      try {
        if(new URL(download.url()).origin!==this.origin && !download.url().startsWith('blob:'+this.origin+'/')) {await download.cancel();return;}
        const target=path.join(this.store.dir,`private-download-${Date.now()}-${Math.random().toString(16).slice(2)}`);
        await download.saveAs(target);fs.chmodSync(target,0o600);
        this.store.change(s=>{s.private_downloads??=[];s.private_downloads.push({path:path.basename(target),sha256:sha(fs.readFileSync(target)),role,contents:'private_customer_material_not_in_report'});});
      } catch { this.store.change(s=>{s.download_failure=true;}); }
    });
    page.on('response', async response => {
      try {
        const u = new URL(response.url());
        const finish = new RegExp(`^/domains/${uuid}/jit/sessions/(${uuid})/open/(${uuid}|[A-Za-z0-9_-]{16,128})$`);
        if (u.origin !== this.origin || !finish.test(u.pathname) || response.request().method() !== 'POST' || response.status() !== 200) return;
        const body = await response.json(); const match = u.pathname.match(finish);
        if (body.uuid !== match[1] || body.state !== 'ACTIVE') return;
        this.store.change(s => { if (!s.key_interactions.some(k => k.operation_id === match[2])) s.key_interactions.push({
          role, actor:this.store.run.config.actors[role], operation:'jit_open', operation_id:match[2],session:body.uuid,
          result:'server_confirmed', observed_at:new Date().toISOString(), physical_model:'not_attested_by_runner' }); });
      } catch { /* Missing observation fails the corresponding case; never infer a touch. */ }
    });
    // A revoke the Security Admin pressed in their own window: the agent cannot revoke.
    page.on('response', async response => {
      try {
        const u = new URL(response.url()), revoke = new RegExp(`^/domains/${uuid}/jit/sessions/(${uuid})/revoke$`);
        if (u.origin !== this.origin || !revoke.test(u.pathname) || response.request().method() !== 'POST' || response.status() !== 200) return;
        const body = await response.json(), session = u.pathname.match(revoke)[1];
        this.store.change(s => { s.person_observations ??= []; if (!s.person_observations.some(o => o.operation === 'jit_revoke' && o.session === session)) s.person_observations.push({
          role, actor:this.store.run.config.actors[role], operation:'jit_revoke', session, state:body.state, verified:body.verified === true,
          observed_at:new Date().toISOString(), source:'person_in_own_window' }); });
      } catch { /* Missing observation leaves JIT-06 unobserved. */ }
    });
    // A requester trying to approve their own request in their own window (JIT-05): any approval call on a session, recorded with its status.
    page.on('response', async response => {
      try {
        const u = new URL(response.url()), approve = new RegExp(`^/domains/${uuid}/jit/sessions/(${uuid})/approv[a-z]*(/[A-Za-z0-9_-]{1,128})?$`);
        if (role !== 'DBA_DIAGNOSTICS' || u.origin !== this.origin || !approve.test(u.pathname) || response.request().method() !== 'POST') return;
        let code = null; try { code = (await response.json())?.code ?? null; } catch { /* no body */ }
        const session = u.pathname.match(approve)[1];
        this.store.change(s => { s.person_observations ??= []; s.person_observations.push({ role, actor:this.store.run.config.actors[role], operation:'self_approval_attempt', session,
          status:response.status(), code, observed_at:new Date().toISOString(), source:'person_in_own_window' }); });
      } catch { /* Missing observation leaves JIT-05 not_tested. */ }
    });
    const value = {context,page}; this.sessions.set(role,value);
    // A reattached long-lived window may be mid-ceremony: navigate only if it left the console.
    if (!page.url().startsWith(this.origin + '/') && page.url() !== this.origin) await page.goto(this.origin);
    return value;
  }
  async controls(role) {
    const {page} = await this.session(role);
    requireThat(new URL(page.url()).origin === this.origin,'BROWSER_ORIGIN_CHANGED','Browser left the pinned console.');
    // A load-balancer error page left from before the app was healthy holds no ceremony state: reload it.
    if (/^50[234]\b/.test(await page.title())) await page.reload();
    // Return control labels only, never page text, input values, cookies, localStorage or recovery material.
    return page.locator('button,input,select,a,[role="button"]').evaluateAll(nodes => nodes.slice(0,250).map(n => ({
      tag:n.tagName.toLowerCase(),id:n.id || undefined,testid:n.getAttribute('data-testid') || undefined,
      type:n.getAttribute('type') || undefined,name:n.getAttribute('name') || undefined,
      label:(n.getAttribute('aria-label') || (n.tagName === 'BUTTON' ? n.textContent : n.labels?.[0]?.textContent) || '').trim().slice(0,100),
      disabled:!!n.disabled }))).then(redact);
  }
  async inputType(role, selector) {
    const {page} = await this.session(role);
    requireThat(new URL(page.url()).origin === this.origin,'BROWSER_ORIGIN_CHANGED','Browser left the pinned console.');
    const loc = page.locator(selector); requireThat(await loc.count() === 1,'AMBIGUOUS_CONTROL','Selector must identify exactly one console control.');
    return loc.evaluate(n => n.tagName === 'INPUT' ? n.type : n.tagName.toLowerCase());
  }
  async act(role, action, selector, value, { via = this.via } = {}) {
    requireThat(typeof selector === 'string' && selector.length <= 300,'INVALID_SELECTOR','A bounded console selector is required.');
    const {page} = await this.session(role);
    requireThat(new URL(page.url()).origin === this.origin,'BROWSER_ORIGIN_CHANGED','Browser left the pinned console.');
    if (action === 'reload') {
      logAction(this.store, { via, role, action, selector:'page', path:new URL(page.url()).pathname, release:this.controlMap.release ?? null, class:'navigation', decision:'dispatched' });
      await page.reload(); return {role,action,result:'dispatched',minimum_physical_yubikeys:2,next:'Bastion pages do not refresh after an agent report; inspect the controls again.'};
    }
    const loc = page.locator(selector), n = await loc.count();
    requireThat(n === 1, n ? 'AMBIGUOUS_CONTROL' : 'CONTROL_NOT_FOUND', n ? `The selector matches ${n} controls; narrow it (for example append >> nth=0 after checking which one is meant).` : 'No control matches the selector on this page; inspect console_controls again.');
    const where = new URL(page.url()).pathname, base = { via, role, action, selector, path:where, release:this.controlMap.release ?? null };
    if (action === 'click') {
      // Person-only guard: classify before clicking; refuse and log a person's submit.
      const facts = await loc.evaluate(elementFacts), pageHas = {};
      for (const r of this.controlMap.agent_ok ?? []) if (r.page_has && !(r.page_has in pageHas)) pageHas[r.page_has] = await page.locator(r.page_has).count() > 0;
      const c = classify(this.controlMap, facts, { role, path:where, pageHas });
      const control = { tag:facts.tag, id:facts.id, testid:facts.testid, type:facts.type, label:facts.label };
      if (c.class === 'person_only') {
        logAction(this.store, { ...base, control, class:c.class, rule:c.rule, what:c.what, decision:'refused' });
        requireThat(false,'PERSON_ONLY_CONTROL',`This is a person-only submit (${c.what}). Do not press it: highlight it for the ${role} and wait for that person to press it in their own window.`);
      }
      logAction(this.store, { ...base, control, class:c.class, rule:c.rule, what:c.what, decision:'dispatched' });
      await loc.click({timeout:10000});
      return {role,action,result:'dispatched',class:c.class,minimum_physical_yubikeys:2,next:'Inspect console controls. When WebAuthn prompts, the intended human touches their own YubiKey.'};
    }
    // Fills and selects prepare a form for its person; logged once dispatched, never with values.
    const logged = () => logAction(this.store, { ...base, class:action === 'fill_secret' ? 'secret_fill_by_reference' : 'prepare', decision:'dispatched' });
    if (action === 'fill' || action === 'fill_secret') {
      let text = value;
      if (action === 'fill_secret') {
        if(value?.startsWith('LABS_MEMORY_')) {requireThat(this.secrets,'SECRET_UNAVAILABLE','No memory vault is bound.');await this.secrets.use(role,value,text=>loc.fill(text,{timeout:10000}));logged();return {role,action,result:'secret_filled',minimum_physical_yubikeys:2};}
        requireThat(/^LABS_SECRET_[A-Z0-9_]+$/.test(value),'INVALID_SECRET_REFERENCE','Secrets must reference a LABS_SECRET_ environment variable.');
        text = process.env[value]; requireThat(typeof text === 'string' && text.length > 0,'MISSING_SECRET','Referenced secret is not available in agent process memory.');
      } else requireThat((await loc.getAttribute('type')) !== 'password','SECRET_REFERENCE_REQUIRED','Password controls require an in-memory secret reference.');
      // Code editors (CodeMirror .cm-content) are contenteditable: type into them as a person would.
      if (action === 'fill' && (await loc.evaluate(el => el.isContentEditable === true)) === true) {
        await loc.click({timeout:10000}); await page.keyboard.press(process.platform === 'darwin' ? 'Meta+A' : 'Control+A'); await page.keyboard.insertText(text ?? '');
      } else await loc.fill(text,{timeout:10000});
    } else if (action === 'select') {
      const state = await loc.evaluate((el, v) => { const o = [...(el.options ?? [])].find(x => x.value === v || x.label === v || x.textContent.trim() === v); return o ? (o.disabled ? 'disabled' : 'ok') : 'missing'; }, value);
      requireThat(state !== 'disabled', 'OPTION_NOT_ENABLED_YET', 'That option is not enabled yet. Bastion enables it after the PostgreSQL agent\'s next report (up to ten minutes): wait, reload with console_action reload, then select again.');
      await loc.selectOption(value);
    } else if (action === 'check' || action === 'uncheck') await loc.setChecked(action === 'check',{timeout:10000});
    else requireThat(false,'UNKNOWN_BROWSER_ACTION','Only click, fill, fill_secret, select, check, uncheck and reload are supported.');
    logged();
    return {role,action,result:'dispatched',minimum_physical_yubikeys:2,next:'Inspect console controls. When WebAuthn prompts, the intended human touches their own YubiKey.'};
  }
  // Live highlight for the named person: an overlay only, never an
  // input event, so it is not an agent action and is not in the action log.
  async highlight(role, { step, control } = {}) {
    const {page} = await this.session(role);
    requireThat(new URL(page.url()).origin === this.origin,'BROWSER_ORIGIN_CHANGED','Browser left the pinned console.');
    const r = await showHighlight(page, { map:this.controlMap, role, person:this.store.run.config.actors?.[role], step, control,
      release:this.controlMap.release, path:new URL(page.url()).pathname });
    this.store.change(s => { s.lab ??= {}; const g = s.lab.guide ??= {};
      (g.highlights ??= []).push({ at:new Date().toISOString(), role, step:step ?? null, control:control ?? null, status:r.status });
      if (r.drift) (g.control_map_drift ??= []).push({ at:new Date().toISOString(), release:r.release, role, step:step ?? null, control:control ?? null, drift:r.drift }); });
    return { ...r, minimum_physical_yubikeys:2, next:`Tell the ${role} what to look for; they press the control themselves. Clear the highlight once the expected state is observed.` };
  }
  async clearHighlight(role) { const {page} = await this.session(role); return { role, removed: await clearHighlight(page) }; }
  async uploadFixture(role,selector,fixture) {
    requireThat(role==='DOMAIN_ADMIN','FIXTURE_ROLE_DENIED','Only the domain administrator uploads the synthetic schema migration.');
    const {page}=await this.session(role);
    requireThat(new URL(page.url()).origin===this.origin,'BROWSER_ORIGIN_CHANGED','Browser left the pinned console.');
    const loc=page.locator(selector);requireThat(await loc.count()===1&&await loc.getAttribute('type')==='file','INVALID_UPLOAD_CONTROL','Select exactly one file input.');
    await loc.setInputFiles({name:'lab-synthetic-payments.zip',mimeType:'application/zip',buffer:fixture.bytes});
    return {result:'fixture_selected_not_executed',sha256:fixture.sha256,next:'Agent submits the product migration flow and verifies its actual result.'};
  }
  async api(role, method, pathname, body, headers = {}) {
    const {page} = await this.session(role);
    requireThat(new URL(page.url()).origin === this.origin && pathname.startsWith('/domains/') && !/[?#\\]/.test(pathname),
      'API_PATH_DENIED','API calls must target a pinned console domain path.');
    if (method !== 'GET') logAction(this.store, { via:this.via, role, action:'api', method, path:pathname, class:'agent_ok', decision:'dispatched' });
    // Callers are product adapters, never a generic MCP fetch tool. Browser HttpOnly cookies remain in Chrome.
    return page.evaluate(async ({url,method,body,headers}) => {
      const response = await fetch(url,{method,credentials:'same-origin',redirect:'error',headers:{'Content-Type':'application/json',...headers},
        ...(body === undefined ? {} : {body:JSON.stringify(body)})});
      const text = await response.text(); let data;
      try { data=JSON.parse(text); } catch { data={}; }
      return {status:response.status,data,trace_id:response.headers.get('X-Trace-Id')};
    },{url:this.origin+pathname,method,body,headers});
  }
  async close() { for (const {context} of this.sessions.values()) await context.close(); this.sessions.clear(); }
}
