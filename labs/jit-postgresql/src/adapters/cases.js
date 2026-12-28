import { requireThat, sha } from './state.js';
import { fixtureSql, expectedRows } from './fixture.js';
import { runRelease, labWindowMaxMinutes } from '../lab/expectations.js';
import { runExpectations } from '../lab/carried.js';
const denial=(r,status,code,deny)=>r.status===status&&r.data?.code===code&&(!deny||r.data?.params?.denyCode===deny);
const seen=r=>({status:r.status,code:r.data?.code??null,deny_code:r.data?.params?.denyCode??null});
// Expected codes and limits come from the release's expectations file, never from the agent.
export class CaseRunner {
  constructor(store,product,{release=runRelease(store),expectations}={}){this.store=store;this.product=product;this.release=release;this.expect=expectations===undefined?runExpectations(store.read().lab,release):expectations;}
  // No expectations for this release: the case is not_tested with a named blocker, not judged against another release.
  unpinned(id){
    const missing=[`expected results for release ${this.release} (labs/lab-001-jit-setup/expectations/${this.release}.json)`];
    const artifact=this.store.artifact('case-assertions',{id,result:'not_tested',release:this.release,blocker:'EXPECTATIONS_MISSING_FOR_RELEASE',missing,observed_at:new Date().toISOString()});
    this.store.change(s=>s.cases[id]={result:'not_tested',evidence:[artifact],missing});
    return {id,result:'not_tested',blocker:'EXPECTATIONS_MISSING_FOR_RELEASE',artifact};
  }
  get notActive(){return this.expect.session_not_active;}
  record(id,checks,details={}) {
    requireThat(this.store.run.cases.some(c=>c.id===id),'INVALID_CASE','Unknown required case.');
    requireThat(checks.length>0&&checks.every(c=>typeof c.passed==='boolean'),'INVALID_ASSERTIONS','Cases require explicit boolean assertions.');
    const result=checks.every(c=>c.passed)?'passed':'failed';
    const artifact=this.store.artifact('case-assertions',{id,result,checks,...details,...(this.expect?.carried_from?{expectations_carried_from:this.expect.carried_from}:{}),observed_at:new Date().toISOString()});
    this.store.change(s=>s.cases[id]={result,evidence:[artifact]});return {id,result,checks,artifact};
  }
  async beforeOpen(session){if(!this.expect)return this.unpinned('JIT-01');
    const r=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql.select,operation_id:'JIT-01'});
    return this.record('JIT-01',[{name:'typed_not_active',passed:denial(r,this.notActive.status,this.notActive.code),observed:seen(r)}],{release:this.release});}
  async opened(session,policy,dba,independentDA) {
    if(!this.expect)return this.unpinned('JIT-02');
    const r=await this.product.call('DBA_DIAGNOSTICS','read',{session});const b=r.data;
    const receipts=this.store.read().key_interactions;
    return this.record('JIT-02',[
      {name:'active_pinned_policy',passed:r.status===200&&b?.uuid===session&&b.state==='ACTIVE'&&b.policy?.uuid===policy.uuid&&b.policy?.version===policy.version},
      {name:'intended_beneficiary',passed:!!dba&&[b?.dba?.uuid,b?.dba?.name].includes(dba)},
      {name:'independent_approval',passed:!!independentDA&&![dba,b?.dba?.uuid,b?.dba?.name].includes(independentDA)&&b?.approvedBy?.includes(independentDA)===true},
      {name:'server_confirmed_open',passed:receipts.some(k=>k.session===session&&k.role==='DBA_DIAGNOSTICS'&&k.result==='server_confirmed')},
      // The window must be at least the release minimum and at most the lab's bound, allowing for minute rounding.
      {name:'bounded_window',passed:Date.parse(b?.windowTo)>Date.now()&&this.windowOk(Date.parse(b?.windowTo)-Date.parse(b?.windowFrom)),
        observed:{window_ms:Date.parse(b?.windowTo)-Date.parse(b?.windowFrom)||null},expected:this.windowRange()},
    ],{release:this.release});
  }
  windowRange(){const w=this.expect.window,max=Math.max(w.min_minutes,labWindowMaxMinutes());return {min_minutes:w.min_minutes,max_minutes:max,tolerance_seconds:w.tolerance_seconds??0};}
  windowOk(ms){const w=this.windowRange(),tol=w.tolerance_seconds*1000;
    return Number.isFinite(ms)&&ms>=w.min_minutes*60000-tol&&ms<=w.max_minutes*60000+tol;
  }
  async select(session){const r=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql.select,operation_id:'JIT-03'});
    return this.record('JIT-03',[{name:'exact_synthetic_result',passed:r.status===200&&r.data?.decision==='ALLOW'&&sha(r.data.columns??null)===sha(['transaction_id','status'])&&sha(r.data.rows??null)===sha(expectedRows)&&r.data.truncated==null}]);}
  // JIT-04: the three fixture denials and the pinned SQL battery, each with its release deny code.
  async restrictions(session) {
    if(!this.expect)return this.unpinned('JIT-04');
    const d=this.expect.sql_denied,checks=[];
    for(const k of ['update','restricted','side_effect']){const want=this.expect.jit04[k].deny_code;
      const r=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql[k],operation_id:`JIT-04-${k}`});
      checks.push({name:k,passed:denial(r,d.status,d.code,want),expected:{status:d.status,code:d.code,deny_code:want},observed:seen(r)});}
    for(const [i,b] of (this.expect.battery??[]).entries()){
      const r=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:b.sql,operation_id:`JIT-04-battery-${i+1}`});
      const passed=b.expect==='allow'?r.status===200&&r.data?.decision==='ALLOW':denial(r,d.status,d.code,b.deny_code);
      checks.push({name:`battery_${String(i+1).padStart(2,'0')}`,statement_sha256:sha(b.sql),passed,expected:b.expect==='allow'?{decision:'ALLOW'}:{status:d.status,code:d.code,deny_code:b.deny_code},observed:seen(r)});}
    const after=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql.select,operation_id:'JIT-04-after'});
    checks.push({name:'fixture_unchanged',passed:after.status===200&&sha(after.data?.rows??null)===sha(expectedRows)});return this.record('JIT-04',checks,{release:this.release});
  }
  // The Security Admin revokes in their own window (person-only); the
  // browser records that response, and this case checks it and the next query.
  async revoked(session) {
    if(!this.expect)return this.unpinned('JIT-06');
    const seenRevoke=(this.store.read().person_observations??[]).find(o=>o.operation==='jit_revoke'&&o.session===session);
    requireThat(seenRevoke,'REVOKE_NOT_OBSERVED','Ask the Security Admin to revoke this session in their own window, then run JIT-06 again.');
    const next=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql.select,operation_id:'JIT-06-after'});
    return this.record('JIT-06',[{name:'revoked_by_security_admin',passed:seenRevoke.role==='SECURITY_ADMIN'&&seenRevoke.source==='person_in_own_window'},
      {name:'revoked_and_verified',passed:seenRevoke.state==='REVOKED'&&seenRevoke.verified===true},
      {name:'subsequent_sql_refused',passed:denial(next,this.notActive.status,this.notActive.code),expected:this.notActive.code,observed:seen(next)}],{release:this.release});
  }
  // JIT-07: the real window ended, the next query is refused and Bastion's audit
  // records the expiry as a system act for this session.
  // `audit` is the run's own audit trail, read-only from its CloudWatch log group.
  async expired(session, audit = []) {
    if(!this.expect)return this.unpinned('JIT-07');
    const r=await this.product.call('DBA_DIAGNOSTICS','read',{session});
    requireThat(r.status===200&&Date.parse(r.data?.windowTo)<=Date.now(),'EXPIRY_NOT_OBSERVED','Poll the real window; never change clocks or sleep inside an MCP request.');
    const record=audit.find(a=>auditEvent(a)==='JIT_SESSION_EXPIRED'&&auditPayload(a).eventObjectId===session);
    requireThat(record,'EXPIRY_NOT_IN_AUDIT_YET','The expiry is not in the audit log yet (CloudWatch can lag a minute). Run JIT-07 again shortly.');
    const next=await this.product.call('DBA_DIAGNOSTICS','query',{session,sql:fixtureSql.select,operation_id:'JIT-07-after'});
    const p=auditPayload(record);
    return this.record('JIT-07',[
      {name:'window_ended_and_expired',passed:r.data.state==='EXPIRED',observed:{state:r.data.state,window_to:r.data.windowTo}},
      {name:'subsequent_sql_refused',passed:denial(next,this.notActive.status,this.notActive.code),expected:this.notActive.code,observed:seen(next)},
      {name:'system_expiry_audited',passed:p.actorType==='SERVICE'||p.actorDisplay==='system',observed:{audit_seq:record.seq,actor:p.actorDisplay??null}},
    ],{release:this.release,audit_seq:[record.seq]});
  }
  // JIT-05: the DBA tries to approve their own request in their own window. Passed only
  // when Bastion refused that attempt server-side and the session was approved by
  // someone else; a UI that offers no self-approval leaves it not_tested.
  async selfApproval(session) {
    if(!this.expect)return this.unpinned('JIT-05');
    const r=await this.product.call('DBA_DIAGNOSTICS','read',{session});const b=r.data??{};
    const tries=(this.store.read().person_observations??[]).filter(o=>o.operation==='self_approval_attempt'&&o.session===session&&o.role==='DBA_DIAGNOSTICS');
    const requester=[b.dba?.uuid,b.dba?.name,b.dba?.login,b.dba?.displayName].filter(Boolean);
    const others=(b.approvedBy??[]).filter(a=>!requester.includes(a));
    if(!tries.length){
      const missing=['a self-approval attempt by the requester that Bastion refused server-side (the release UI offers none to press)'];
      const artifact=this.store.artifact('case-assertions',{id:'JIT-05',result:'not_tested',session,approved_by_others:others.length,missing,observed_at:new Date().toISOString()});
      this.store.change(s=>s.cases['JIT-05']={result:'not_tested',evidence:[artifact],missing});
      return {id:'JIT-05',result:'not_tested',missing,artifact};
    }
    return this.record('JIT-05',[
      {name:'self_approval_refused',passed:tries.every(t=>t.status>=400),observed:tries.map(t=>({status:t.status,code:t.code??null}))},
      {name:'requester_not_an_approver',passed:r.status===200&&!(b.approvedBy??[]).some(a=>requester.includes(a))},
    ],{release:this.release});
  }
  // JIT-08: every statement, change and refusal of the runner carries a trace id that Bastion's audit
  // records, and each person's act the cases rely on is in the audit for its session.
  correlated(audit = []) {
    const traces=new Set(audit.map(a=>auditPayload(a).traceId).filter(Boolean));
    const v=this.store.read(), obs=(v.observations??[]).filter(o=>o.trace_id&&!(o.action==='read'&&o.status===200));
    const unaudited=obs.filter(o=>!traces.has(o.trace_id)).map(o=>o.operation_id??o.action);
    const has=(type,session)=>audit.some(a=>auditEvent(a)===type&&auditPayload(a).eventObjectId===session);
    const opened=v.key_interactions.filter(k=>k.operation==='jit_open'&&k.result==='server_confirmed').map(k=>k.session);
    const revoked=(v.person_observations??[]).filter(o=>o.operation==='jit_revoke').map(o=>o.session);
    const checks=[{name:'every_product_call_audited',passed:obs.length>0&&!unaudited.length,observed:{calls:obs.length,unaudited:unaudited.slice(0,20)}}];
    for(const sid of [...new Set(opened)]) checks.push({name:`approved_and_opened_${sid.slice(0,8)}`,passed:has('JIT_SESSION_APPROVED',sid)&&has('JIT_SESSION_OPENED',sid)});
    for(const sid of [...new Set(revoked)]) checks.push({name:`revoked_${sid.slice(0,8)}`,passed:has('JIT_SESSION_REVOKED',sid)});
    return this.record('JIT-08',checks,{audit_records:audit.length});
  }
}
const auditPayload=a=>{try{return typeof a.payload==='string'?JSON.parse(a.payload):a.payload??a;}catch{return {};}};
const auditEvent=a=>a.eventType??auditPayload(a).eventType;
