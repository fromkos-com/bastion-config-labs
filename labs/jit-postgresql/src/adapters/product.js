import { randomUUID } from 'node:crypto';
import { requireThat, sha } from './state.js';
export const PERSON_ONLY_ACTIONS = ['request', 'revoke'];
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
export class ProductAdapter {
  constructor(store,browser,domain) { requireThat(uuid(domain),'INVALID_DOMAIN','A real customer domain UUID is required.'); this.store=store;this.browser=browser;this.domain=domain; }
  async call(role, action, {session,sql,request,reason,operation_id} = {}) {
    const base=`/domains/${this.domain}/jit/sessions`;
    let method='GET',url=base,body,headers={};
    if (['read','query','revoke','end'].includes(action)) { requireThat(uuid(session),'INVALID_SESSION','An exact session UUID is required.');url+=`/${session}`; }
    const allowed={list:['DOMAIN_ADMIN','SECURITY_ADMIN','DBA_DIAGNOSTICS'],read:['DOMAIN_ADMIN','SECURITY_ADMIN','DBA_DIAGNOSTICS'],
      request:['SECURITY_ADMIN','DBA_DIAGNOSTICS'],query:['DBA_DIAGNOSTICS'],revoke:['DOMAIN_ADMIN','SECURITY_ADMIN'],end:['DBA_DIAGNOSTICS']};
    requireThat(allowed[action]?.includes(role),'PRODUCT_ACTION_DENIED','Action is not in this role’s lab contract.');
    // JIT request and revoke are attributed acts of a named person: that person presses them in their own window.
    requireThat(!PERSON_ONLY_ACTIONS.includes(action),'PERSON_ONLY_ACTION',`A JIT ${action} is done by the named person in their own window; the agent only observes it.`);
    if(action==='query') { requireThat(typeof sql==='string' && sql.length<=8192,'INVALID_LAB_SQL','Bounded lab SQL is required.');method='POST';url+='/queries';body={sql}; }
    if(action==='request') { method='POST';body=request;requireThat(uuid(request?.policyUuid) && request.reason?.includes(this.store.run.run_id),'UNBOUND_JIT_REQUEST','Request must reference the policy UUID and include this run ID in its reason.'); }
    if(action==='revoke'||action==='end') {method='POST';url+=`/${action}`; if(action==='revoke') {requireThat(reason?.includes(this.store.run.run_id),'AUDIT_REASON_REQUIRED','Audit reason must contain this run ID.');headers['X-Audit-Reason']=reason;} }
    const send=async()=>{
      const r=await this.browser.api(role,method,url,body,{'X-Trace-Id':randomUUID(),...headers});
      const safe={role,action,session,operation_id,status:r.status,code:r.data?.code,deny_code:r.data?.params?.denyCode,trace_id:r.trace_id,
        observed_at:new Date().toISOString(),response_digest:sha(r.data)};
      // Data lives only in memory for assertions. Persist metadata, never query rows or auth material.
      const artifact=this.store.artifact('api-observation',safe);
      this.store.change(s=>s.observations.push({...safe,artifact})); return r;
    };
    // Queries can be refused writes; never replay after a crash. Non-idempotent requests require reconciliation.
    if(method!=='GET') {
      const key=sha({role,action,session,body,reason,operation_id});
      const prior=this.store.read().operations.find(o=>o.key===key);
      requireThat(!prior,'PRODUCT_RECONCILIATION_REQUIRED','Inspect the product and observations before repeating this mutation.');
      this.store.change(s=>s.operations.push({key,kind:`product-${action}`,state:'started',started_at:new Date().toISOString()}));
      const result=await send();this.store.change(s=>{const op=s.operations.find(o=>o.key===key);op.state='completed';op.status=result.status;});return result;
    }
    return send();
  }
}
