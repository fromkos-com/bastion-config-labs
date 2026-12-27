import { requireThat, sha } from './state.js';
import { evaluate } from '../labs.js';
export async function collectLogs(store,aws,{log_group,from,to,max_pages=100}) {
  const start=Date.parse(from),end=Date.parse(to);
  // The workload stack is labs-<run>-workload; its log groups carry that name.
  const prefix=[`/bastion/labs-${store.run.run_id}/`,`/bastion/labs-${store.run.run_id}-workload/`].find(p=>log_group.startsWith(p))??`/bastion/labs-${store.run.run_id}/`;
  requireThat(log_group.startsWith(prefix),'LOG_SCOPE_DENIED','Read only this run’s exactly owned Bastion log groups.');
  requireThat(Number.isFinite(start) && Number.isFinite(end) && start<end && end-start<=86400000 && max_pages>=1 && max_pages<=1000,
    'INVALID_LOG_WINDOW','A bounded window of at most 24 hours is required.');
  await aws.identity(); const events=[],seen=new Set();let nextToken;let complete=false;
  for(let i=0;i<max_pages;i++) {
    const page=await aws.call('logs','filter-log-events',{logGroupName:log_group,startTime:start,endTime:end,...(nextToken?{nextToken}:{}),limit:1000});
    for(const e of page.events??[]) if(!seen.has(e.eventId)) {seen.add(e.eventId);events.push(e);}
    if(!page.nextToken) {complete=true;break;}
    requireThat(page.nextToken!==nextToken,'LOG_PAGINATION_STALLED','Log pagination stalled; evidence is incomplete.');nextToken=page.nextToken;
  }
  // Raw AWS messages may contain SQL or identifiers. Do not write unprojected log text to reports.
  const records=events.flatMap(e=>{
    try {const outer=JSON.parse(e.message);const p=typeof outer.payload==='string'?JSON.parse(outer.payload):outer;
      return [{source_event_id:e.eventId,timestamp:e.timestamp,record_digest:sha(e.message),
        domain:p.tenantId,actor:p.actorId,actor_role:p.actorRoles,event_type:p.eventType,
        object_id:p.eventObjectId,outcome:p.outcome,request_id:p.traceId,
        metadata:Object.fromEntries(Object.entries(p.metadata??{}).filter(([k])=>['policy','policyVersion','target','dba','decision','denyCode','verified','from','to','backendsClosed','backendsTerminated','sqlSha256'].includes(k)))}];
    } catch{return [{source_event_id:e.eventId,timestamp:e.timestamp,record_digest:sha(e.message),parse_result:'unsupported_log_format'}];}
  });
  const artifact=store.artifact('log-evidence',{log_group,from,to,complete,records});
  store.change(s=>s.log_evidence={artifact,complete,records});return {artifact,complete,records};
}
export function correlate(records,expected) {
  requireThat(Array.isArray(expected)&&expected.length>0,'AUDIT_EXPECTATIONS_REQUIRED','Explicit lifecycle and statement expectations are required.');
  const matches=expected.map(e=>{
    requireThat(e.domain&&e.actor&&e.object_id&&e.event_type&&e.outcome&&e.policy&&e.policy_version&&e.target&&e.request_id,
      'INCOMPLETE_AUDIT_EXPECTATION','Correlate domain, actor, session, event, outcome, policy/version, target and trace ID.');
    const found=records.filter(r=>r.domain===e.domain&&r.actor===e.actor&&r.object_id===e.object_id&&r.event_type===e.event_type&&r.outcome===e.outcome&&r.request_id===e.request_id&&
      r.metadata?.policy===e.policy&&String(r.metadata?.policyVersion)===String(e.policy_version)&&r.metadata?.target===e.target&&
      (!e.decision||r.metadata?.decision===e.decision)&&(!e.deny_code||r.metadata?.denyCode===e.deny_code));
    return {expectation_digest:sha(e),result:found.length?'passed':'not_tested',source_events:found.map(r=>r.source_event_id)};
  });return {result:matches.every(m=>m.result==='passed')?'passed':'not_tested',matches,chain_integrity:'not_verified_by_correlation'};
}
export function executionReport(store) {
  const s=store.read();const cases=store.run.cases.map(c=>({id:c.id,...(s.cases[c.id]??{result:'not_tested',evidence:[]})}));
  const overall=evaluate(Object.fromEntries(cases.map(c=>[c.id,c.result])));const all=overall.evaluation==='passed';
  const verified=all&&s.cleanup.result==='passed'&&s.release_verification?.result==='passed';
  return {version:1,run_id:store.run.run_id,minimum_physical_yubikeys:2,declared_physical_yubikeys:store.run.config.yubikeys.declared_available,
    automation:'Agent performs all operational work; humans only complete prompted physical YubiKey touches/PIN/UV.',
    result:verified?'passed':(s.cleanup.result==='failed'||cases.some(c=>c.result==='failed'))?'failed':'not_tested',cases,optional_cases:overall.optional_cases,optional_not_tested:overall.optional_not_tested,
    subscription_cancellation:{operator:'buyer',result:'buyer_managed',lab_completion_gate:false},
    bootstrap:s.bootstrap??{result:'not_tested'},iac_package:s.iac_package??{result:'not_tested'},guard:s.guard?{status:s.guard.status,manifest_digest:s.guard.manifest_digest,stack_id:s.guard.stack_id,verified_at:s.guard.verified_at,code_sha256:s.guard.code_sha256,template_digest:s.guard.template_digest,target_stack_id:s.guard.manifest.stack_id,expires_at:s.guard.manifest.expires_at}:{result:'not_tested'},key_interactions:s.key_interactions,operations:s.operations,resources:s.resources,cleanup:s.cleanup,
    audit:s.log_evidence?{artifact:s.log_evidence.artifact,complete:s.log_evidence.complete}: {result:'not_tested'},
    release_verification:s.release_verification??{result:'not_tested'},
    residual_cost:s.cleanup.result==='passed'?'See retained evidence storage and Marketplace subscription terms.':'Unknown until complete service inventory is verified; TTL is not a spending cap.',
    limitations:['Log correlation does not verify the audit chain or replace a signed evidence pack.']};
}
