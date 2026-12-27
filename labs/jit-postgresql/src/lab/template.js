// CloudFormation template parsing, parameter validation and the
// checks on what a release can do.
import { parseDocument, isMap, isSeq, isScalar } from 'yaml';
import { requireThat, sha } from '../adapters/state.js';
export function canonical(v){return JSON.stringify(v,(_,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x);}
export const contractHash=v=>sha(canonical(v));
export function templateObject(body){
  if(typeof body==='object'&&body)return body;
  const doc=parseDocument(body);requireThat(!doc.errors.length,'INVALID_BUYER_TEMPLATE','Template cannot be parsed.');
  const tags={Ref:'Ref',Condition:'Condition',Sub:'Fn::Sub',GetAtt:'Fn::GetAtt',Join:'Fn::Join',Select:'Fn::Select',Split:'Fn::Split',If:'Fn::If',Equals:'Fn::Equals',Not:'Fn::Not',And:'Fn::And',Or:'Fn::Or',FindInMap:'Fn::FindInMap',Base64:'Fn::Base64',ImportValue:'Fn::ImportValue',GetAZs:'Fn::GetAZs',Cidr:'Fn::Cidr'};
  function read(n){if(!n)return null;let v;if(isMap(n))v=Object.fromEntries(n.items.map(p=>[read(p.key),read(p.value)]));else if(isSeq(n))v=n.items.map(read);else if(isScalar(n))v=n.value;else throw Error('Unsupported template node');
    if(n.tag?.startsWith('!')){const tag=tags[n.tag.slice(1)];requireThat(tag,'UNKNOWN_TEMPLATE_TAG','Unsupported template tag.');if(tag==='Fn::GetAtt'&&typeof v==='string')v=v.split('.');return {[tag]:v};}return v;}
  return read(doc.contents);
}
// Intrinsics CloudFormation resolves with the service role's own permissions,
// plus dynamic references. Each must be declared in the release profile so the
// generated workload role covers it.
export function templateIntrinsics(template){
  const found=new Set();
  (function walk(v){if(Array.isArray(v))return v.forEach(walk);if(v&&typeof v==='object')return Object.entries(v).forEach(([k,x])=>{if(k==='Fn::GetAZs'||k==='Fn::ImportValue')found.add(k);walk(x);});
    if(typeof v==='string'&&v.includes('{{resolve:'))found.add('{{resolve}}');})(template.Resources);
  return [...found].sort();
}
// A template hash alone does not bind its parameters, service role or target.
// Check the service's actual change set before installing cleanup or executing it.
export function buyerParameters(template,parameters) {
  requireThat(template&&typeof template==='object'&&Object.keys(template.Resources??{}).length>0,
    'INVALID_BUYER_TEMPLATE','Require a buyer template with declared resources.');
  const expected={};
  for(const [key,definition] of Object.entries(template.Parameters??{})) {
    requireThat(!definition.NoEcho,'SECRET_TEMPLATE_PARAMETER_DENIED','Lab deployment plans cannot persist secret template parameters.');
    const value=Object.hasOwn(parameters,key)?parameters[key]:definition.Default;
    requireThat(value!==undefined,'MISSING_TEMPLATE_PARAMETER','A required buyer template parameter is missing.');
    expected[key]=String(value);
  }
  requireThat(Object.keys(parameters).every(k=>Object.hasOwn(expected,k)),'UNKNOWN_TEMPLATE_PARAMETER','Plan contains an unknown buyer template parameter.');
  return expected;
}

// A release can build PostgreSQL itself only if its installation template has the switch for it.
export const createsPostgres=template=>Object.hasOwn(template?.Parameters??{},'PostgresDeployments');
