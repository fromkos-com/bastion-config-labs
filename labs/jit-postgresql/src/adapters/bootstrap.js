import { generateKeyPair, privateDecrypt, constants, randomBytes, randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { requireThat, sha } from './state.js';
const keyPair=promisify(generateKeyPair);
export class MemorySecrets {
  #values=new Map();
  put(role,value,expires){const ref=`LABS_MEMORY_${randomUUID().replaceAll('-','')}`;const entry={role,bytes:Buffer.from(value),expires};entry.timer=setTimeout(()=>{entry.bytes.fill(0);this.#values.delete(ref);},Math.max(0,expires-Date.now()));entry.timer.unref?.();this.#values.set(ref,entry);return ref;}
  async use(role,ref,consumer){const v=this.#values.get(ref);if(v&&v.expires<=Date.now()){v.bytes.fill(0);clearTimeout(v.timer);this.#values.delete(ref);}requireThat(v&&v.role===role&&v.expires>Date.now(),'SECRET_UNAVAILABLE','Secret is unavailable for this actor or expired.');clearTimeout(v.timer);this.#values.delete(ref);try{return await consumer(v.bytes.toString());}finally{v.bytes.fill(0);}}
  clear(){for(const v of this.#values.values()){v.bytes.fill(0);clearTimeout(v.timer);}this.#values.clear();}
}
// Run in the documented interactive Session Manager shell. Only ciphertext goes to the terminal/logs.
// Never use SendCommand/GetCommandInvocation or return a plaintext bootstrap value to an agent tool.
export const encryptScript=fs.readFileSync(new URL('../worker/bootstrap_encrypt.py',import.meta.url),'utf8');
export function bootstrapArtifacts() {
  return Object.fromEntries(Object.entries({
    adapter: './bootstrap.js',
    encryption_helper: '../worker/bootstrap_encrypt.py',
    terminal_relay: '../worker/bootstrap_pty.py',
    browser: './browser.js',
  }).map(([name, file]) => [name, sha(fs.readFileSync(new URL(file, import.meta.url)))]));
}
function quote(v){return `'${String(v).replaceAll("'","'\\''")}'`;}
export function terminalCommand(config,instance,platform=process.platform){
  requireThat(['darwin','linux'].includes(platform),'UNSUPPORTED_PTY_PLATFORM','Interactive bootstrap supports macOS and Linux agents.');
  const relay = fileURLToPath(new URL('../worker/bootstrap_pty.py', import.meta.url));
  return ['python3', [relay, '--target', instance, '--profile', config.profile, '--region', config.region]];
}
// The replacement password comes from the per-run OS secret store entry
// (src/lab/secrets.js), never from the environment or a static value.
export function requireOwnerPassword(value) {
  requireThat(typeof value === 'string' && value.length > 0,
    'OWNER_PASSWORD_REQUIRED','The per-run replacement password must be loaded from the OS secret store before setup.');
  requireThat(value.length >= 32 && value.length <= 128,
    'OWNER_PASSWORD_CONFIGURATION_INVALID','Use the generated per-run lab password (32 to 128 characters).');
  return value;
}

export async function readBootstrap(store,aws,scope,vault,{
  spawner=spawn, platform=process.platform, timeout=60000,
  ownerPassword, verify,
}={}){
  const replacement = requireOwnerPassword(ownerPassword);
  requireThat(typeof verify==='function','BOOTSTRAP_TARGET_CHECK_REQUIRED','The caller must verify the approved instance before any read.');
  await verify(store,aws,scope);
  const {publicKey,privateKey}=await keyPair('rsa',{modulusLength:4096});
  const nonce=randomBytes(24).toString('hex');const pub=publicKey.export({format:'der',type:'spki'}).toString('base64');
  const passwordOnly=scope.mode==='password_only';
  const encoded = Buffer.from(encryptScript).toString('base64');
  const helper = `exec(__import__("base64").b64decode("${encoded}"))`;
  const script = `sudo -n python3 -c ${quote(helper)} ${quote(pub)} ${quote(nonce)}${passwordOnly ? ' password-only' : ''}; exit\n`;
  const [file,args]=terminalCommand(aws.config,scope.instance_id,platform);
  const terminalEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('LABS_SECRET_')));
  Object.assign(terminalEnv, {AWS_PAGER:'', AWS_CLI_AUTO_PROMPT:'off'});
  const payload=await new Promise((resolve,reject)=>{
    let child,buffer='',answer,sent=false,finished=false;
    const stop=()=>{try{process.kill(-child.pid,'SIGTERM');}catch{child?.kill('SIGTERM');}};
    const finish=(error)=>{if(finished)return;finished=true;clearTimeout(timer);buffer='';if(error&&answer){answer.setup='';answer.password='';}stop();error?reject(error):resolve(answer);};
    const fail=()=>finish(Object.assign(new Error('Secure interactive bootstrap did not complete; no terminal output was retained.'),{code:'BOOTSTRAP_CHANNEL_FAILED'}));
    const timer=setTimeout(fail,timeout);
    try{child=spawner(file,args,{detached:true,stdio:['pipe','pipe','pipe'],env:terminalEnv});}catch{fail();return;}
    child.stdout.on('data',chunk=>{
      buffer+=chunk.toString().replace(/\x1b\[[0-9;]*[A-Za-z]/g,'').replaceAll('\r','');
      if(buffer.length>131072){fail();return;}
      if(!sent&&buffer.includes('Starting session with SessionId:')){sent=true;child.stdin.write(script);}
      const m=buffer.match(new RegExp(`(?:^|\\n)LABS_ENCRYPTED_${nonce}:([A-Za-z0-9+/=]{684})(?:\\n|$)`));
      if(m&&!answer){
        try{
          const plain=privateDecrypt({key:privateKey,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256'},Buffer.from(m[1],'base64'));
          try{answer=JSON.parse(plain.toString());requireThat(answer.nonce===nonce&&typeof answer.setup==='string'&&typeof answer.password==='string'&&Date.parse(answer.until)>Date.now(),'BOOTSTRAP_ENVELOPE_INVALID','Bootstrap envelope failed freshness checks.');}finally{plain.fill(0);}
        }catch{fail();}
      }
    });
    // Drain diagnostics without returning or saving them. They can contain terminal material.
    child.stderr.on('data',()=>{});child.once('error',fail);
    child.once('close',code=>{if(code===0&&answer)finish();else fail();});
  });
  const passwordExpiry = Math.min(Date.now() + 900000, Date.parse(scope.expires_at));
  const tokenExpiry = Math.min(Date.parse(payload.until), Date.now() + 300000, passwordExpiry);
  const owner = 'INSTALLATION_OWNER';
  requireThat(replacement !== payload.password,
    'OWNER_PASSWORD_UNCHANGED','The configured replacement must differ from the initial password.');
  const refs = {
    ...(passwordOnly ? {} : {
      setup_ref: vault.put(owner, payload.setup, tokenExpiry),
      password_ref: vault.put(owner, payload.password, passwordExpiry),
    }),
    current_password_ref: vault.put(owner, payload.password, passwordExpiry),
    new_password_ref: vault.put(owner, replacement, passwordExpiry),
    confirm_password_ref: vault.put(owner, replacement, passwordExpiry),
  };
  payload.setup='';payload.password='';
  store.change(s=>{s.bootstrap={result:'secrets_in_memory',stack_id:scope.stack_id,instance_id:scope.instance_id,expires_at:new Date(passwordExpiry).toISOString(),channel:'interactive_ssm_recipient_encrypted',observed_at:new Date().toISOString()};});
  return {...refs, expires_at:new Date(passwordExpiry).toISOString(),
    ...(passwordOnly ? {} : {setup_expires_at:new Date(tokenExpiry).toISOString()}),
    replacement_password_source:'os_secret_store',
    minimum_physical_yubikeys:2,
    next:passwordOnly ? 'Fill the current password to finish rotation.' : 'Fill the setup token. Keep the separate sign-in and current-password references for after the key ceremony.'};
}
