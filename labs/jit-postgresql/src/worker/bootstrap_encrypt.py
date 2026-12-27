# Executed through the documented interactive SSM shell. Never prints plaintext or diagnostics.
import base64, datetime, json, os, re, subprocess, sys, tempfile

def envelope(public_key, nonce, read_file, password_only=False):
    password_file=read_file('/opt/bastion/configs/admin_pwd')
    password=next(s.strip() for s in password_file.splitlines() if s.strip() and not s.startswith('#'))
    if password_only:
        setup = ''
        until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).isoformat()
    else:
        token_file = read_file('/opt/bastion/configs/setup_token')
        setup = next(s.strip() for s in token_file.splitlines() if s.strip() and not s.startswith('#'))
        until = re.search(r'# valid until ([^\s]+)', token_file).group(1)
    if datetime.datetime.fromisoformat(until.replace('Z','+00:00'))<=datetime.datetime.now(datetime.timezone.utc):raise ValueError('expired')
    data=json.dumps({'nonce':nonce,'setup':setup,'password':password,'until':until},separators=(',',':')).encode()
    if len(data)>446:raise ValueError('envelope size')
    with tempfile.TemporaryDirectory(prefix='labs-public-') as folder:
        key=os.path.join(folder,'recipient.der')
        with open(key,'xb') as f:os.chmod(key,0o600);f.write(base64.b64decode(public_key,validate=True))
        result=subprocess.run(['openssl','pkeyutl','-encrypt','-pubin','-keyform','DER','-inkey',key,'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256'],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True)
    return 'LABS_ENCRYPTED_'+nonce+':'+base64.b64encode(result.stdout).decode()
if __name__=='__main__':
    try:
        print(envelope(sys.argv[1],sys.argv[2],lambda p:open(p,encoding='utf8').read(), password_only=sys.argv[3:] == ['password-only']),flush=True)
    except Exception:
        print('LABS_BOOTSTRAP_FAILED',file=sys.stderr);sys.exit(1)
