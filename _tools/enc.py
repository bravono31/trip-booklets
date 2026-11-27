"""Usage: TB_PW=... python3 enc.py OUTREPO
旅行フォルダの平文（../gh2 など）を暗号化して OUTREPO に書き出す"""
import os,sys,json,hashlib,secrets,re,glob
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
H=os.path.dirname(os.path.abspath(__file__)); OUT=sys.argv[1]; PW=os.environ['TB_PW']
sf=H+'/salt.txt'
if not os.path.exists(sf): open(sf,'w').write(secrets.token_hex(16))
SALT=open(sf).read().strip()
key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(SALT),iterations=200000).derive(PW.encode())
A=AESGCM(key)
def enc(data,path):
    iv=secrets.token_bytes(12); os.makedirs(os.path.dirname(path),exist_ok=True)
    open(path,'wb').write(iv+A.encrypt(iv,data,None))
TRIPS=json.load(open(H+'/trips.json'))   # [{"dir":"setouchi","src":"../gh2","title":..,"sub":..}]
open(OUT+'/lock.js','w').write(open(H+'/lock.js').read().replace('__SALT__',SALT))
sh=open(H+'/shell.html').read()
items=''
for t in TRIPS:
    src=os.path.join(H,t['src']); d=os.path.join(OUT,t['dir'])
    for f in glob.glob(d+'/a/*.enc'): os.remove(f)
    assets={}
    for f in sorted(glob.glob(src+'/img/*')+glob.glob(src+'/map/*')):
        rel=os.path.relpath(f,src); name='a/'+hashlib.sha256((SALT+rel).encode()).hexdigest()[:16]+'.enc'
        enc(open(f,'rb').read(),os.path.join(d,name)); assets[rel]=name
    html=open(src+'/index.html').read()
    enc(json.dumps({'html':html,'assets':assets},ensure_ascii=False).encode(),d+'/page.enc')
    open(d+'/index.html','w').write(sh.replace('__LOCK__','../lock.js').replace('__PAY__','page.enc'))
    items+=f'<li><a class="c" href="{t["dir"]}/"><strong>{t["title"]}</strong><span>{t["sub"]}</span></a></li>'
root=open(H+'/root.html').read().replace('__LIST__',items)
enc(json.dumps({'html':root,'assets':{}},ensure_ascii=False).encode(),OUT+'/index.enc')
open(OUT+'/index.html','w').write(sh.replace('__LOCK__','lock.js').replace('__PAY__','index.enc'))
open(OUT+'/.nojekyll','w').write('')
print('ok',len(TRIPS))
