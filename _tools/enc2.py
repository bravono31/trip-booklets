"""Usage: python3 enc2.py OUTREPO TRIPDIR SRCDIR
公開鍵（_tools/pub.txt、key.html で作る）で1つの旅を暗号化する（TB2形式）。パスワードは使わない。
旅行一覧（index.enc）も trips.json から作り直して TB2 で書き出す。他の旅のファイルには触らない。"""
import os,sys,json,hashlib,secrets,glob,base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
H=os.path.dirname(os.path.abspath(__file__)); OUT,DIR,SRC=sys.argv[1:4]
SALT=open(H+'/salt.txt').read().strip()
p=open(H+'/pub.txt').read().strip()
assert p.startswith('tbpub1:'); PUB=base64.b64decode(p[7:]); assert len(PUB)==32
def newkey():
    e=X25519PrivateKey.generate(); ep=e.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sh=e.exchange(X25519PublicKey.from_public_bytes(PUB))
    k=HKDF(algorithm=hashes.SHA256(),length=32,salt=ep+PUB,info=b'tb-trip-v1').derive(sh)
    return ep,AESGCM(k)
def seal(A,data):
    iv=secrets.token_bytes(12); return iv+A.encrypt(iv,data,None)
def wr(path,b):
    os.makedirs(os.path.dirname(path),exist_ok=True); open(path,'wb').write(b)
TRIPS=json.load(open(H+'/trips.json'))
sh=open(H+'/shell.html').read()
open(OUT+'/lock.js','w').write(open(H+'/lock.js').read().replace('__SALT__',SALT))
open(OUT+'/key.html','w').write(open(H+'/key.html').read())
# 旅
d=os.path.join(OUT,DIR); ep,A=newkey()
for f in glob.glob(d+'/a/*.enc'): os.remove(f)
assets={}
for f in sorted(glob.glob(SRC+'/img/*')+glob.glob(SRC+'/map/*')):
    rel=os.path.relpath(f,SRC); name='a/'+hashlib.sha256((SALT+DIR+rel).encode()).hexdigest()[:16]+'.enc'
    wr(os.path.join(d,name),seal(A,open(f,'rb').read())); assets[rel]=name
html=open(SRC+'/index.html').read()
wr(d+'/page.enc',b'TB2'+ep+seal(A,json.dumps({'html':html,'assets':assets},ensure_ascii=False).encode()))
open(d+'/index.html','w').write(sh.replace('__LOCK__','../lock.js').replace('__PAY__','page.enc'))
# 旅行一覧
items=''.join(f'<li><a class="c" href="{t["dir"]}/"><strong>{t["title"]}</strong><span>{t["sub"]}</span></a></li>' for t in TRIPS)
ep,A=newkey()
root=open(H+'/root.html').read().replace('__LIST__',items)
wr(OUT+'/index.enc',b'TB2'+ep+seal(A,json.dumps({'html':root,'assets':{}},ensure_ascii=False).encode()))
open(OUT+'/index.html','w').write(sh.replace('__LOCK__','lock.js').replace('__PAY__','index.enc'))
open(OUT+'/.nojekyll','w').write('')
print('ok',DIR,len(assets),'assets;',len(TRIPS),'trips listed')
