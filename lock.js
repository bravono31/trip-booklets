/* 共通パスワードで暗号化したページを開く（PBKDF2-SHA256 + AES-GCM）
   TB2形式: パスワードから作った X25519 の鍵で開く（パスワードを渡さずに新しい旅を暗号化できる） */
(()=>{
const SALT='280ac9377cad555ed0963ec9eba54765',ITER=200000,PW='tb-pw';
const sc=document.currentScript,PAY=sc.dataset.payload,BASE=new URL('.',location.href);
const hex=h=>new Uint8Array(h.match(/../g).map(x=>parseInt(x,16)));
const te=new TextEncoder();
async function bits(pw){const k=await crypto.subtle.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:hex(SALT),iterations:ITER,hash:'SHA-256'},k,256))}
async function oldKey(b){return crypto.subtle.importKey('raw',b,{name:'AES-GCM'},false,['decrypt'])}
async function xPriv(b){
  const h=await crypto.subtle.importKey('raw',b,'HKDF',false,['deriveBits']);
  const d=new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(0),info:te.encode('tb-x25519-v1')},h,256));
  const p8=new Uint8Array(48);p8.set(hex('302e020100300506032b656e04220420'));p8.set(d,16);
  return crypto.subtle.importKey('pkcs8',p8,{name:'X25519'},true,['deriveBits'])}
async function pubOf(b){const j=await crypto.subtle.exportKey('jwk',await xPriv(b));return Uint8Array.from(atob(j.x.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))}
async function tripKey(b,epub){
  const priv=await xPriv(b),mypub=await pubOf(b);
  const ep=await crypto.subtle.importKey('raw',epub,{name:'X25519'},false,[]);
  const sh=await crypto.subtle.deriveBits({name:'X25519',public:ep},priv,256);
  const h=await crypto.subtle.importKey('raw',sh,'HKDF',false,['deriveBits']);
  const salt=new Uint8Array(64);salt.set(epub);salt.set(mypub,32);
  const k=await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info:te.encode('tb-trip-v1')},h,256);
  return crypto.subtle.importKey('raw',k,{name:'AES-GCM'},false,['decrypt'])}
async function get(path){const r=await fetch(new URL(path,BASE),{cache:'no-cache'});if(!r.ok)throw new Error('fetch '+path);return new Uint8Array(await r.arrayBuffer())}
const aes=(k,b)=>crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},k,b.slice(12));
const isTB2=r=>r[0]===84&&r[1]===66&&r[2]===50;
async function unlock(pw,raw){const b=await bits(pw);
  if(isTB2(raw)){const k=await tripKey(b,raw.slice(3,35));return {k,p:await aes(k,raw.slice(35))}}
  const k=await oldKey(b);return {k,p:await aes(k,raw)}}
window.__tb={bits,pubOf,unlock,get};
if(sc.dataset.mode==='lib')return;
const $=id=>document.getElementById(id);
async function open(pw){
  let k,p;
  try{const r=await unlock(pw,await get(PAY));k=r.k;p=JSON.parse(new TextDecoder().decode(r.p))}catch(e){return false}
  try{localStorage.setItem(PW,pw)}catch(_){}
  $('lm').textContent='読み込み中…';
  const map={};
  await Promise.all(Object.entries(p.assets||{}).map(async([orig,enc])=>{
    const ty=orig.endsWith('.svg')?'image/svg+xml':'image/jpeg';
    map[orig]=URL.createObjectURL(new Blob([await aes(k,await get(enc))],{type:ty}));
  }));
  let h=p.html;
  for(const [o,u] of Object.entries(map))h=h.split('"'+o+'"').join('"'+u+'"');
  h=h.replace('<head>','<head><script>window.__IMG='+JSON.stringify(map)+'<\/script>');
  document.open();document.write(h);document.close();
  return true;
}
async function start(){
  let pw=null;try{pw=localStorage.getItem(PW)}catch(_){}
  if(pw&&await open(pw))return;
  $('lf').hidden=false;$('lm').textContent='';$('pw').focus();
}
$('lf').addEventListener('submit',async e=>{e.preventDefault();$('lm').textContent='確認中…';
  if(!(await open($('pw').value))){$('lm').textContent='パスワードが違います';$('pw').select()}});
start();
})();
