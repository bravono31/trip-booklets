/* 共通パスワードで暗号化したページを開く（PBKDF2-SHA256 + AES-GCM） */
(()=>{
const SALT='280ac9377cad555ed0963ec9eba54765',ITER=200000,PW='tb-pw';
const sc=document.currentScript,PAY=sc.dataset.payload,BASE=new URL('.',location.href);
const hex=h=>new Uint8Array(h.match(/../g).map(x=>parseInt(x,16)));
async function key(pw){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:hex(SALT),iterations:ITER,hash:'SHA-256'},k,{name:'AES-GCM',length:256},false,['decrypt'])}
async function dec(k,path){const r=await fetch(new URL(path,BASE),{cache:'no-cache'});if(!r.ok)throw new Error('fetch '+path);
  const b=new Uint8Array(await r.arrayBuffer());return crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},k,b.slice(12))}
const $=id=>document.getElementById(id);
async function open(pw){
  const k=await key(pw);let p;
  try{p=JSON.parse(new TextDecoder().decode(await dec(k,PAY)))}catch(e){return false}
  try{localStorage.setItem(PW,pw)}catch(_){}
  $('lm').textContent='読み込み中…';
  const map={};
  await Promise.all(Object.entries(p.assets||{}).map(async([orig,enc])=>{
    const ty=orig.endsWith('.svg')?'image/svg+xml':'image/jpeg';
    map[orig]=URL.createObjectURL(new Blob([await dec(k,enc)],{type:ty}));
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
