'use strict';
(async function openInvitation(){
  const show=(heading,explanation,loading=false)=>{
    document.body.classList.toggle('loading',loading);
    document.querySelector('h1').textContent=heading;
    document.querySelector('p').textContent=explanation;
  };
  // Discard the URL capability before requesting the ciphertext. No cookies or storage.
  let fragment=location.hash;
  if(fragment||location.search) history.replaceState(null,'',location.pathname);
  if(!fragment)return;
  const bad=()=>show('Посилання не відкривається','Перевірте, чи ви скопіювали адресу повністю, або попросіть у відправника нове посилання.');
  if(!/^#k=[A-Za-z0-9_-]{43}$/.test(fragment))return bad();
  if(!globalThis.crypto?.subtle||!window.isSecureContext||!window.DecompressionStream){
    return show('Потрібен сучасний браузер','Відкрийте повне HTTPS-посилання в оновленій версії Safari, Chrome, Edge або Firefox.');
  }
  let raw;
  try {
    const encoded=fragment.slice(3).replaceAll('-','+').replaceAll('_','/')+'=';
    fragment='';
    const binary=atob(encoded);
    if(binary.length!==32 || btoa(binary)!==encoded)return bad();
    raw=Uint8Array.from(binary,c=>c.charCodeAt(0));
  }catch{return bad()}
  show('Відкриваємо сторінку','Завантажуємо захищені матеріали…',true);
  let packet;
  try{
    const response=await fetch('./vault.bin',{credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'});
    if(!response.ok)throw Error();
    packet=new Uint8Array(await response.arrayBuffer());
    if(packet.length<29)throw Error();
  }catch{
    raw.fill(0);
    return show('Завантаження перервано','Перевірте інтернет і знову відкрийте повне посилання з повідомлення.');
  }
  try{
    const key=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);
    raw.fill(0);
    const compressed=await crypto.subtle.decrypt({
      name:'AES-GCM',iv:packet.subarray(0,12),tagLength:128
    },key,packet.subarray(12));
    const stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
    const bytes=await new Response(stream).arrayBuffer();
    // Materialise the authenticated single-file export in this tab. The browser
    // enforces the content script's exact digest from the original CSP.
    const decoded=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    const page=new DOMParser().parseFromString(decoded,'text/html');
    if(page.scripts.length!==1||page.scripts[0].hasAttribute('src'))throw Error();
    const code=page.scripts[0].textContent;
    const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(code)));
    if(!document.querySelector('meta[http-equiv="Content-Security-Policy"]').content.includes('sha256-'+btoa(String.fromCharCode(...digest))))throw Error();
    page.scripts[0].remove();
    const policy=document.querySelector('meta[name=referrer]').cloneNode(true);
    page.head.prepend(policy);
    document.documentElement.lang=page.documentElement.lang;
    document.head.replaceChildren(...Array.from(page.head.childNodes));
    document.body.className='';
    document.body.replaceChildren(...Array.from(page.body.childNodes));
    const app=document.createElement('script');
    app.textContent=code;
    document.body.append(app);
    app.remove();
  }catch{
    if(raw)raw.fill(0);
    bad();
  }
})();
