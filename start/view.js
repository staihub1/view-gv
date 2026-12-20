'use strict';
(async function start() {
  const by = id => document.getElementById(id);
  const lock=by('lock'), menu=by('menu'), stage=by('stage'), note=by('message');
  const again=by('again');
  const show=(title,detail,retry=false)=>{
    by('heading').textContent=title;
    by('detail').textContent=detail;
    again.hidden=!retry;
  };
  const invalid=()=>show('Посилання не відкривається','Перевірте, чи ви скопіювали адресу повністю, або попросіть у відправника нове запрошення.');
  let fragment=location.hash;
  if(fragment||location.search) history.replaceState(null,'',location.pathname);
  if(!fragment)return;
  if(!/^#k=[A-Za-z0-9_-]{43}$/.test(fragment))return invalid();
  if(!globalThis.crypto?.subtle||!window.isSecureContext||!window.DecompressionStream)
    return show('Потрібен сучасний браузер','Відкрийте посилання в оновленій версії Safari, Chrome, Edge або Firefox.');
  let key;
  try{
    const encoded=fragment.slice(3).replaceAll('-','+').replaceAll('_','/')+'=';
    fragment='';
    const bytes=atob(encoded);
    if(bytes.length!==32||btoa(bytes)!==encoded)return invalid();
    const raw=Uint8Array.from(bytes,c=>c.charCodeAt(0));
    try{ key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']); }
    finally{ raw.fill(0); }
  }catch{return invalid()}

  const word = new TextEncoder();
  const utf8 = new TextDecoder('utf-8',{fatal:true});
  async function part(path,signal) {
    const response=await fetch('./'+path,{credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',signal});
    if(!response.ok)throw Error('load');
    return await response.arrayBuffer();
  }
  async function open(id,packet){
    if(packet.byteLength<29)throw Error('load');
    const compressed=await crypto.subtle.decrypt({
      name:'AES-GCM',iv:packet.slice(0,12),additionalData:word.encode(id),tagLength:128
    },key,packet.slice(12));
    const stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
    return await new Response(stream).arrayBuffer();
  }
  let active,loading=false;
  const cache=new Map();
  async function getPage(item,progress) {
    const n=item.files;
    if(!Number.isInteger(n)||n<1||n>64||!['a','b'].includes(item.id))throw Error('format');
    const chunks=new Array(n),stop=new AbortController();
    let at=0,finished=0;
    async function worker(){
      while(at<n) {
        const i=at++;
        chunks[i]=await part(item.id+'-'+i+'.bin',stop.signal);
        progress(++finished,n);
      }
    }
    try{await Promise.all(Array.from({length:Math.min(n,4)},worker))}
    catch(error){stop.abort();throw error}
    const buffer=await open(item.id,await new Blob(chunks).arrayBuffer());
    if(buffer.byteLength!==item.bytes)throw Error('format');
    return new Blob([buffer],{type:'text/html;charset=UTF-8'});
  }
  function returnToMenu(){
    if(!active)return;
    const target=active;
    active=null;
    target.frame.hidden=true;
    // Keep an exercise open when switching back to the menu.
    if(!target.item.keep){
      target.frame.remove();
      URL.revokeObjectURL(target.url);
      cache.delete(target.item.id);
    }
    stage.hidden=true;menu.hidden=false;document.title=menu.dataset.title;
    target.button.focus({preventScroll:true});
  }
  by('back').addEventListener('click',returnToMenu);
  window.addEventListener('popstate',returnToMenu);
  async function choose(item,button){
    if(loading||active)return;
    loading=true;
    const action=button.querySelector('.action span');
    const original=action.textContent;
    action.textContent='Відкриваємо…';
    button.setAttribute('aria-busy','true');
    note.textContent='';
    try{
      let win=cache.get(item.id);
      if(!win) {
        const blob=await getPage(item,(done,n)=>{
          if(n>1)action.textContent='Завантажено '+Math.round(100*done/n)+'%';
        });
        const frame=document.createElement('iframe');
        const url=URL.createObjectURL(blob);
        frame.title=item.title;
        frame.referrerPolicy='no-referrer';
        frame.allow='fullscreen; clipboard-write';
        frame.setAttribute('allowfullscreen','');
        frame.src=url;
        win={frame,url,item,button};
        cache.set(item.id,win);
      }
      active=win;
      by('current').textContent=item.title;
      document.title=item.title;
      menu.hidden=true;stage.hidden=false;win.frame.hidden=false;
      if(!history.state?.view)history.pushState({view:true},'',location.pathname);
      if(!win.frame.isConnected)by('inside').append(win.frame);
      win.frame.focus();
    }catch(error){
      if(active)returnToMenu();
      note.textContent='Не вдалося завантажити матеріал. Перевірте з’єднання та натисніть ще раз.';
      note.scrollIntoView({block:'nearest'});
    }finally{
      loading=false;
      button.removeAttribute('aria-busy');
      action.textContent=original;
    }
  }
  async function present(){
    show('Відкриваємо запрошення…','Завантажуємо сторінку вибору.');
    let packet;
    try{packet=await part('menu.bin')}
    catch{return show('Завантаження перервано','Перевірте з’єднання й натисніть «Повторити».',true)}
    try{
      const data=JSON.parse(utf8.decode(await open('menu',packet)));
      if(data.items.length!==2)throw Error('format');
      by('brand').src=data.logo;
      by('brand').alt=data.brand;
      for(const item of data.items) {
        const button=by('card').content.firstElementChild.cloneNode(true);
        button.querySelector('img').src=item.image;
        button.querySelector('.title').textContent=item.title;
        button.querySelector('.desc').textContent=item.desc;
        button.querySelector('.action span').textContent=item.action;
        button.addEventListener('click',()=>choose(item,button));
        by('options').append(button);
      }
      document.title=menu.dataset.title=data.brand+' · '+by('choose').textContent;
      lock.hidden=true;menu.hidden=false;
      by('choose').focus({preventScroll:true});
    }catch{invalid()}
  }
  again.onclick=present;
  await present();
})();
