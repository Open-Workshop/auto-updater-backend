(() => {
  const form=document.querySelector('.settings-form');
  if(!form) return;
  const buttons=[...form.querySelectorAll('[data-form-step]')];
  const panels=[...form.querySelectorAll('[data-form-panel]')];
  const wizard=form.dataset.wizard==='true';
  const next=form.querySelector('[data-step-next]');
  const back=form.querySelector('[data-step-back]');
  const save=form.querySelector('[data-save-instance]');
  let current=0;
  let reached=0;
  function show(index) {
    current=index; reached=Math.max(reached,index);
    panels.forEach((p,i)=>p.hidden=i!==index);
    buttons.forEach((b,i)=>{b.classList.toggle('active',i===index); b.disabled=wizard&&i>reached; b.setAttribute('aria-current',i===index?'step':'false');});
    next.hidden=!wizard||index===panels.length-1;
    back.hidden=!wizard||index===0;
    save.hidden=wizard&&index!==panels.length-1 || panels[index].dataset.formPanel==='danger';
    if(panels[index].dataset.formPanel==='review') {
      const target=form.querySelector('[data-review]');
      target.replaceChildren();
      const data=new FormData(form);
      for(const [name,label] of [['name','Instance'],['parser_type','Source'],['steam_app_id','Steam App ID'],['ow_game_id','OW game ID'],['ow_login','Open Workshop login'],['parser_storage_size','Parser storage'],['runner_storage_size','Runner storage']]) {
        if(!data.has(name)) continue;
        const line=document.createElement('p'); line.className='review-row'; line.textContent=`${label}: ${data.get(name)}`; target.append(line);
      }
      const enabled=document.createElement('p'); enabled.textContent=data.has('enabled')?'Enabled after creation':'Paused after creation'; target.append(enabled);
    }
  }
  function valid(panel) {
    for(const input of panel.querySelectorAll('input,select,textarea')) {
      if(!input.checkValidity()) { input.reportValidity(); return false; }
    }
    return true;
  }
  buttons.forEach((b,i)=>b.addEventListener('click',()=>show(i)));
  next.addEventListener('click',()=>{if(valid(panels[current]))show(current+1);});
  back.addEventListener('click',()=>show(current-1));
  form.addEventListener('invalid', event=>{
    const panel=event.target.closest('[data-form-panel]');
    if(panel) {show(panels.indexOf(panel)); for(const parent of panel.querySelectorAll('details'))if(parent.contains(event.target))parent.open=true;}
  },true);
  const parser=form.querySelector('[name=parser_type]');
  if(wizard) parser.addEventListener('change',()=>{
    const url=new URL(location.href); url.searchParams.set('parser_type',parser.value); const name=form.querySelector('[name=name]').value; sessionStorage.setItem('bot-control-draft-name',name); location.href=url;
  });
  else {
    parser.disabled=true;
    const source=document.createElement('input'); source.type='hidden'; source.name='parser_type'; source.value=parser.value; form.append(source);
  }
  if(wizard && sessionStorage.getItem('bot-control-draft-name')!==null) {
    form.querySelector('[name=name]').value=sessionStorage.getItem('bot-control-draft-name'); sessionStorage.removeItem('bot-control-draft-name');
  }
  document.querySelector('[data-delete-instance]')?.addEventListener('click',()=>document.querySelector('.delete-instance-form').requestSubmit());
  const errorIndex=panels.findIndex(p=>p.querySelector('.invalid,.field-error'));
  show(Math.max(0,errorIndex));
})();
