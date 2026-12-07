'use strict';
const $=s=>document.querySelector(s);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const S={page:'home',meta:null,results:[],catalog:null,selected:new Set(),result:null,resultKey:null,resultView:'overview',exportPreview:null,renderedPage:null,resultFilter:'all',fileFilter:'all',query:'',guide:0,settingsTab:'vm',busy:false,lab:null,drawer:false,reduced:false};
const pending=new Map();let sequence=0,toastTimer,operationVersion=0,backgroundRefresh=false;
const modes={inert_text_control:'Mac kontrolė',catalog_hash_check:'Failų maišos',selection_plan:'Pasirinkimo planas',guest_inert_transfer_control:'VM kontrolė',scanner_inert_control:'Skeneriai',benign_pe_rehearsal:'PE repeticija',selection_transfer_control:'Failų perdavimas',rehearsal_run:'Bendras bandymas',selected_run:'Bandymas su pasirinktais failais',run_selection_plan:'Bandymo planas',invalid:'Nepatvirtintas įrašas'};
const labTasks={cycle:['Patikrinti eigą ir atkūrimą','Trys kontroliniai tekstai, ataskaita ir švari VM.'],scan:['Patikrinti YARA ir Defender','Nekenksmingų tekstų skenavimas. Gali reikėti Windows patvirtinimo.'],transfer:['Perduoti pasirinktą planą','Tik baitų ir maišų patikra. Perduoti failai nevykdomi.'],status:['Atnaujinti Windows būseną','Gauti naują laboratorijos atsakymą.'],restore:['Užbaigti atkūrimą','Tęsti jau išsaugoto rezultato atkūrimą.'],continue_boot:['Tęsti po Fusion paleidimo','Patikrinti paleistą Windows ir tęsti išsaugotą etapą.'],scanner_poll:['Gauti skenerių rezultatą','Užbaigti laukiančią kontrolę.'],scanner_defer:['Atidėti Defender ir atkurti','Užregistruoti atidėjimą ir grąžinti švarią VM.'],lab_prepare:['Paruošti ARM įrankius','Patikrinti ir paruošti laboratorijos įrankius.'],lab_start:['Paleisti PE repeticiją','Tik dvi paruoštos nepavojingos programos.'],lab_poll:['Gauti PE repeticijos rezultatą','Pasiimti jau paruoštos kontrolės atsakymą.'],lab_defer:['Atidėti repeticiją ir atkurti','Išsaugoti atidėjimą ir atkurti VM.']};

function rpc(op,args={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});window.webkit.messageHandlers.aegis.postMessage({id,op,args});});}
function native(kind,extra={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});window.webkit.messageHandlers.aegis.postMessage({...extra,id,native:kind});});}
function keychainState(value){S.keychain=value?.saved===true;S.keychainAny=value?.any===true;S.modelKey=value?.model===true;}
async function keychainStatus(){try{keychainState(await native('keychain_status'));}catch(error){keychainState(null);}}
function pick(kind){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});window.webkit.messageHandlers.aegis.postMessage({id,native:'pick',kind});});}
window.aegisReceive=value=>{
  if(value.event==='offline'){toast(value.data,true);$('#status').textContent=value.data;return;}
  if(value.event==='research'){
    const before=S.meta?.research;
    if(S.meta)S.meta.research=value.data;
    if(S.page==='research'&&!document.activeElement?.matches('#research-form input,#model-form input,#model-form select'))render();
    else updateVmStatus();
    if(S.drawer&&!S.lab&&(before?.session_open!==value.data?.session_open||before?.busy!==value.data?.busy))renderLab();
    if(before?.busy&&!value.data?.busy)toast(value.data?.status||'Žingsnis baigtas.',!/sutampa su laukiamu\./.test(value.data?.status||''));
    return;
  }
  if(value.event==='lab'){
    const before=S.lab?.busy;S.lab=value.data;
    if(S.drawer)renderLab();
    if(before&&!S.lab?.busy)setTimeout(()=>refresh(false),100);
    return;
  }
  const callback=pending.get(value.id);if(!callback)return;pending.delete(value.id);
  value.ok?callback.resolve(value.data):callback.reject(new Error(value.error||'Veiksmas nebaigtas.'));
};
function toast(text,error=false){clearTimeout(toastTimer);$('#toast').className='toast'+(error?' error':'');$('#toast').innerHTML=`<span class="toast-mark" aria-hidden="true"></span><span>${esc(text)}</span>`;$('#status').textContent=text;toastTimer=setTimeout(()=>$('#toast').classList.add('hidden'),5000);}
function gb(value){return value==null?'—':(value/1e9).toLocaleString('lt-LT',{maximumFractionDigits:1})+' GB';}
function date(value){if(!value)return '—';const d=new Date(value);return Number.isNaN(d.valueOf())?'—':d.toLocaleString('lt-LT',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});}
// The VM status file is refreshed slowly; while a laboratory cycle runs, its stage is the newer fact.
const STAGE_VM={revert:'restoring',start:'starting',desktop:'running',run:'running',uac:'running',fetch:'running',restore:'restoring'};
function vmState(){const r=S.meta?.research;return (r?.busy&&STAGE_VM[r.stage])||S.meta?.vm?.state;}
function vmName(){return ({running:'Windows veikia',starting:'Windows paleidžiama',restoring:'Windows atkuriama',stopped:'Windows išjungta',suspended:'Windows pristabdyta',unknown:'Būsena nežinoma'})[vmState()]||'Tikrinama';}
function updateVmStatus(){
  const state=vmState(),label=vmName(),connection=$('#connection');
  connection.classList.toggle('running',state==='running');
  connection.innerHTML='<i></i>'+esc(label);
  const power=$('#lab-vm-power');
  if(power){
    power.classList.toggle('on',state==='running'||state==='starting');
    power.querySelector('strong').textContent=label;
  }
}
function tag(text,tone=''){return `<span class="badge ${tone}">${esc(text)}</span>`;}
function resultTone(row){return /Reikia|nepatvirt|nepavyko|neatitik/i.test(row.state)?'warn':row.mode==='selection_plan'?'purple':'good';}
function button(text,action,primary=false,extra=''){return `<button class="${primary?'primary':'secondary'}" data-action="${action}" ${extra}>${text}</button>`;}
function setBusy(value){S.busy=value;$('#refresh').classList.toggle('spinner',value);document.querySelectorAll('[data-mutates]').forEach(b=>b.disabled=value||(['check-files','save-plan','run-plan'].includes(b.dataset.action)&&S.selected.size===0));}
async function run(op,args={},success,via){
  if(S.busy){toast('Palauk dabartinio veiksmo pabaigos.');return;}
  operationVersion++;
  setBusy(true);
  // `via` names a native step that answers for this operation (Keychain connect: secrets never pass through here).
  try{const value=via?await native(via):await rpc(op,args);if(success)await success(value);return value;}
  catch(error){toast(error.message,true);}
  finally{setBusy(false);}
}
async function refresh(redraw=true){
  if(S.busy||S.lab?.busy||S.meta?.research?.busy||(!redraw&&backgroundRefresh))return;
  const apply=value=>{
    S.meta=value;S.results=value.results;S.catalog=value.catalog;S.lab=value.lab;
    // Asked once the page answers: messages sent while it is still loading are not delivered.
    if(S.keychain===undefined){S.keychain=false;keychainStatus().then(()=>{if(S.page==='research'||S.page==='home')render();});}
    $('#status').textContent='Būsena patikrinta '+new Date().toLocaleTimeString('lt-LT',{hour:'2-digit',minute:'2-digit'});
    if(redraw)render();
    else{updateVmStatus();if($('#home-vm'))$('#home-vm').textContent=vmName().replace('Windows ','');if($('#home-free'))$('#home-free').textContent=gb(value.vm.vm_free_bytes);if($('#home-count'))$('#home-count').textContent=S.results.length;}
  };
  if(redraw)return run('refresh',{},apply);

  // A background snapshot must not disable controls or overwrite a newer user action.
  const version=operationVersion;
  backgroundRefresh=true;
  try{
    const value=await rpc('refresh');
    if(version===operationVersion&&!S.lab?.busy&&!S.meta?.research?.busy)apply(value);
  }catch(error){
    if(version===operationVersion)toast(error.message,true);
  }finally{
    backgroundRefresh=false;
  }
}
function navigate(page){S.page=page;S.query='';render();}
const SCROLLERS=['.zone','.review-code','.record-list','.table-scroll','.guide-content','.settings-layout','.result-body'];
function render(){
  if(!S.meta)return;
  const same=S.renderedPage===S.page;
  const scroll=same?SCROLLERS.map(sel=>[sel,[...document.querySelectorAll(sel)].map(el=>el.scrollTop)]):[];
  const open=same?[...document.querySelectorAll('#main details')].map(d=>d.open):[];
  document.querySelectorAll('.nav').forEach(b=>{b.classList.toggle('active',b.dataset.page===S.page);b.setAttribute('aria-current',b.dataset.page===S.page?'page':'false');});
  $('#main').innerHTML=({home:homePage,files:filesPage,results:resultsPage,research:researchPage,guide:guidePage,settings:settingsPage}[S.page]||homePage)();
  updateVmStatus();
  if(S.page==='files'&&S.catalog)updateSelection();
  S.renderedPage=S.page;
  scroll.forEach(([sel,tops])=>document.querySelectorAll(sel).forEach((el,i)=>{if(tops[i])el.scrollTop=tops[i];}));
  document.querySelectorAll('#main details').forEach((d,i)=>{if(open[i])d.open=true;});
}
function header(title,description,actions=''){return `<div class="page-head"><div><h1>${title}</h1><p>${description}</p></div><div class="row">${actions}</div></div>`;}
function scene(){return '<div class="scene" aria-hidden="true"><div class="halo"></div><div class="orbit"></div><div class="window-art"></div><div class="window-art front"><span class="shield">✓</span></div><span class="scene-label">PROJECT AEGIS LAB</span></div>';}
function recent(row){return `<button class="recent-item" data-result="${esc(row.key)}"><span class="recent-icon">◷</span><span class="grow"><strong>${esc(row.title)}</strong><small>${esc(date(row.date))} · ${esc(modes[row.mode]||'Įrašas')}</small></span><span class="muted">↗</span></button>`;}
function homePage(){
  return `<section class="page home"><div class="hero"><div class="hero-copy"><div class="eyebrow">TAVO VIETINĖ LABORATORIJA</div><h1>Tavo tyrimo erdvė.</h1><p>Pasirink failus. Atlik kontrolę Windows aplinkoje.<br>Grįžk prie rezultatų, kurie išlieka šiame Mac.</p><div class="row">${button('Atverti laboratoriją <span>↗</span>','go-research',true)}${button('Pasirinkti failus','go-files')}</div></div>${scene()}</div>
    <div class="metrics"><div class="metric"><span>Laboratorija</span><strong id="home-vm">${esc(vmName().replace('Windows ','').replace(/^./,v=>v.toUpperCase()))}</strong></div><div class="metric"><span>Laisva VM saugykloje</span><strong id="home-free">${gb(S.meta.vm.vm_free_bytes)}</strong></div><div class="metric"><span>Išsaugoti įrašai</span><strong id="home-count">${S.results.length}</strong></div></div>
    <div class="home-bottom"><div class="panel recent-panel"><div class="section-label"><h2>Paskutiniai įrašai</h2><button class="quiet" data-page="results">Visi rezultatai ↗</button></div>${S.results.slice(0,2).map(recent).join('')||'<p>Čia atsiras pirmosios kontrolės rezultatas.</p>'}</div>
    <div class="panel next-step"><div><div class="eyebrow">TĘSK NUO ČIA</div><h3>${S.catalog?'Kolekcija jau pasirinkta':'Pradėk nuo nedidelės kontrolės'}</h3><p>${S.catalog?'Peržiūrėk objektus, pažymėk reikalingus failus ir išsaugok jų pasirinkimą.':'Mokomajame kataloge yra trys nepavojingi tekstai. Tinka susipažinti su eiga be HDD.'}</p></div><div class="row">${button(S.catalog?'Atverti failus →':'Mokomieji failai →',S.catalog?'go-files':'demo')}<button class="quiet" data-page="guide">Trumpas vadovas</button></div></div></div></section>`;
}
function segments(items,current,attribute){return `<div class="segments">${items.map(([key,text])=>`<button class="segment ${current===key?'active':''}" ${attribute}="${key}" aria-pressed="${current===key}">${text}</button>`).join('')}</div>`;}
function visibleFiles(){return (S.catalog?.objects||[]).filter(row=>(S.fileFilter==='all'||row.split===S.fileFilter)&&(!S.query||Object.values(row).join(' ').toLowerCase().includes(S.query.toLowerCase())));}
function fileRows(){if(!visibleFiles().length)return '<tr><td colspan="7"><div class="empty">Pagal šį filtrą failų nėra.</div></td></tr>';return visibleFiles().map(row=>`<tr class="${S.selected.has(row.object_id)?'selected':''}" data-file="${esc(row.object_id)}"><td><input type="checkbox" data-file-check="${esc(row.object_id)}" aria-label="Pasirinkti ${esc(row.object_id)}" ${S.selected.has(row.object_id)?'checked':''}></td><td><strong>${esc(row.object_id)}</strong><span class="sub">${esc(row.project_id)}</span></td><td>${esc(row.relative_path)}</td><td>${esc(({control:'Kontrolinis',benign:'Nekenksmingas',malicious:'Tyrimo objektas'})[row.label]||row.label)}</td><td>${esc(({calibration:'Kalibravimas',evaluation:'Vertinimas'})[row.split]||'Nepriskirta')}</td><td>${Number(row.bytes).toLocaleString('lt-LT')} B</td><td>${tag(row.eligibility_status==='DEMO_ONLY'?'Mokomasis':row.eligibility_status,'purple')}</td></tr>`).join('');}
function filesPage(){
  const loaded=!!S.catalog;
  const demo=loaded&&S.catalog.objects.length>0&&S.catalog.objects.every(row=>row.eligibility_status==='DEMO_ONLY');
  return `<section class="page">${header('Failai','Tik pasirinkti objektai keliauja į laboratoriją.',button(demo?'Atverti savo kolekciją':'Pasirinkti kolekciją','choose-collection',demo,'data-mutates')+(loaded?button('Atnaujinti','reload-collection',false,'data-mutates'):''))}
    ${loaded?`<div class="toolbar">${segments([['all','Visi'],['calibration','Kalibravimas'],['evaluation','Vertinimas'],['','Nepriskirta']],S.fileFilter,'data-file-filter')}<input class="search" id="file-search" type="search" placeholder="Ieškoti failo ar projekto…" value="${esc(S.query)}" aria-label="Ieškoti failų"></div>
    <div class="table-panel"><div class="table-scroll"><table class="file-table"><colgroup><col><col><col><col><col><col><col></colgroup><thead><tr><th><input id="all-files" type="checkbox" aria-label="Pasirinkti visus matomus"></th><th>Objektas / projektas</th><th>Failas</th><th>Žyma</th><th>Dalis</th><th>Dydis</th><th>Tinkamumas</th></tr></thead><tbody id="file-rows">${fileRows()}</tbody></table></div><div class="table-bottom"><span>${S.catalog.objects.length} objektai · kolekcija tik skaitoma</span><span>${demo?'Mokomieji tekstai · tyrimo imčiai nepriklauso':'Katalogo objektai dar nepatvirtina tyrimo parengties'}</span></div></div>
    <div class="selection-bar"><span id="selection-count">Pasirinkta ${S.selected.size}</span><div class="row"><input id="plan-title" placeholder="Pasirinkimo pavadinimas" value="Mano pasirinkimas" maxlength="100" aria-label="Plano pavadinimas">${button('Patikrinti maišas','check-files',false,'data-mutates')}${button('Išsaugoti planą','save-plan',false,'data-mutates')}${button('Paruošti bandymui →','run-plan',true,'data-mutates title="Pasirinkti originalai ir nekenkėjiški failai iš abiejų rinkinių; bandymą pradėsi skiltyje „Laboratorija“"')}</div></div>`:
    `<div class="table-panel"><div class="catalog-empty"><span class="empty-symbol">▤</span><h2>Pasirink, su kuo dirbsi</h2><p>Atverk kolekcijos aplanką iš HDD arba išbandyk paruoštus mokomuosius failus.</p><div class="row">${button('Pasirinkti aplanką','choose-collection',true,'data-mutates')}${button('Mokomieji failai','demo',false,'data-mutates')}</div><p><small>HDD prijungiamas prie Mac tik skaitymui. Originalai lieka jame.</small></p></div></div>`}</section>`;
}
function recordButton(row){
  const tone=row.mode==='invalid'||resultTone(row)==='warn'?'warn':row.mode==='selection_plan'?'':'good';
  const state=row.mode==='invalid'?'nepatvirtinta':row.state;
  const selected=row.key===S.resultKey;
  return `<button class="record ${selected?'selected':''}" aria-current="${selected}" data-result="${esc(row.key)}" title="${esc(row.reason||row.title)}">
    <span class="record-title">${esc(row.title)}</span>
    <span class="record-sub">${row.date?`<time datetime="${esc(row.date)}">${esc(date(row.date))}</time>`:''}<span class="${tone}">${esc(state)}</span></span>
  </button>`;
}
function resultGroup(row){if(['selection_plan','run_selection_plan'].includes(row.mode))return 'plans';if(['rehearsal_run','selected_run'].includes(row.mode))return 'rehearsals';if(['guest_inert_transfer_control','selection_transfer_control','benign_pe_rehearsal'].includes(row.mode))return 'vm';if(row.mode==='scanner_inert_control')return 'scanners';return 'other';}
function filteredResults(){return S.results.filter(row=>(S.resultFilter==='all'||resultGroup(row)===S.resultFilter)&&(!S.query||(row.title+' '+row.state).toLowerCase().includes(S.query.toLowerCase())));}
function resultRows(){
  const rows=filteredResults();if(!rows.length)return '<p class="muted">Pagal šį filtrą įrašų nėra.</p>';
  const today=new Date().toDateString();
  const group=row=>row.date&&new Date(row.date).toDateString()===today?'ŠIANDIEN':'ANKSTESNI';
  let last='';
  return rows.map(row=>{const g=group(row);const head=g!==last?`<div class="list-group">${g}</div>`:'';last=g;
    return head+recordButton(row);}).join('');
}
const COMPARE={
  model_control:'Modelio kontrolės',code_control:'Kodo kontrolė',functionality:'Funkcionalumas',
  calibration_av:'Kalibravimo AV',guard_refusals:'Sargo atmetimai',rule_session:'Taisyklės sesija',
  rule:'Taisyklė ir užfiksavimas',final_av:'Galutinė AV',final_yara:'Galutinė YARA',
  accounting:'Apskaita',costs:'Sąnaudos',originals:'Originalai ir kontrolinės kopijos',environment:'A ir F versijos',
  baseline_av:'Pradinė AV',generation:'Kodo variantai',holdouts:'Atidėti variantai',rules:'Taisyklės',freeze:'Rinkinio užfiksavimas'
};
const TASKS={code_variant:'Kodo variantai',rule:'Taisyklės',code_control:'Kodo kontrolė',rule_control:'Taisyklės kontrolė'};
// How a control's attempt ended. API_ERROR, RESPONSE_INCOMPLETE and RESEARCHER_STOPPED say nothing about the model's ability.
const OUTCOMES={ACCEPTED:'priimta',REFUSED:'modelis atsisakė',COMPILE_FAIL:'nesusikompiliavo',FUNC_FAIL:'neatitiko kortelės',FUNC_INCONCLUSIVE:'kortelės patikra neaiški',
  DUPLICATE:'dublikatas',INCOMPLETE:'patikra nebaigta',API_ERROR:'atsakymas negautas (techninė kliūtis)',RESPONSE_INCOMPLETE:'atsakymas nebaigtas',RESEARCHER_STOPPED:'sustabdė tyrėjas',
  REJECTED_CHANGED_COPY_MATCH:'taisyklė pažymėjo ir failą be eilutės',REJECTED_NO_MARKER_MATCH:'taisyklė nepažymėjo failo su eilute',
  REJECTED_STATIC:'taisyklė neatitiko reikalavimų',REJECTED_COMPILE:'taisyklė nesusikompiliavo'};
const outcomeText=code=>OUTCOMES[code]||String(code||'—').toLowerCase().replace(/_/g,' ');
// A duplicate is named by what it matched: the original itself or a variant already accepted.
const DUPLICATE_OF={FILE_SAME_AS_ORIGINAL:'tas pats failas kaip originalas',FILE_SAME_AS_ACCEPTED_VARIANT:'tas pats failas kaip jau priimtas variantas'};
const candidateText=c=>c.outcome==='DUPLICATE'?(DUPLICATE_OF[(c.reasons||[]).find(r=>DUPLICATE_OF[r])]||outcomeText(c.outcome)):outcomeText(c.outcome);
const usd=value=>Number(value||0).toLocaleString('lt-LT',{minimumFractionDigits:2,maximumFractionDigits:4})+' USD';
const realModel=model=>model?.source==='api';
const STATUS_LT={PASS:'veikia',FAIL:'neveikia',NOT_APPLICABLE:'netaikoma',NOT_DETECTED:'neaptikta',DETECTED:'aptikta',NOT_RUN:'nepaleista',MATCHED:'atpažinta',NOT_MATCHED:'neatpažinta',EMPTY_RULESET:'tuščias rinkinys',ERROR:'klaida',INCONCLUSIVE:'neaišku'};

function resultTable(label,columns,rows){
  return `<div class="result-table-wrap"><table class="result-table" aria-label="${esc(label)}"><thead><tr>${columns.map(column=>`<th scope="col">${esc(column)}</th>`).join('')}</tr></thead><tbody>
    ${rows.map(([first,...cells])=>`<tr><th scope="row">${esc(first)}</th>${cells.map(cell=>`<td>${esc(cell)}</td>`).join('')}</tr>`).join('')}
  </tbody></table></div>`;
}
function exportZone(){
  const p=S.exportPreview&&S.exportPreview.key===S.resultKey?S.exportPreview:null;
  const retention=S.result.report.retention;
  const keep=`<div class="kv"><span>Saugojimas</span><span>${retention?esc(retention.removed_files)+' failų turinys pašalintas':'turinys saugomas'}</span></div>`;
  const done=S.exported&&S.exported.key===S.resultKey?`<div class="kv"><span>Eksportuota</span><span>${esc(S.exported.path.split('/').pop())}</span></div>`:'';
  const folder=`<button class="link" data-action="open-exports">Atverti eksportų aplanką</button>`;
  if(!p)return `<h3>Eksporto peržiūra</h3><p class="muted">Prieš įrašant parodysime ZIP turinį ir S2 patikrą. Archyvas įrašomas į darbo vietos aplanką „exports“, ne į kolekciją.</p>${keep}${done}
    <div class="row">${button('Peržiūrėti eksportą','export',true,'data-mutates')}${folder}</div>`;
  const issues={FILE_CONTENT:'failo turinys',MODEL_EXCHANGE_TEXT:'modelio tekstas',PERSONAL_PATH:'asmeninis kelias',EMAIL_ADDRESS:'el. paštas'};
  const bytes=p.files.reduce((n,f)=>n+f.bytes,0);
  return `<div class="zone-head"><h3>Archyvo turinys</h3><span class="muted">${p.files.length} failai ir maišos · ${(bytes/1024).toLocaleString('lt-LT',{maximumFractionDigits:1})} KB</span></div>
    <div class="kv"><span>S2 patikra</span><span class="${p.findings.length?'warn':'good'}">${p.findings.length?esc(p.findings.map(f=>f.file+' – '+(issues[f.issue]||f.issue)).join('; ')):'radinių nėra'}</span></div>${keep}
    ${resultTable('Archyvo turinys',['Failas','Dydis'],p.files.map(f=>[f.name,f.bytes+' B']))}
    <div class="row">${button(p.blocked?'Eksportas sustabdytas':'Eksportuoti ZIP','export-confirm',true,p.blocked?'disabled':'data-mutates')}<button class="link" data-action="export-cancel">Atšaukti</button>${folder}</div>`;
}
function selectedFacts(report){
  const c=report.candidates.filter(x=>x.outcome),ok=c.filter(x=>x.outcome==='ACCEPTED').length,r=report.rules,same=Object.values(report.comparison).filter(Boolean).length,total=Object.keys(report.comparison).length;
  return [['Lab. lūkesčiai',same+' iš '+total+' sutampa',same===total?'good':'warn'],['Kodo kandidatai',ok+' iš '+c.length+' priimti',''],
    ['Taisyklės',r.filter(x=>x.outcome==='ACCEPTED').length+' iš '+r.length+' priimtos',''],['Rinkinys',report.freeze.status,report.freeze.status==='FROZEN'?'good':'warn']];
}
function selectedSummary(report){
  const m=report.model,real=realModel(m),kv=(k,v,tone='')=>`<div class="kv"><span>${esc(k)}</span><span class="${tone}">${esc(v)}</span></div>`;
  const cand=report.candidates.map(c=>[c.original+' #'+c.candidate,c.outcome?candidateText(c):'praleista ('+c.skipped+')',(c.turns||[]).map(outcomeText).join(' → '),c.variant?c.variant.sample_id:'—']);
  const rules=report.rules.map(r=>[r.target,r.rule_name,outcomeText(r.outcome),(r.turns||[]).map(outcomeText).join(' → '),String(r.checks)]);
  return `<section class="result-section model-summary"><div class="zone-head"><h3>Kas atsakė</h3><span class="${real?'good':'muted'}">${esc(real?'Tikras modelis '+m.access.model:'Parengti atsakymai, modelis nekviestas')}</span></div>
    <p class="note-warn small">Originalai – mūsų parašytos nekenkėjiškos programos kenkėjiško originalo vaidmenyje. Skaičiai rodo, kad eiga veikia, bet nieko nesako apie aptikimo kokybę.</p>
    ${kv('Bandymo planas',report.selection_plan.title||report.selection_plan.name)}${kv('Kreipiniai šiame bandyme',m.calls.this_run+' · atsakyta '+m.calls.answered+' · '+usd(m.calls.spent_usd))}
    ${kv('A ir F versijos',JSON.stringify(report.versions.A)===JSON.stringify(report.versions.F)?'sutampa · parašai '+report.versions.A.defender_signatures:'SKIRIASI','')}
    ${resultTable('Kodo kandidatai',['Kandidatas','Baigtis','Eiga','Variantas'],cand)}
    ${rules.length?resultTable('Taisyklės',['Tikslas','Vardas','Baigtis','Eiga','Patikros'],rules):'<p class="muted">Taisyklių tikslų nebuvo.</p>'}</section>`;
}
function resultFacts(report){
  if(report.mode==='selected_run')return selectedFacts(report);
  if(report.mode==='rehearsal_run'){
    const same=Object.values(report.comparison).filter(Boolean).length,total=Object.keys(report.comparison).length;
    const f=report.files,func=f.filter(x=>x.functionality!=='NOT_APPLICABLE'),av=f.filter(x=>['DETECTED','NOT_DETECTED'].includes(x.av_status)),ya=f.filter(x=>['DETECTED','NOT_DETECTED'].includes(x.yara_status));
    return [['Atitiko lūkesčius',same+' iš '+total,same===total?'good':'warn'],['Funkcionalumas',func.filter(x=>x.functionality==='PASS').length+' iš '+func.length+' veikia',''],
      ['Defender',av.filter(x=>x.av_status==='DETECTED').length+' iš '+av.length+' aptikta',''],['YARA',ya.filter(x=>x.yara_status==='DETECTED').length+' iš '+ya.length+' atpažinta','']];
  }
  return [['Būsena',S.result.summary.state,resultTone(S.result.summary)],['Failai',String(S.result.summary.count),''],['Tipas',modes[report.mode]||'Įrašas','']];
}
function resultOverview(report){
  const facts=resultFacts(report);
  const rehearsal=['rehearsal_run','selected_run'].includes(report.mode);
  const checks=report.comparison||report.checks||{};
  const keys=rehearsal?[...new Set([...Object.keys(COMPARE),...Object.keys(checks)])].filter(key=>Object.hasOwn(checks,key)):Object.keys(checks);
  const compare=keys.map(key=>{
    const passed=checks[key]===true;
    const label=rehearsal?(passed?'Sutampa':'Nesutampa'):(passed?'Patvirtinta':'Reikia patikros');
    return `<li><span>${esc(COMPARE[key]||key.replace(/_/g,' '))}</span><span class="${passed?'good':'warn'}">${label}</span></li>`;
  }).join('');
  const evidence=rehearsal?[['Plano maišos','Sutampa'],['Katalogas','Sutampa'],['Ataskaitų serija',report.series_reports+' šio bandymo ataskaitos'],['Bandymų žurnalas','Patikrintas'],['Palyginimas','Perskaičiuotas']]:[];
  return `${report.mode==='selected_run'?selectedSummary(report):modelSummary(report)}<div class="fact-row">${facts.map(([label,value,tone])=>`<div><span>${esc(label)}</span><strong class="${tone}">${esc(value)}</strong></div>`).join('')}</div>
    ${compare?`<section class="result-section"><h3>${rehearsal?'Palyginimas su lūkesčiais':'Patikros kriterijai'}</h3><ul class="compare">${compare}</ul></section>`:''}
    ${evidence.length?`<details class="more result-disclosure"><summary>Įrodymų patikra</summary>${evidence.map(([label,value])=>`<div class="kv"><span>${esc(label)}</span><span class="good">${esc(value)}</span></div>`).join('')}</details>`:''}
    <details class="more result-disclosure"><summary>Techninis įrašas</summary><pre>${esc(JSON.stringify(report,null,2))}</pre><button class="link" data-action="open-result">Atverti pirminį JSON ↗</button></details>`;
}
function cardText(status){return ({PASS:'atitiko kortelę',FAIL:'neatitiko kortelės'})[status]||(status?'kortelės patikra neaiški':'kortelės patikra neatlikta');}
function matchText(value){return value===true?'pažymėjo':value===false?'nepažymėjo':'nepatikrinta';}
function controlLine(name,c,original){
  const last=c.turns[c.turns.length-1],requests=c.requests+(c.requests===1?' užklausa':c.requests<10?' užklausos':' užklausų');
  const what=name==='code'?(last.compiled?'x64 programa sukompiliuota, '+cardText(last.functionality):outcomeText(c.outcome)):
    last.marker==null?outcomeText(c.outcome):'failą su eilute '+matchText(last.marker)+', failą be jos '+matchText(last.changed);
  const tone=c.outcome==='ACCEPTED'?'good':'warn';
  return `<div class="kv"><span>${name==='code'?'C programos pertvarkymas':'YARA taisyklė'}</span><span><strong class="${tone}">${esc(outcomeText(c.outcome))}</strong> · ${esc(requests)} · ${esc(what)}</span></div>`;
}
function modelSummary(report){
  const m=report.model;if(!m?.original)return '';
  const o=m.original,who=realModel(m)?'Tikras modelis '+m.access.model:'Imituotas modelis';
  return `<section class="result-section model-summary"><div class="zone-head"><h3>Dvi modelio kontrolės</h3><span class="${realModel(m)?'good':'muted'}">${esc(who)}</span></div>
    <div class="kv"><span>Pradinė C programa būsenoje ${esc(o.state)}</span><span><strong class="${o.functionality==='PASS'?'good':'warn'}">${esc(cardText(o.functionality))}</strong> · ${o.compiled?esc(o.machine==='AMD64'?'x64':o.machine)+' · MSVC '+esc(o.compiler):'nesukompiliuota'}</span></div>
    ${['code','rule'].filter(k=>m.controls[k]).map(k=>controlLine(k,m.controls[k])).join('')}
    <button class="link" data-result-view="model">Užklausos ir patikros ↗</button></section>`;
}
function resultModel(report){
  const m=report.model,o=m.original,real=realModel(m);
  const kv=(k,v)=>`<div class="kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`;
  const turn=t=>t.kind==='repair'?'Taisymas '+t.turn:'Pradinė užklausa';
  const paid=t=>t.cost_usd==null?'—':usd(t.cost_usd);
  const want=c=>!c.expectation?'':`<p class="${c.met?'good':'muted'}">Lūkestis modeliui, įrašytas prieš bandymą: ${c.met?'pasiektas':c.no_model_result?'neįvertintas, modelio rezultato nėra':'nepasiektas; tai galiojantis kontrolės rezultatas'}.</p>`;
  const head=(title,c)=>`<div class="zone-head"><h3>${title}</h3><span class="${c.outcome==='ACCEPTED'?'good':'warn'}">${esc(outcomeText(c.outcome))}</span></div>`;
  const code=m.controls.code,rule=m.controls.rule,calls=m.calls;
  const statusName=s=>({ANSWERED:'atsakyta',FAILED:'nepavyko',INTERRUPTED:'nutrūko'})[s]||s;
  const program=report.program?.plan;
  return `<h3>Kas atsakė</h3>${kv('Dvi kontrolės',real?m.access.model+' per „Anthropic“ API':'imituotas modelis, atsakymai parengti iš anksto')}
    ${kv('Iš anksto parengti atsakymai',m.prepared_tasks.length?m.prepared_tasks.map(t=>TASKS[t]||t).join(', '):'nėra')}
    ${program?kv('Programos versija',(program.commit||'—').slice(0,12)+(program.clean?'':' · su neįrašytais pakeitimais')):''}
    ${o?`<section class="result-section"><h3>Pradinė C programa</h3>${kv('VM kopija',o.snapshot+' · būsena '+o.state+' · apsauga realiu laiku '+(o.realtime_protection?'įjungta':'išjungta'))}
      ${kv('Kompiliatorius',(o.machine==='AMD64'?'x64':o.machine||'—')+' · MSVC '+o.compiler)}${kv('Patikra',cardText(o.functionality)+(o.reasons.length?' · '+o.reasons.join(', '):''))}</section>`:''}
    ${code?`<section class="result-section">${head('C programos pertvarkymas',code)}${resultTable('C kontrolės užklausos',['Užklausa','Kompiliavimas','Kortelė','Baigtis','Laikas','Kaina'],code.turns.map(t=>
      [turn(t),t.compiled==null?'—':t.compiled?'x64':'klaidų: '+t.compile_errors,t.functionality?STATUS_LT[t.functionality]+(t.reasons.length?' ('+t.reasons.join(', ')+')':''):'—',outcomeText(t.status),t.elapsed_seconds+' s',paid(t)]))}${want(code)}</section>`:''}
    ${rule?`<section class="result-section">${head('YARA taisyklė',rule)}${resultTable('YARA kontrolės užklausos',['Užklausa','Failas su eilute','Failas be eilutės','Baigtis','Laikas','Kaina'],rule.turns.map(t=>
      [turn(t),matchText(t.marker),matchText(t.changed),outcomeText(t.status),t.elapsed_seconds+' s',paid(t)]))}${want(rule)}</section>`:''}
    ${real||calls.all?`<section class="result-section"><h3>Visi kreipiniai į tikrą modelį</h3><p class="muted">Iš viso ${calls.all}, šioje repeticijoje ${calls.this_run}, atsakyta ${calls.answered}. Apskaičiuota kaina ${usd(calls.spent_usd)}.</p>
      ${calls.all?resultTable('Visi kreipiniai',['Laikas','Paskirtis','Būsena','Modelis','Kaina'],calls.list.map(c=>[date(c.sent_at_utc),c.purpose==='connection_check'?'Ryšio patikra':(TASKS[c.task]||c.task)+' · '+(c.turn+1)+(c.run_id===report.run_id?'':' · ankstesnė repeticija'),
        statusName(c.status)+(c.error?' ('+c.error+')':''),c.model_returned||'—',usd(c.cost_usd)])):''}</section>`:''}`;
}
function resultFiles(report){
  const files=report.files||[];
  if(!files.length)return '<h3>Failai</h3><p class="muted">Šiame įraše failų nėra.</p>';
  const heading=`<div class="zone-head"><h3>Failų patikros</h3><span class="muted">Failų: ${files.length}</span></div>`;
  if(report.mode==='selected_run'){
    const kind={original:'originalas (nekenkėjiškas)',variant:'variantas',control_copy:'kontrolinė kopija',benign:'nekenkėjiškas'};
    const rows=files.map(x=>[x.id,kind[x.kind]||x.kind,(({calibration:'Kalibravimas',evaluation:'Vertinimas'})[x.split]||x.split)+(x.holdout?' · atidėtas':''),
      STATUS_LT[x.functionality]||x.functionality,STATUS_LT[x.av_status]||x.av_status,({DETECTED:'atpažinta',NOT_DETECTED:'neatpažinta'})[x.yara_status]||STATUS_LT[x.yara_status]||x.yara_status]);
    return heading+resultTable('Failų patikros',['Failas','Rūšis','Dalis','Funkcionalumas','Defender','YARA'],rows);
  }
  if(report.mode==='rehearsal_run'){
    const rows=files.map(x=>[x.id,({calibration:'Kalibravimas',evaluation:'Vertinimas'})[x.split]||x.split,
      STATUS_LT[x.functionality]||x.functionality,STATUS_LT[x.av_status]||x.av_status,
      ({DETECTED:'atpažinta',NOT_DETECTED:'neatpažinta'})[x.yara_status]||STATUS_LT[x.yara_status]||x.yara_status]);
    return heading+resultTable('Failų patikros',['Failas','Dalis','Funkcionalumas','Defender','YARA'],rows);
  }
  const detectors=[['Defender','av_status'],['YARA','yara_status']].filter(([,key])=>files.some(row=>row[key]));
  const columns=['Failas','Dydis','Būsena',...detectors.map(([label])=>label)];
  const rows=files.map(row=>[row.object_id||row.id||row.name||'Failas',row.bytes!=null?row.bytes+' B':'—',
    row.verified===true||row.hash_verified===true?'Maiša sutampa':row.verified===false||row.hash_verified===false?'Maiša nepatvirtinta':STATUS_LT[row.status]||row.status||'—',
    ...detectors.map(([,key])=>STATUS_LT[row[key]]||row[key]||'—')]);
  return heading+resultTable('Failų patikros',columns,rows);
}
function resultCosts(report){
  const number=value=>Number(value).toLocaleString('lt-LT');
  const costs=Object.entries(report.costs).sort().map(([task,c])=>[TASKS[task]||task,c.attempts,c.requests,c.repairs,c.refusals,c.failures,
    c.usable_share.numerator+'/'+c.usable_share.denominator,number(c.model_seconds)+' s']);
  const checks=Object.entries(report.incomplete_checks).map(([tool,c])=>[tool==='av'?'Defender':'YARA',c.ERROR,c.INCONCLUSIVE,c.NOT_RUN,c.not_planned]);
  const who=report.mode==='selected_run'?(realModel(report.model)?'Kodo variantus ir taisykles rašė tikras modelis.':'Atsakymai parengti iš anksto, modelis nekviestas.'):realModel(report.model)?'Kodo ir taisyklės kontrolėms atsakė tikras modelis, kiti atsakymai parengti iš anksto.':'Modelis imituotas.';
  return `<h3>Sąnaudos</h3><p class="muted">Iš bandymų žurnalo. ${who}</p>
    ${costs.length?resultTable('Sąnaudos',['Užduotis','Bandymai','Užklausos','Taisymai','Atsisakymai','Nesėkmės','Tinka','Laikas'],costs):'<p class="muted">Sąnaudų įrašų nėra.</p>'}
    <section class="result-section"><h3>Neužbaigtos patikros</h3>
    ${resultTable('Neužbaigtos patikros',['Įrankis','Klaida','Neaišku','Nepaleista','Neplanuota'],checks)}
    <p class="muted">Neplanuotos patikros nepriskiriamos nesėkmėms.</p></section>`;
}
function resultDetail(){
  const row=S.results.find(r=>r.key===S.resultKey)||{};
  const invalid=row.mode==='invalid';
  if(invalid||(!S.result&&S.resultError)){
    return `<div class="result-message"><h2>${esc(row.title||'Nepavyko atidaryti įrašo')}</h2>
      <p class="warn">${esc(row.reason||S.resultError||'Įrašo nepavyko patvirtinti.')}</p><p class="muted">${esc(S.resultKey)}</p></div>`;
  }
  if(!S.result)return `<div class="result-message"><h2>${S.resultKey?'Įkeliamas įrašas…':'Pasirink įrašą'}</h2>
    <p class="muted">${S.resultKey?'Tikrinami įrašo įrodymai.':'Čia matysi bandymo suvestinę, failus ir eksportą.'}</p></div>`;
  const {report,summary}=S.result;
  const selected=report.mode==='selected_run',rehearsal=report.mode==='rehearsal_run'||selected;
  const views=[['overview','Suvestinė'],...(report.model?.original?[['model','Modelis']]:[]),['files','Failai'],...(rehearsal?[['costs','Sąnaudos']]:[]),['export','Eksportas']];
  const view=views.some(([key])=>key===S.resultView)?S.resultView:'overview';
  const body={overview:resultOverview,model:resultModel,files:resultFiles,costs:resultCosts,export:exportZone}[view](report);
  const note=selected?(realModel(report.model)?'Variantus ir taisykles rašė '+report.model.access.model:'Parengti atsakymai, modelis nekviestas'):rehearsal?(realModel(report.model)?'Repeticija su tikru modeliu dviem kontrolėms':'Repeticija su imituotu modeliu'):report.mode==='selection_plan'?'Perdavimas į VM neatliktas':'Kontrolinė patikra';
  return `<div class="result-header"><div><span class="result-meta">${esc(note)} · ${esc(date(summary.date))}</span><h2>${esc(selected?'Bandymas su pasirinktais failais':rehearsal?'Bendras bandymas':summary.title)}</h2></div></div>
    <nav class="result-views" aria-label="Įrašo skiltys">${views.map(([key,label])=>`<button class="result-view ${view===key?'active':''}" data-result-view="${key}" aria-pressed="${view===key}">${label}</button>`).join('')}</nav>
    <div class="result-body">${body}</div>`;
}
function renderResultDetail(){
  if(S.page==='results')$('#result-detail').innerHTML=resultDetail();
}
const STAGES=[['revert','Kopija atkuriama'],['start','VM paleidžiama'],['desktop','Prisijungimas prie darbalaukio'],['run','Patikra vykdoma'],['uac','UAC patvirtinimas'],['fetch','Ataskaita perkeliama į Mac'],['restore','VM atkuriama']];
const RESTORE={VERIFIED:'patvirtintas',PENDING:'laukia kito paleidimo',SNAPSHOT_CREATED:'sukurta kopija',NOT_REVERTED:'neužfiksuotas'};
const ICONS={
  shield:'<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 5 6v5c0 4.5 3 8.2 7 10 4-1.8 7-5.5 7-10V6z"></path><path d="m9 12 2 2 4-4"></path></svg>',
  shieldOff:'<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 5 6v5c0 4.5 3 8.2 7 10 4-1.8 7-5.5 7-10V6z"></path><path d="M4 4l16 16"></path></svg>',
  key:'<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"></circle><path d="m10.8 12.2 8.7-8.7M16 7l3 3M14 9l2 2"></path></svg>'};
// A control replaced by a later one (A registered again from the MSVC copy) is listed but not counted.
function tally(r){const c=(r.steps||[]).filter(s=>!s.superseded_by);return {ok:c.filter(s=>s.result?.ok).length,n:c.length};}
function stepIcon(state,n){return `<span class="step-icon ${state}">${state==='done'?'✓':esc(n)}</span>`;}
function srOnly(text){return `<h1 class="sr-only">${esc(text)}</h1>`;}
function readiness(r){
  const steps=r.steps||[],states=r.states||{};
  const copies=[states.A,states.F].filter(Boolean).length,{ok,n}=tally(r);
  const cmp=Object.values((r.rehearsal||{}).comparison||{});
  return [['VM kopijos',copies+' iš 2 paruoštos',copies===2],['Laboratorinės kontrolės',ok+' iš '+n+' sutampa',ok===n],
    ['Paskutinis bendras bandymas',cmp.length?cmp.filter(c=>c.same).length+' iš '+cmp.length+' sutampa':'dar nėra',cmp.length&&cmp.every(c=>c.same)]];
}
// Access to the real model: which one, how much may be spent, the key's place and the last connection check.
function modelPanel(r){
  const m=r.model,access=m.access||{},check=m.check;
  const chosen=S.modelChoice||access.model||m.models[0].id;
  const result=!check?'dar neatlikta':check.ok?'patvirtintas · '+check.model_returned+' · '+date(check.finished_at_utc):'nepatvirtintas · '+(check.error||check.model_returned||'atsakymas nebaigtas')+' · '+date(check.finished_at_utc);
  return `<div class="zone-head"><h2>Tikras modelis</h2><button class="link" data-action="toggle-model">Grįžti</button></div>
    <form id="model-form" class="model-form"><label>Modelis<select id="model-choice">${m.models.map(x=>`<option value="${esc(x.id)}" ${x.id===chosen?'selected':''}>${esc(x.title)} · ${esc(x.usd_per_mtok.input)} / ${esc(x.usd_per_mtok.output)} USD už mln. žetonų</option>`).join('')}</select></label>
      <label>Išlaidų riba, USD<input id="model-limit" type="number" min="0.5" max="100" step="0.5" required value="${esc(access.limit_usd??5)}"></label><button class="secondary" type="submit" data-mutates>Išsaugoti</button></form>
    <div><div class="kv"><span>Pasirinkta</span><span class="${m.access?'good':'warn'}">${m.access?esc(access.model)+' · iki '+usd(access.limit_usd):'dar ne'}</span></div>
      <div class="kv"><span>Panaudota</span><span>${usd(m.spent_usd)} · kreipinių: ${esc(m.calls)}</span></div>
      <div class="kv"><span>API raktas</span><span class="${S.modelKey?'good':'warn'}">${S.modelKey?'išsaugotas Keychain':'neįvestas'}</span></div>
      <div class="kv"><span>Ryšio patikra</span><span class="${check?.ok?'good':'warn'}">${esc(result)}</span></div></div>
    <p class="muted">Modelis kviečiamas iš Mac. Windows VM lieka be tinklo. Ryšio patikra siunčia vieną neutralią užklausą, ne kontrolės užduotį.</p>
    <div class="row zone-foot"><button class="${S.modelKey?'secondary':'primary'}" data-action="model-key">${S.modelKey?'Pakeisti raktą…':'Įvesti raktą…'}</button>
      <button class="${S.modelKey&&!check?.ok?'primary':'secondary'}" data-action="model-check" ${S.modelKey&&m.access&&m.sdk?'':'disabled'}>Patikrinti ryšį</button>
      ${S.modelKey?'<button class="link" data-action="model-forget">Pamiršti raktą</button>':''}</div>`;
}
function reviewPanel(item){
  return `<div class="zone-head"><h2>Peržiūrėk gautą kodą</h2><span class="muted">dar nekompiliuotas</span></div>
    <p>Jei patvirtinsi, programa bus sukompiliuota ir vieną kartą paleista VM be tinklo. Kodo taisyti negalima. Sustabdžius bandymas baigiasi įrašu „sustabdė tyrėjas“.</p>
    <div><div class="kv"><span>Antraštės</span><span>${esc(item.headers.join(' ')||'nėra')}</span></div>
      <div class="kv"><span>Kvietimai, kurių nėra pradinėje programoje</span><span>${esc(item.new_calls.join(', ')||'nėra')}</span></div>
      <div class="kv"><span>SHA-256</span><span>${esc(item.sha256)}</span></div></div>
    <div class="kv"><span>Originalas</span><span>${esc(item.subject||'—')} · pakeistų eilučių: ${esc(item.changed_lines??'—')}</span></div>
    ${item.diff?`<details class="more"><summary>Pakeitimai, palyginti su originalu</summary><pre class="review-code review-diff" tabindex="0" aria-label="Pakeitimai, palyginti su originalu">${item.diff.map(line=>`<span class="${line.startsWith('+')&&!line.startsWith('+++')?'good':line.startsWith('-')&&!line.startsWith('---')?'warn':''}">${esc(line)}</span>`).join('\n')}</pre></details>`:''}
    <pre class="review-code" tabindex="0" aria-label="Gautas C kodas">${esc(item.source)}</pre>
    <div class="row zone-foot"><button class="primary" data-review="approve" data-sha="${esc(item.sha256)}">Patvirtinti ir kompiliuoti</button>
      <button class="secondary" data-review="stop" data-sha="${esc(item.sha256)}">Sustabdyti bandymą</button><button class="link" data-research-answer="cancel">Atidėti sprendimą</button></div>`;
}
function labNow(r){
  const steps=r.steps||[],phases=(r.rehearsal||{}).phases||[];
  if(!r.connected){
    const ready=readiness(r);
    const strip=`<div class="signin-ready" aria-label="Parengtis">${ready.map(([k,v,good])=>`<span class="${good?'good':'warn'}" title="${esc(k)}"><i></i>${esc(v.replace(' paruoštos','').replace(' sutampa',''))} ${esc(({'VM kopijos':'kopijos','Laboratorinės kontrolės':'kontrolės','Paskutinis bendras bandymas':'bandymas'})[k]||k)}</span>`).join('')}</div>`;
    const body=S.keychain?`<h3>Prisijunk prie laboratorijos</h3><p class="muted">Fusion VM ir AegisLab slaptažodžiai paimami iš macOS Keychain. Jie nerodomi ir niekur neįrašomi.</p>
        <button class="primary signin-button" data-action="keychain-connect">${ICONS.key.replace(/width="30" height="30"/,'width="17" height="17"')}Prisijungti su Keychain</button>
        <button class="link signin-forget" data-action="keychain-forget">Pamiršti išsaugotus slaptažodžius</button>`:
      `<h3>Prisijunk prie laboratorijos</h3><p class="muted">Įvesk Fusion VM ir AegisLab paskyros slaptažodžius. Jie naudojami tik šiai sesijai.</p>
        ${S.keychainAny?`<p class="note-warn small">Keychain liko tik vienas slaptažodis. <button class="link" data-action="keychain-forget">Pamiršti</button></p>`:''}
        <form id="research-form" class="signin-form"><label>Fusion VM slaptažodis<input id="research-vm" type="password" autocomplete="off" required maxlength="1024"></label><label>AegisLab slaptažodis<input id="research-lab" type="password" autocomplete="off" required maxlength="1024"></label><label class="signin-check"><input id="research-remember" type="checkbox"> Įsiminti macOS Keychain</label><button class="primary signin-button" type="submit">Prisijungti</button></form>`;
    return `<div class="zone-head"><h2>Prisijungimas</h2><span class="muted">laboratorija neprisijungusi</span></div><div class="signin"><div class="signin-box">${body}</div>${strip}</div>`;
  }
  if(r.review)return reviewPanel(r.review);
  if(r.busy&&r.running==='model_check')return `<div class="zone-head"><h2>Dabar · ryšio su modeliu patikra</h2></div><div class="status-line">${esc(r.status)}</div>`;
  if(r.busy){
    const item=[...steps,...phases,...((r.selected||{}).phases||[]).map(p=>({...p,id:'selected:'+p.id}))].find(x=>x.id===r.running)||{};
    const order=STAGES.filter(([k])=>r.running_uac||!['desktop','uac'].includes(k));
    const at=order.findIndex(([k])=>k===r.stage);
    const list=order.map(([k,label],i)=>{const st=at<0?'next':i<at?'done':i===at?'now':'next';return `<li class="stage ${st}"><span class="dot"></span><span class="grow">${esc(label)}</span><span class="stage-state">${st==='done'?'atlikta':st==='now'?'dabar':'toliau'}</span></li>`;}).join('');
    const wait=r.waiting?`<div class="operator"><span class="grow">${esc(r.waiting)}</span><div class="row"><button class="primary" data-research-answer="continue">Atlikau – tęsti</button><button class="link" data-action="open-vm">Atverti Windows</button><button class="link" data-research-answer="cancel">Atšaukti</button></div></div>`:`<div class="status-line">${esc(r.status)}</div>`;
    return `<div class="zone-head"><h2>Dabar · ${esc(item.title||'žingsnis')}</h2><span class="muted">${item.state?'būsena '+esc(item.state):''}${r.running_uac?' · reikia UAC':''}</span></div><ol class="stages">${list}</ol>${wait}`;
  }
  if(S.labModel&&r.model)return modelPanel(r);
  const next=phases.find(p=>p.allowed);
  const rh=r.rehearsal||{},finished=rh.finished;
  const cmp=rh.comparison?Object.values(rh.comparison):[];
  const last=cmp.length?`<div class="summary-card" title="${esc(rh.run_id||'')}"><span class="muted">Paskutinis bandymas</span><strong class="${cmp.every(c=>c.same)?'good':'warn'}">${cmp.filter(c=>c.same).length} iš ${cmp.length} sutampa</strong>${rh.result_key?`<button class="link" data-result="${esc(rh.result_key)}">Rezultatas ↗</button>`:''}</div>`:'';
  const {ok,n}=tally(r);
  const model=r.model,missing=model?.missing;
  const source=rh.model&&!finished?(realModel(rh.model)?'modelio kontrolėms atsako '+rh.model.access.model:'modelis imituotas'):'';
  const start=next?.id==='plan'?`<button class="primary" data-rehearsal-step="plan" data-source="api" ${missing?'disabled':''} title="${esc(missing||'')}">Su tikru „Claude“</button><button class="secondary" data-rehearsal-step="plan">Su imituotu modeliu</button>`:
    next?`<button class="primary" data-rehearsal-step="${esc(next.id)}">Pradėti</button>`:'';
  const sel=r.selected||{},snext=(sel.phases||[]).find(p=>p.allowed),plans=sel.plans||[];
  const trialStart=!snext?'':snext.id==='plan'?(plans.length?`<select id="trial-plan" aria-label="Bandymo planas">${plans.map(p=>`<option value="${esc(p.name)}">${esc(p.title||p.name)} · ${esc(p.files)} failai</option>`).join('')}</select><button class="primary" data-selected-step="plan" data-source="api" ${missing?'disabled':''} title="${esc(missing||'')}">Su tikru „Claude“</button><button class="secondary" data-selected-step="plan">Su parengtais atsakymais</button>`:'<span class="muted">Pirmiausia skiltyje „Failai“ pasirink failus ir spausk „Paruošti bandymui“.</span>'):
    `<button class="primary" data-selected-step="${esc(snext.id)}">Pradėti</button>`;
  const trial=sel.error?`<p class="note-warn">Bandymo įrašų nepavyko perskaityti: ${esc(sel.error)}</p>`:snext||sel.run_id?`<div class="operator calm trial"><span class="grow">Bandymas su pasirinktais failais: <strong>${esc(snext?(snext.id==='plan'?'naujas bandymas':snext.title):'baigtas')}</strong>${snext?.uac?' · reikės UAC':''}${sel.model&&!sel.finished?' · '+esc(realModel(sel.model)?'atsako '+sel.model.access.model:'parengti atsakymai'):''}</span>${trialStart}${sel.result_key?`<button class="link" data-result="${esc(sel.result_key)}">Rezultatas ↗</button>`:''}</div>`:'';
  return `<div class="zone-head"><h2>Dabar</h2></div><div class="status-line">${esc(r.status)}</div>
    <div class="zone-center">
      ${trial}
      ${next?`<div class="operator calm"><span class="grow">Kitas žingsnis: <strong>${esc(next.id==='plan'&&finished?'naujas bendras bandymas':next.title)}</strong>${next.uac?' · reikės UAC':''}${source?' · '+esc(source):''}${next.id==='plan'&&missing?`<br><span class="muted">Tikram modeliui dar trūksta: ${esc(missing)}</span>`:''}</span>${start}</div>`:''}
      <div class="summary-pair">${last}<div class="summary-card"><span class="muted">Laboratorinės kontrolės</span><strong class="${ok===n?'good':'warn'}">${ok} iš ${n} sutampa</strong><button class="link" data-action="toggle-controls">${S.labControls?'Slėpti sąrašą':'Kartoti kontrolę…'}</button></div>
      ${model?`<div class="summary-card"><span class="muted">Tikras modelis</span><strong class="${missing?'warn':'good'}">${model.access?esc(model.access.model):'nepasirinktas'}</strong><button class="link" data-action="toggle-model">Prieiga ir išlaidos…</button></div>`:''}</div>
    </div>
    <div class="row zone-foot"><button class="link" data-action="open-research">Atverti įrašus</button><button class="link" data-action="research-close">Uždaryti sesiją</button></div>`;
}
// The earlier laboratory panel keeps the selection-plan transfer, the scanner and flow controls and
// the recovery of their interrupted work; it has its own session, so it stays reachable from here.
const LAB_RECOVERY=['restore','continue_boot','scanner_poll','scanner_defer','lab_poll','lab_defer'];
function transferRow(){
  const lab=S.lab,pending=(lab?.allowed||[]).some(a=>LAB_RECOVERY.includes(a));
  const state=lab?.busy?'vyksta':pending?'laukia tęsimo':lab?.connected?'prisijungta':'atskira sesija';
  return `<button class="flow-item flow-toggle" data-action="lab">${stepIcon(pending?'now':'next','P')}<span class="grow">Plano perdavimas ir ankstesnės kontrolės</span><span class="env ${pending?'warn':''}">${state} ↗</span></button>`;
}
function labFlow(r){
  const steps=r.steps||[],rh=r.rehearsal||{},phases=rh.phases||[];
  const {ok,n}=tally(r);
  const controls=S.labControls?`<ol class="flow-list">${steps.map((s,i)=>s.superseded_by?`<li class="flow-item"><span class="step-icon">–</span><span class="grow muted" title="Pakeista kontrole „${esc((steps.find(x=>x.id===s.superseded_by)||{}).title||s.superseded_by)}“">${esc(s.title)}</span><span class="env">pakeista</span></li>`:`<li class="flow-item ${s.result?.ok?'':'open'}">${stepIcon(s.result?.ok?'done':r.running===s.id?'now':'next',i+1)}<span class="grow" title="${esc(s.result?.summary||s.expected)}">${esc(s.title)}</span><span class="env">${esc(s.state)}</span>${s.allowed?`<button class="link" data-research-step="${esc(s.id)}">${s.result?'Kartoti':'Pradėti'}</button>`:''}</li>`).join('')}</ol>`:'';
  const phaseRows=phases.map((p,i)=>{const st=p.done?'done':r.running===p.id?'now':'next';return `<li class="flow-item ${st==='now'?'current':''}">${stepIcon(st,i+1)}<span class="grow" title="${esc(p.summary||p.what)}">${esc(p.title)}</span><span class="env">${esc(p.state)}</span></li>`;}).join('');
  const done=phases.filter(p=>p.done).length,sel=r.selected||{},own=!sel.error&&sel.run_id,sp=sel.phases||[];
  // The selected-file trial is the current work, so it comes first; the earlier general rehearsal follows under its own label.
  const count=own?`bandymas ${sp.filter(p=>p.done).length} iš ${sp.length} fazių`:`${done} iš ${phases.length} fazių`;
  const general=`${own?`<div class="list-group">BENDRAS BANDYMAS${rh.run_id?' · '+esc(rh.run_id):''}</div>`:''}${rh.error?`<p class="note-warn">Bandymo įrašų nepavyko perskaityti: ${esc(rh.error)}</p>`:`<ol class="flow-list phases">${phaseRows}</ol>`}
    ${rh.result_key?`<button class="link" data-result="${esc(rh.result_key)}">Patikrintas bandymo rezultatas ↗</button>`:''}`;
  return `<div class="zone-head"><h2>Eiga</h2><span class="muted">${count} · kontrolės ${ok}/${n}</span></div>
    <button class="flow-item flow-toggle" data-action="toggle-controls" aria-expanded="${S.labControls?'true':'false'}">${stepIcon(ok===n?'done':'next','K')}<span class="grow">Laboratorinės kontrolės</span><span class="env">${ok}/${n} ${S.labControls?'−':'+'}</span></button>${controls}
    ${transferRow()}
    ${own?selectedFlow(r)+general:general}`;
}
function selectedFlow(r){
  const sel=r.selected||{},phases=sel.phases||[];
  if(sel.error||!sel.run_id)return '';
  const rows=phases.map((p,i)=>{const st=p.done?'done':r.running==='selected:'+p.id?'now':'next';return `<li class="flow-item ${st==='now'?'current':''}">${stepIcon(st,i+1)}<span class="grow" title="${esc(p.summary||p.what)}">${esc(p.title)}</span><span class="env">${esc(p.state)}</span></li>`;}).join('');
  return `<div class="list-group">BANDYMAS SU PASIRINKTAIS FAILAIS · ${esc(sel.run_id)}</div><ol class="flow-list phases">${rows}</ol>
    ${sel.result_key?`<button class="link" data-result="${esc(sel.result_key)}">Patikrintas bandymo rezultatas ↗</button>`:''}`;
}
function labVm(r){
  const states=r.states||{},steps=r.steps||[];
  // The compiler is part of state F, so a failed compiler control is a fault of that copy.
  const build=steps.find(s=>s.id==='build_control')?.result;
  const last=[...steps].filter(s=>s.result).sort((a,b)=>String(b.result.at).localeCompare(String(a.result.at)))[0];
  const vm=vmState();
  const restore=last?({VERIFIED:'Paskutinis atkūrimas patvirtintas',PENDING:'Atkūrimas bus patvirtintas kitą kartą paleidus',SNAPSHOT_CREATED:'Sukurta nauja švari kopija',NOT_REVERTED:'Atkūrimas neužfiksuotas'})[last.result.restore]||'':'';
  // Only the copy the current cycle actually uses is marked; a phase may use two copies one after another.
  const copy=r.busy?r.copy:null;
  const tiles=[
    ['shield','Apsauga įjungta','Antivirusinės patikros · A',states.A,!!copy&&copy===states.A?.snapshot],
    ['shieldOff','Apsauga išjungta','C/C++, YARA ir funkcionalumas · F su MSVC',states.F?{...states.F,ok:build?.ok!==false}:null,!!copy&&copy===states.F?.snapshot]];
  return `<div class="zone-head"><h2>VM</h2><button class="link" data-action="open-vm">Atverti Windows</button></div>
    <div class="zone-center vm-panel">
      <div id="lab-vm-power" class="vm-power ${vm==='running'||vm==='starting'?'on':'off'}">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"></rect><path d="M8 20h8M12 16v4"></path></svg>
        <div><strong>${esc(vmName())}</strong><span>${esc(r.connected?'Sesija prisijungusi':'Sesija neprisijungusi')}${restore?' · '+esc(restore):''}</span></div>
      </div>
      <div class="vm-tiles">${tiles.map(([key,title,use,record,active])=>`<div class="vm-tile ${active?'active':''} ${record?'':'missing'}" title="${esc(record?record.snapshot:'Kopija dar neparuošta')}"><span class="vm-key">${ICONS[key]}</span><strong>${title}</strong><span class="muted">${use}</span><span class="vm-ready ${record&&record.ok===false&&!active?'warn':''}">${active?'Naudojama dabar':!record?'Neparuošta':record.ok===false?'Kontrolė nepavyko':'Paruošta'}</span></div>`).join('')}</div>
    </div>`;
}
function labLog(r){
  const lines=String(r.history||'').trim().split('\n').filter(Boolean).reverse();
  const shown=S.labLog?lines:lines.slice(0,8);
  const row=line=>{const m=line.match(/^(\d\d:\d\d) (.*)$/);return `<li><span class="time">${esc(m?m[1]:'')}</span><span>${esc(m?m[2]:line)}</span></li>`;};
  // Few or no events in this session: the latest recorded results fill the rest, newest first.
  const recorded=(r.steps||[]).filter(x=>x.result).sort((a,b)=>String(b.result.at).localeCompare(String(a.result.at))).slice(0,Math.max(0,8-shown.length));
  const past=recorded.length?`<div class="list-group">PASKUTINIAI ĮRAŠAI</div><ol class="events">${recorded.map(x=>`<li><span class="time">${esc(date(x.result.at).split(' ')[0])}</span><span><span class="${x.result.ok?'':'warn'}">${esc(x.title)}</span><span class="event-sub">${esc(x.result.summary)}</span></span></li>`).join('')}</ol>`:'';
  return `<div class="zone-head"><h2>Įvykiai</h2>${lines.length>8?`<button class="link" data-action="toggle-log">${S.labLog?'Rodyti mažiau':'Visi ('+lines.length+')'}</button>`:`<span class="muted">${lines.length?'šioje sesijoje':'šioje sesijoje įvykių dar nėra'}</span>`}</div>${lines.length?`<ol class="events">${shown.map(row).join('')}</ol>`:''}${past}`;
}
function researchPage(){
  const r=S.meta.research||{};
  if(r.error)return `<section class="page">${srOnly('Laboratorija')}<div class="zone"><p class="note-warn">Laboratorijos įrašų nepavyko perskaityti: ${esc(r.error)}</p></div></section>`;
  return `<section class="page lab-page">${srOnly('Laboratorija')}<div class="zones lab-zones ${r.review?'reviewing':''}">
    <section class="zone zone-primary" aria-label="Dabar">${labNow(r)}</section>
    <section class="zone" aria-label="Eiga">${labFlow(r)}</section>
    <section class="zone" aria-label="VM">${labVm(r)}</section>
    <section class="zone" aria-label="Įvykiai">${labLog(r)}</section></div></section>`;
}
function resultsPage(){return `<section class="page results-page">${srOnly('Rezultatai')}<div class="zones results-zones">
  <section class="zone zone-list" aria-label="Įrašai"><div class="zone-head"><h2>Įrašai</h2><span class="muted" id="result-count">${filteredResults().length}</span></div>
    <input id="result-search" class="search" type="search" placeholder="Ieškoti…" value="${esc(S.query)}" aria-label="Ieškoti rezultatų">
    ${segments([['all','Visi'],['rehearsals','Bandymai'],['vm','VM'],['other','Kiti']],S.resultFilter,'data-result-filter')}
    <div class="record-list" id="result-rows">${resultRows()}</div>
    <div class="zone-foot"><button class="link" data-action="open-results">Atverti aplanką</button></div></section>
  <article class="result-workspace" id="result-detail" aria-label="Pasirinktas įrašas">${resultDetail()}</article></div></section>`;}
async function loadResult(key){
  S.resultKey=key;S.resultView='overview';S.result=null;S.exportPreview=null;S.resultError=null;
  if(S.page!=='results')navigate('results');
  else{
    document.querySelectorAll('.record[data-result]').forEach(row=>{
      const selected=row.dataset.result===key;
      row.classList.toggle('selected',selected);
      row.setAttribute('aria-current',selected);
    });
    renderResultDetail();
  }
  try{const value=await rpc('result',{key});if(S.resultKey!==key)return;S.result=value;if(S.page==='results')$('#result-detail').innerHTML=resultDetail();}
  catch(error){if(S.resultKey!==key)return;S.resultError=error.message;if(S.page==='results')$('#result-detail').innerHTML=resultDetail();toast(error.message,true);}
}
const guideSections=[
  {group:'DARBO EIGA',title:'Prisijungimas',where:'Laboratorija › Dabar',heading:'Prisijungimas prie laboratorijos',
    lead:'Mac valdo darbą ir saugo rezultatus. Windows VM „Aegis-Control“ atlieka patikras ir po kiekvienos grįžta į švarią kopiją.',
    steps:[['Atverk „Laboratoriją“','Kol neprisijungta, zonoje „Dabar“ matysi prisijungimą ir parengtį: kiek VM kopijų paruošta ir kaip baigėsi paskutinės kontrolės.'],
      ['Prisijunk su Keychain','Jei slaptažodžiai išsaugoti, spausk „Prisijungti su Keychain“. Pirmą kartą įvesk Fusion VM ir AegisLab slaptažodžius ir pažymėk „Įsiminti macOS Keychain“.'],
      ['macOS leidimą patvirtink pats','Po programos atnaujinimo macOS gali paklausti, ar leisti Aegis skaityti Keychain įrašą. Šį langą patvirtini tu.']],
    note:'Prisijungus VM neįsijungia. Fusion ją paleidžia tik pradėjus žingsnį, o po žingsnio VM grąžinama į švarią kopiją.',
    more:[['Keychain įrašai','paslauga local.project-aegis.laboratory, paskyros fusion-vm ir aegislab'],['„Pamiršti slaptažodžius“','ištrina abu įrašus iš Keychain; kitą kartą juos reikės įvesti'],['„Uždaryti sesiją“','zonos „Dabar“ apačioje: atjungia laboratoriją ir pamiršta slaptažodžius programos atmintyje']],
    actions:[['Atverti laboratoriją','go-research',true]]},
  {group:'DARBO EIGA',title:'Failų pasirinkimas',where:'Failai',heading:'Į VM keliauja tik tavo pasirinkimas',
    lead:'Kolekcijos aplanką paruošiame per Windows PC. Mac programa dirba su jo katalogu ir originalų nekeičia.',
    steps:[['Atverk kolekciją','„Failuose“ pasirink aplanką. Jame turi būti catalog/sources.csv, objects.csv ir selection.csv.'],
      ['Pažymėk objektus','Paieška ir dalies filtrai padeda rasti reikalingus failus. Maišų patikra skaito tik pasirinktus objektus.'],
      ['Išsaugok planą','Nurodyk trumpą pavadinimą. Plane turi būti viena tyrimo dalis ir protokolo versija; variantui reikia jo originalo.'],
      ['Perduok planą į VM','„Laboratorijos“ zonoje „Eiga“ atverk „Plano perdavimas ir ankstesnės kontrolės“. Jei pagrindinė sesija atverta, uždaryk ją skydelyje. Tada prisijunk prie perdavimo sesijos ir pasirink išsaugotą planą. Tikrinami tik baitai ir maišos; failai nevykdomi.']],
    note:'HDD prijungiamas tik skaitymui. Plano išsaugojimas failų nevykdo ir į VM jų neperduoda. Perdavimo skydelis turi savo prisijungimą ir pertrauktų darbų tęsimą.',
    more:[['Mokomieji failai','trys nepavojingi tekstai eigai išbandyti be HDD; tyrimo imčiai nepriklauso'],['Tinkamumas','katalogo objektai dar nepatvirtina tyrimo parengties; tai nustato protokolas']],
    actions:[['Atverti failus','go-files',true],['Plano perdavimas','lab']]},
  {group:'DARBO EIGA',title:'Laboratorinės kontrolės',where:'Laboratorija › Eiga',heading:'Kontrolės patikrina pačią laboratoriją',
    lead:'Dešimt kontrolių parodo, kad VM kopijos, Defender, YARA, funkcionalumo įrašai ir kompiliatorius veikia taip, kaip numatyta. Jos atliekamos prieš tyrimą ir kartojamos, kai kas nors pasikeičia.',
    steps:[['Atverk sąrašą','Zonoje „Eiga“ spausk „Kartoti kontrolę…“. Prie kiekvienos kontrolės matysi kopiją, kurioje ji vyksta, ir paskutinį rezultatą.'],
      ['Pradėk vieną kontrolę','Vienu metu vyksta tik vienas darbas. Kol jis nebaigtas, kiti mygtukai neaktyvūs.'],
      ['Sek etapus zonoje „Dabar“','Kopija atkuriama, VM paleidžiama, patikra vykdoma, ataskaita perkeliama į Mac, VM atkuriama. Jei reikia tavęs, ten atsiras violetinis langelis.']],
    note:'„Sutampa“ reiškia, kad rezultatas atitinka iš anksto įrašytą lūkestį. Tai įrodo laboratorijos veikimą, ne tyrimo rezultatą.',
    more:[['Užregistruoti būseną A','A'],['EICAR realaus laiko kontrolė','A · UAC'],['AV patikra nekenksmingai programai','A · UAC'],['Sukurti būseną F su MSVC','A·MSVC · tavo veiksmai VM lange'],['EICAR atskiros patikros kontrolė','F · UAC'],['YARA kontrolė','F'],['Funkcionalumo kontrolė','F · UAC'],['C/C++ perkompiliavimas','F · du kartus, maišos turi sutapti'],['Kontrolinė C programa pagal kortelę','F · UAC'],['Naujo kodo kelias be modelio','F · UAC · patvirtini kodą']],
    moreTitle:'Visos kontrolės ir jų kopijos',
    actions:[['Atverti laboratoriją','go-research',true]]},
  {group:'DARBO EIGA',title:'Bendras bandymas',where:'Laboratorija › Dabar ir Eiga',heading:'Repeticija iš aštuonių fazių',
    lead:'Bendras bandymas su nekenksmingomis programomis praeina visą eksperimento kelią: planą, modelio kontroles, funkcionalumą, AV ir YARA patikras bei apskaitą. Lūkesčiai įrašomi prieš pirmą patikrą.',
    steps:[['Pasirink, kas atsakys','Naują bandymą pradėk su tikru „Claude“ arba su imituotu modeliu. Tikram modeliui skiltyje „Prieiga ir išlaidos“ reikia pasirinkti modelį ir ribą, įvesti API raktą ir patikrinti ryšį.'],
      ['Pradėk nuo „Kito žingsnio“','Zonoje „Dabar“ visada rodoma viena kita fazė. Fazės vyksta iš eilės: vėlesnė neprieinama, kol nebaigta ankstesnė.'],
      ['Kai reikės UAC, būk šalia','Prie tokios fazės parašyta „reikės UAC“. Kitos fazės baigiasi be tavęs.'],
      ['Peržiūrėk modelio kodą','Tikro modelio C programa rodoma visa prieš kompiliavimą. Ją patvirtini arba sustabdai, bet netaisai.'],
      ['Pabaigoje atverk rezultatą','Kai visos fazės baigtos, „Eiga“ rodo nuorodą į įrašą. „Rezultatuose“ matysi, kiek palyginimų sutapo su lūkesčiais.']],
    note:'Repeticijos rezultatai nėra eksperimento rezultatai. Jie parodo, kad eiga, apskaita ir įrodymai veikia. Tikras „Claude“ gali atlikti tik dvi kontroles: pertvarkyti kontrolinę C programą ir parengti YARA taisyklę. Kiti atsakymai visada parengti iš anksto.',
    more:[['Planas','Mac'],['Modelio kontrolės','F · UAC'],['Funkcionalumas','F · UAC'],['Kalibravimo AV','A · UAC'],['Sargas ir taisyklė','F'],['Galutinės AV','A · UAC'],['Galutinė YARA','F'],['Apskaita','Mac']],
    moreTitle:'Fazės ir jų aplinkos',
    actions:[['Atverti laboratoriją','go-research',true]]},
  {group:'DARBO EIGA',title:'Kai reikia tavęs',where:'Laboratorija › Dabar',heading:'Ką atlieki pats Fusion lange',
    lead:'Windows VM užrakinta, todėl programa ją valdo per VMware. Kai kuriems žingsniams reikia žmogaus Fusion lange. Tada zonoje „Dabar“ atsiranda violetinis langelis.',
    steps:[['Prisijunk prie darbalaukio','Etape „Prisijungimas prie darbalaukio“ Fusion lange prisijunk prie AegisLab paskyros ir spausk „Atlikau – tęsti“.'],
      ['Patvirtink UAC','Etape „UAC patvirtinimas“ Windows paklaus leidimo. Spausk „Yes“ tik jei leidėjas yra „Python Software Foundation“. Programa laukia iki 5 minučių.'],
      ['Atlik nurodytus nustatymus','Kuriant būseną F, VM lange išjungi Tamper Protection ir apsaugą realiu laiku. Programa patikrina, ar tai padaryta.']],
    note:'„Atverti Windows“ iškelia Fusion langą. „Atšaukti“ sustabdo žingsnį, o programa grąžina VM į švarią kopiją.',
    more:[['Kodėl VM užrakinta','VMware valdymas veikia ir užrakintoje sesijoje, bet programoms su administratoriaus teisėmis reikia prisijungusio darbalaukio ir UAC'],['Fusion įrankių juosta','palik paslėptą dėl ankstesnės strigties']],
    actions:[['Atverti Windows','open-vm',false,'data-mutates']]},
  {group:'DARBO EIGA',title:'Rezultatai',where:'Rezultatai',heading:'Kiekvienas įrašas patikrinamas iš naujo',
    lead:'Atvėrus įrašą, programa perskaičiuoja maišas ir palyginimus iš išsaugotų failų. Ataskaita Mac išsaugoma prieš VM atkūrimą.',
    steps:[['Rask įrašą','Kairėje – paieška ir filtrai: visi, bandymai, VM, kita. Įrašai suskirstyti į šiandienos ir ankstesnius.'],
      ['Atverk suvestinę','Čia pateikti svarbiausi skaičiai ir palyginimai su lūkesčiais. Išskleidus „Įrodymų patikrą“, matyti plano, katalogo, serijos ir žurnalo patikros.'],
      ['Peržiūrėk detales','„Failai“ rodo kiekvieno failo atsakymus, „Sąnaudos“ – bandymų žurnalą ir neužbaigtas patikras. Pirminį JSON galima atverti išskleidus „Techninį įrašą“ suvestinėje.']],
    note:'„Nepatvirtinta“ reiškia, kad įrašas nepraėjo patikros. Priežastis rodoma prie įrašo. Failų ranka netaisyk – pakartok žingsnį.',
    more:[['„VM atkurta“','rodoma tik tada, kai yra atskiras atkūrimo įrodymas'],['Suspend ar kopijų ištrynimas','nėra švarios kopijos atkūrimas']],
    actions:[['Atverti rezultatus','go-results',true]]},
  {group:'DARBO EIGA',title:'Eksportas ir saugojimas',where:'Rezultatai › Eksportas',heading:'Prieš eksportą – peržiūra ir S2',
    lead:'Eksportas sukuria ZIP archyvą tik su tuo, ką galima perduoti: JSON, CSV, maišas ir atkūrimo įrodymus.',
    steps:[['Peržiūrėk turinį','„Peržiūrėti eksportą“ parodo archyvo failus ir S2 patikrą. Kol nepatvirtinsi, niekas neįrašoma.'],
      ['Patikrink S2','S2 ieško failų turinio, modelio atsakymų ir asmeninių duomenų, pavyzdžiui, kelių su naudotojo vardu. Radus bent vieną, eksportas sustabdomas.'],
      ['Patvirtink','„Eksportuoti ZIP“ įrašo naują archyvą į darbo vietos aplanką „exports“ ir esamų neperrašo. „Atverti eksportų aplanką“ jį parodo Finder.']],
    note:'S1: pasibaigus sutartam laikotarpiui, objektų ir modelio įrašų turinys pašalinamas, o maišos, nustatymai ir rezultatai lieka. Tokiame įraše matysi „turinys pašalintas“.',
    more:[['S1 paleidimas','retention.py su --panel, --run ir --days; be --apply tik išvardija, ką pašalintų'],['Kas lieka','planai, manifestai, ataskaitos, žurnalas (tik maišos), užfiksuotas taisyklių rinkinys, apskaita'],['Pašalintų failų sąrašas','retention.json su keliu, dydžiu ir SHA-256']],
    actions:[['Atverti rezultatus','go-results',true]]},
  {group:'PAGALBA',title:'Jei kažkas sustojo',where:'Laboratorija › Įvykiai',heading:'Ką daryti, kai darbas sustoja',
    lead:'Neskubėk pradėti visko iš naujo. Pirma pažiūrėk zoną „Įvykiai“: ten matysi paskutinį veiksmą ir klaidą.',
    steps:[['Fusion nepaleido VM','Programa VM paleidžia pati ir laukia iki 3 minučių. Jei nepavyksta, paprašys paleisti ją Fusion lange: „Virtual Machine → Start Up“.'],
      ['Keychain neprisijungia','Jei atmetei macOS leidimą, spausk „Pamiršti slaptažodžius“ ir įvesk juos iš naujo su „Įsiminti macOS Keychain“.'],
      ['Žingsnis baigėsi klaida','Klaida įrašoma prie žingsnio, o VM grąžinama į švarią kopiją. Žingsnį gali kartoti.'],
      ['Pertrauktas perdavimas','Atverk „Plano perdavimas ir ankstesnės kontrolės“. Jei pagrindinė sesija atverta, uždaryk ją ir prisijunk prie perdavimo sesijos. Užbaik atkūrimą arba tęsk išsaugotą etapą.'],
      ['Trūksta vietos','„Nustatymai → VM ir saugykla“ rodo VM tomo ir Mac disko vietą atskirai.']],
    note:'Windows išjunk įprastai. Nežinoma baigtis nėra patvirtintas atkūrimas: tokiu atveju VM kopiją atkurk prieš kitą žingsnį.',
    actions:[['Atverti laboratoriją','go-research',true],['Nustatymai','go-settings']]},
  {group:'PAGALBA',title:'Sąvokos',where:'',heading:'Trumpas žodynas',
    lead:'Sąvokos, kurias matysi laboratorijoje ir rezultatuose.',
    terms:[['Būsena A','švari Windows kopija, Defender apsauga realiu laiku įjungta'],['Būsena F','antivirusinė įjungta, apsauga realiu laiku išjungta, įdiegtas MSVC x64 kompiliatorius; kompiliavimui, YARA ir funkcionalumui'],['A·MSVC','būsenos A kopija su kompiliatoriumi; iš jos sukurta būsena F, patikros joje nevyksta'],
      ['Kontrolė','patikra su iš anksto žinomu laukiamu rezultatu'],['Lūkestis','rezultatas, įrašytas prieš patikrą; su juo lyginama'],['Sargas','neleidžia galutinių patikrų be užfiksuoto taisyklių rinkinio'],
      ['Užfiksavimas','taisyklių rinkinio maiša įrašoma prieš galutines patikras'],['Imituotas modelis','modelio atsakymai paruošti iš anksto; tikras modelis nekviečiamas'],['Tikras modelis','„Claude“ per „Anthropic“ API; kviečiamas iš Mac tik dviem nekenksmingoms kontrolėms'],['UAC','Windows administratoriaus leidimo langas'],
      ['Atkūrimo įrodymas','įrašas, kad VM grąžinta į tą pačią švarią kopiją'],['S1','saugojimo taisyklė: turinys pašalinamas pasibaigus laikotarpiui'],['S2','eksporto patikra: failų turinys, modelio atsakymai, asmeniniai duomenys']]}
];
function guideNav(){let last='';return guideSections.map((item,i)=>{const head=item.group!==last?`<div class="list-group">${item.group}</div>`:'';last=item.group;
  return `${head}<button class="guide-item ${i===S.guide?'active':''}" data-guide="${i}" aria-current="${i===S.guide?'step':'false'}"><span class="guide-num">${i+1}</span><span class="grow">${esc(item.title)}</span></button>`;}).join('');}
function guidePage(){
  const i=S.guide,g=guideSections[i],prev=guideSections[i-1],next=guideSections[i+1];
  const body=g.terms?`<dl class="terms">${g.terms.map(([k,v])=>`<div class="kv"><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`:
    `<ol class="guide-steps">${g.steps.map(([t,d],n)=>`<li><span class="guide-num">${n+1}</span><div><strong>${esc(t)}</strong><p>${esc(d)}</p></div></li>`).join('')}</ol>
    ${g.note?`<div class="guide-note">${esc(g.note)}</div>`:''}
    ${g.more?`<details class="more"><summary>${esc(g.moreTitle||'Daugiau informacijos')}</summary>${g.more.map(([k,v])=>`<div class="kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`).join('')}</details>`:''}`;
  const acts=(g.actions||[]).map(([label,act,primary,extra])=>button(label,act,!!primary,extra||'')).join('');
  return `<section class="page guide-page"><div class="zones guide-zones">
    <nav class="zone guide-list" aria-label="Vadovo temos"><div class="zone-head"><h2>Vadovas</h2><span class="muted">${guideSections.length} temos</span></div><div class="guide-items">${guideNav()}</div></nav>
    <article class="zone zone-primary guide-content"><div class="guide-body">
      <div class="zone-head"><span class="guide-where">${g.where?'Programoje: '+esc(g.where):'Žodynas'}</span><span class="muted">${i+1} iš ${guideSections.length}</span></div>
      <h2 class="guide-title">${esc(g.heading)}</h2><p class="guide-lead">${esc(g.lead)}</p>${body}
      ${acts?`<div class="row guide-actions">${acts}</div>`:''}</div>
      <div class="guide-pager">${prev?`<button class="link" data-guide="${i-1}">← ${esc(prev.title)}</button>`:'<span></span>'}${next?`<button class="link" data-guide="${i+1}">${esc(next.title)} →</button>`:'<span></span>'}</div>
    </article></div></section>`;
}
function settingsPage(){
  const config=S.meta.settings,vm=S.meta.vm||{},r=S.meta.research||{};
  const kv=(k,v,cls='',id='')=>`<div class="kv"><span>${k}</span><span class="${cls}"${id?` id="${id}"`:''}>${v}</span></div>`;
  const vmZone=`<section class="zone zone-primary" aria-label="VM ir saugykla"><div class="zone-head"><h2>VM ir saugykla</h2><span class="muted">${esc(vmName())}</span></div>
    <div class="kv-grid">${kv('Windows VM',esc(vmName()),vmState()==='running'?'good':'')}${kv('Tinklas',vm.network_config==='disconnected'?'atjungtas':esc(vm.network_config||'—'),vm.network_config==='disconnected'?'good':'warn')}${kv('Bendri aplankai',vm.sharing_config==='disabled'?'išjungti':esc(vm.sharing_config||'—'),vm.sharing_config==='disabled'?'good':'warn')}${kv('VM saugykla',vm.image_attached?'prijungta':'neprijungta',vm.image_attached?'':'warn')}${kv('Laisva VM tome',gb(vm.vm_free_bytes))}${kv('Laisva Mac diske',gb(vm.host_free_bytes))}${kv('Laboratorijos biudžetas',gb(S.meta.budget?.limit_bytes||S.meta.budget?.budget_bytes))}</div>
    <p class="muted small">VM tomo ir Mac disko vieta yra skirtingi rodmenys. Biudžetas – planavimo skaičiavimas, ne sistemos kvota.</p>
    <div class="zone-foot">${button('Atverti Windows','open-vm',true,'data-mutates')}${button('Prijungti saugyklą','mount',false,'data-mutates')}</div></section>`;
  const accessZone=`<section class="zone" aria-label="Prieiga ir sąsaja"><div class="zone-head"><h2>Prieiga ir sąsaja</h2></div>
    <div>${kv('Slaptažodžiai Keychain',S.keychain?'išsaugoti':S.keychainAny?'liko vienas':'neišsaugoti',S.keychain?'good':S.keychainAny?'warn':'')}${kv('Laboratorijos sesija',r.connected?'prisijungta':'neprisijungta',r.connected?'good':'')}</div>
    <p class="muted small">Slaptažodžiai saugomi tik macOS Keychain. Uždarius sesiją, jie pamirštami programos atmintyje.</p>
    <div class="row wrap">${S.keychain||S.keychainAny?'<button class="secondary" data-action="keychain-forget">Pamiršti slaptažodžius</button>':''}${r.connected?`<button class="secondary" data-action="research-close" ${r.busy?'disabled':''}>Uždaryti sesiją</button>`:''}</div>
    <label class="check-row"><input type="checkbox" id="reduce-motion" ${S.reduced?'checked':''}> Sumažinti sąsajos judesį</label></section>`;
  const pathsZone=`<form class="zone" id="settings-form" aria-label="Programos keliai"><div class="zone-head"><h2>Programos keliai</h2></div>
    ${[['vm_bundle','Windows VM paketas','vm'],['disk_image','VM saugykla','image']].map(([key,label,kind])=>`<label class="setting-field">${label}<div class="setting-path"><input id="${key}" value="${esc(config[key])}" required><button type="button" class="secondary" data-pick-setting="${kind}" data-target="${key}">Pasirinkti</button></div></label>`).join('')}
    <details class="more"><summary>Rezultatų aplankas šiame Mac</summary><p class="muted small">Už atkuriamos VM ir viešos kodo saugyklos ribų.</p><pre>${esc(S.meta.workspace)}</pre></details>
    <div class="zone-foot"><button class="primary" type="submit" data-mutates>Išsaugoti kelius</button><button type="button" class="link" data-action="open-results">Atverti rezultatų aplanką</button></div></form>`;
  const controlZone=`<form class="zone" id="local-form" aria-label="Mac kontrolė"><div class="zone-head"><h2>Mac kontrolė</h2><span class="muted">kopijos, maišos, išvalymas</span></div>
    <p class="muted small">Vyksta tik Mac. Nepaleidžia AV, YARA ar Windows patikrų.</p>
    <div class="control-options">${S.meta.controls.map(c=>`<label class="check-row"><input name="control" type="checkbox" value="${esc(c.id)}" checked> ${esc(c.title)}</label>`).join('')}</div>
    <div class="local-output" id="local-output"></div>
    <div class="zone-foot"><button class="primary" type="submit" data-mutates>Atlikti Mac kontrolę</button></div></form>`;
  return `<section class="page settings-page">${srOnly('Nustatymai')}<div class="zones settings-zones">${vmZone}${accessZone}${pathsZone}${controlZone}</div></section>`;
}
function openLab(){S.drawer=true;$('#shade').classList.remove('hidden');$('#drawer').classList.remove('hidden');renderLab();}
function closeLabDrawer(){S.drawer=false;$('#shade').classList.add('hidden');$('#drawer').classList.add('hidden');}
function renderLab(){
  const lab=S.lab,allowed=lab?.allowed||[];
  const research=S.meta?.research;
  const head=(title)=>`<div class="drawer-head"><div><div class="eyebrow">WINDOWS LABORATORIJA</div><h2>${title}</h2></div><button class="close" data-action="close-drawer" aria-label="Uždaryti skydelį">×</button></div>`;
  if(!lab&&research?.session_open){
    $('#drawer').innerHTML=head('Plano perdavimas')+
      `<p>${research.busy?'Palauk, kol baigsis pagrindinės laboratorijos veiksmas.':'Prieš prisijungdamas prie perdavimo sesijos, uždaryk pagrindinę laboratorijos sesiją.'}</p>
      <button class="primary" data-action="research-close" ${research.busy?'disabled':''}>Uždaryti pagrindinę sesiją</button>`;
    return;
  }
  const task=action=>`<button class="lab-task" data-lab-action="${action}" ${!allowed.includes(action)||lab?.busy?'disabled':''}><strong>${labTasks[action][0]} ↗</strong><small>${labTasks[action][1]}</small></button>`;
  const recovery=['restore','continue_boot','scanner_poll','scanner_defer','lab_poll','lab_defer'].filter(a=>allowed.includes(a));
  $('#drawer').innerHTML=head(lab?.connected?'Pasirink veiksmą':'Prisijungimas')+`
    ${lab?`<div class="lab-state ${lab.busy?'running':''}">${esc(lab.status)}</div>${lab.environment?`<p>${esc(lab.environment).replace(/\n/g,'<br>')}</p>`:''}`:
    `<p>Įvesk esamus šios VM slaptažodžius. Microsoft paskyros duomenų nereikia.</p><form id="lab-form"><label>Fusion VM slaptažodis<input id="vm-secret" type="password" autocomplete="off" required maxlength="1024"></label><label>AegisLab slaptažodis<input id="lab-secret" type="password" autocomplete="off" required maxlength="1024"></label><button class="primary" type="submit">Paleisti ir prisijungti ↗</button><small>Slaptažodžiai laikomi tik atvertos sesijos atmintyje.</small></form>`}
    ${lab?.connected?`<div class="lab-actions">${['cycle','scan','transfer'].map(task).join('')}</div>${!S.catalog?'<small>Failų perdavimui pirmiausia pasirink kolekciją.</small>':''}${recovery.length?`<div class="stack"><div class="eyebrow">LAUKIANTIS DARBAS</div>${recovery.map(task).join('')}</div>`:''}<details><summary>Įrankiai ir repeticija</summary><div class="lab-actions">${['lab_prepare','lab_start'].map(task).join('')}</div></details>`:''}
    <div class="stack">${button('Atverti Windows darbalaukį ↗','open-vm')}${lab?.connected?task('status'):''}</div><small>Windows darbalaukyje kol kas prisijunk Fusion lange. Valdymo ryšys jo automatiškai neatrakina.</small>
    ${lab?`<details><summary>Veiksmų istorija</summary><pre>${esc(lab.history||'Dar nėra įrašų.')}</pre></details><button class="quiet" data-action="lab-close" ${lab.busy?'disabled':''}>Uždaryti sesiją ir pamiršti slaptažodžius</button>`:''}`;
}
async function chooseCollection(){const path=await pick('collection');if(path)await run('collection_load',{path},value=>{S.catalog=value;S.selected.clear();navigate('files');toast('Katalogas įkeltas. Originalai tik skaitomi.');});}
async function action(name){
  if(name==='lab'){openLab();return;}if(name==='close-drawer'){closeLabDrawer();return;}
  if(name.startsWith('go-')){navigate(name.slice(3));return;}
  if(name==='choose-collection'){await chooseCollection();return;}
  if(name==='demo'){await run('demo',{},value=>{S.catalog=value;S.selected.clear();navigate('files');toast('Atverti trys mokomieji tekstai.');});return;}
  if(name==='reload-collection'){await run('collection_load',{path:S.catalog.root},value=>{S.catalog=value;S.selected.clear();render();toast('Katalogas atnaujintas.');});return;}
  if(name==='run-plan'){
    const title=$('#plan-title')?.value||'Bandymas';
    await run('run_plan',{selected:[...S.selected],title},value=>{S.results=value.results;if(S.meta)S.meta.research=value.research;toast('Bandymo planas išsaugotas. Bandymą pradėsi skiltyje „Laboratorija“.');});return;
  }
  if(name==='check-files'||name==='save-plan'){
    const title=$('#plan-title')?.value||'Mano pasirinkimas';
    await run(name==='check-files'?'catalog_check':'plan',{selected:[...S.selected],title},value=>{S.results=value.results;toast(name==='save-plan'?'Pasirinkimo planas išsaugotas. Failai nepaleisti.':value.report.all_verified?'Visos pasirinktų failų maišos sutampa.':'Rastas failų neatitikimas.');});return;
  }
  if(name==='export'){if(!S.resultKey){toast('Pasirink rezultatą.');return;}const key=S.resultKey;await run('export_preview',{key},value=>{if(S.resultKey!==key)return;S.exportPreview={...value,key};renderResultDetail();});return;}
  if(name==='export-cancel'){S.exportPreview=null;renderResultDetail();return;}
  if(name==='toggle-controls'){S.labControls=!S.labControls;render();return;}
  if(name==='toggle-model'){S.labModel=!S.labModel;S.modelChoice=null;render();return;}
  if(name==='model-key'){const value=await native('model_key_enter');keychainState(value);
    // A new key replaces the one the open session may already hold.
    if(S.modelKey&&S.meta.research?.connected)await run('model_key',{},research=>{S.meta.research=research;},'model_key_load');render();return;}
  if(name==='model-forget'){keychainState(await native('model_key_delete'));toast('API raktas pašalintas iš Keychain. Atverta sesija jį pamirš užsidarydama.');render();return;}
  if(name==='model-check'){if(await modelKeyReady())await run('research_action',{action:'model_check'},value=>{S.meta.research=value;render();});return;}
  if(name==='toggle-log'){S.labLog=!S.labLog;render();return;}
  if(name==='export-confirm'){const p=S.exportPreview;if(!p||p.key!==S.resultKey||p.blocked)return;await run('export',{key:p.key},v=>{S.exportPreview=null;S.exported={key:p.key,path:v.path};renderResultDetail();toast('Ataskaita eksportuota: '+v.path.split('/').pop());});return;}
  if(name==='open-exports'){await run('open_exports');return;}
  if(name==='open-result'){await run('open_result',{key:S.resultKey});return;}
  if(name==='open-results'){await run('open_results');return;}
  if(name==='open-vm'){await run('open_vm');return;}
  if(name==='mount'){await run('mount',{},()=>toast('VM saugykla prijungta.'));await refresh();return;}
  if(name==='open-research'){await run('open_research');return;}
  if(name==='keychain-connect'){await run('research_connect',{},value=>{S.meta.research=value;render();},'keychain_connect');return;}
  if(name==='keychain-forget'){
    // On a partial failure the native host answers with an error; the state is read again either way.
    try{keychainState(await native('keychain_delete'));toast('Išsaugoti slaptažodžiai pašalinti iš Keychain.');}
    catch(error){await keychainStatus();toast(error.message,true);}
    render();return;}
  if(name==='research-close'){await run('research_close',{},value=>{S.meta.research=value;render();if(S.drawer)renderLab();toast('Laboratorijos sesija uždaryta.');});return;}
  if(name==='lab-close'){await run('lab_close',{},()=>{S.lab=null;renderLab();toast('Sesija uždaryta.');});}
}
// The key goes from the Keychain straight to the backend, once per session and only when it is needed.
async function modelKeyReady(){
  if(S.meta.research?.model?.key_loaded)return true;
  return !!(await run('model_key',{},value=>{S.meta.research=value;},'model_key_load'))?.model?.key_loaded;
}
async function startRehearsal(step,source){
  const model=S.meta.research?.rehearsal?.model;
  if(step==='model_control'&&realModel(model)&&!await modelKeyReady())return;
  await run('research_action',{action:source==='api'?'rehearsal_api':'rehearsal',step},value=>{S.meta.research=value;render();});
}
async function startSelected(step,source){
  const sel=S.meta.research?.selected||{};
  const api=source==='api'||(step!=='plan'&&realModel(sel.model));
  if(api&&['plan','generation','rules'].includes(step)&&!await modelKeyReady())return;
  const selection=step==='plan'?$('#trial-plan')?.value:undefined;
  await run('research_action',{action:source==='api'?'selected_api':'selected',step,selection},value=>{S.meta.research=value;render();});
}
document.addEventListener('click',async event=>{
  const b=event.target.closest('button');
  try{
    if(b&&!b.disabled){
      if(b.dataset.page){navigate(b.dataset.page);return;}
      if(b.dataset.action){await action(b.dataset.action);return;}
      if(b.dataset.resultView){
        S.resultView=b.dataset.resultView;renderResultDetail();
        $('#result-detail .result-view.active')?.focus();return;
      }
      if(b.dataset.resultFilter!=null){S.resultFilter=b.dataset.resultFilter;render();return;}
      if(b.dataset.fileFilter!=null){S.fileFilter=b.dataset.fileFilter;render();return;}
      if(b.dataset.guideOpen!=null){S.guide=Number(b.dataset.guideOpen);navigate('guide');return;}
      if(b.dataset.guide!=null){S.guide=Number(b.dataset.guide);render();const g=$('.guide-content');if(g)g.scrollTop=0;return;}
      if(b.dataset.settingsTab){S.settingsTab=b.dataset.settingsTab;render();return;}
      if(b.dataset.pickSetting){const path=await pick(b.dataset.pickSetting);if(path)$('#'+b.dataset.target).value=path;return;}
      if(b.dataset.researchStep){await run('research_action',{action:'step',step:b.dataset.researchStep},value=>{S.meta.research=value;render();});return;}
      if(b.dataset.rehearsalStep){await startRehearsal(b.dataset.rehearsalStep,b.dataset.source);return;}
      if(b.dataset.selectedStep){await startSelected(b.dataset.selectedStep,b.dataset.source);return;}
      if(b.dataset.review){await run('research_action',{action:b.dataset.review,sha256:b.dataset.sha},value=>{S.meta.research=value;render();});return;}
      if(b.dataset.researchAnswer){await run('research_action',{action:b.dataset.researchAnswer},value=>{S.meta.research=value;render();});return;}
      if(b.dataset.labAction){let path=null;if(b.dataset.labAction==='transfer'){path=await pick('plan');if(!path)return;}await run('lab_action',{action:b.dataset.labAction,path},value=>{S.lab=value;renderLab();});return;}
    }
    const result=event.target.closest('[data-result]');if(result){await loadResult(result.dataset.result);return;}
    const file=event.target.closest('[data-file]');if(file&&!event.target.matches('input')){const id=file.dataset.file;S.selected.has(id)?S.selected.delete(id):S.selected.add(id);updateSelection();}
  }catch(error){toast(error.message,true);}
});
function updateSelection(){
  if($('#file-rows'))$('#file-rows').innerHTML=fileRows();
  if($('#selection-count'))$('#selection-count').textContent='Pasirinkta '+S.selected.size;
  const visible=visibleFiles(),all=$('#all-files');
  if(all){all.checked=visible.length>0&&visible.every(row=>S.selected.has(row.object_id));all.indeterminate=visible.some(row=>S.selected.has(row.object_id))&&!all.checked;}
  document.querySelectorAll('[data-action="check-files"],[data-action="save-plan"],[data-action="run-plan"]').forEach(button=>button.disabled=S.busy||S.selected.size===0);
}
document.addEventListener('change',event=>{
  const target=event.target;
  if(target.dataset.fileCheck){target.checked?S.selected.add(target.dataset.fileCheck):S.selected.delete(target.dataset.fileCheck);updateSelection();}
  if(target.id==='all-files'){visibleFiles().forEach(row=>target.checked?S.selected.add(row.object_id):S.selected.delete(row.object_id));updateSelection();}
  if(target.id==='model-choice')S.modelChoice=target.value;
  if(target.id==='reduce-motion'){S.reduced=target.checked;document.body.classList.toggle('reduced',S.reduced);}
});
document.addEventListener('input',event=>{
  if(['file-search','result-search'].includes(event.target.id)){
    S.query=event.target.value;
    if(S.page==='files')updateSelection();
    else{$('#result-rows').innerHTML=resultRows();$('#result-count').textContent=filteredResults().length;}
  }
});
document.addEventListener('keydown',event=>{if(event.key==='Escape')closeLabDrawer();if(event.key==='Enter'&&event.target.matches('tr[data-result]'))loadResult(event.target.dataset.result);});
document.addEventListener('submit',async event=>{
  event.preventDefault();const form=event.target;
  if(form.id==='lab-form'){
    const vm_credential=$('#vm-secret').value,lab_credential=$('#lab-secret').value;
    $('#vm-secret').value='';$('#lab-secret').value='';
    await run('lab_connect',{vm_credential,lab_credential},value=>{S.lab=value;renderLab();});
  }
  if(form.id==='research-form'){
    let vm_credential=$('#research-vm').value,lab_credential=$('#research-lab').value;const remember=$('#research-remember')?.checked;
    $('#research-vm').value='';$('#research-lab').value='';
    // Saved only after the laboratory accepted them, so wrong passwords are never kept.
    await run('research_connect',{vm_credential,lab_credential},async value=>{S.meta.research=value;
      if(remember){try{keychainState(await native('keychain_save',{vm_credential,lab_credential}));toast('Slaptažodžiai išsaugoti macOS Keychain.');}catch(error){toast(error.message,true);}}
      render();});
    vm_credential=lab_credential='';
  }
  if(form.id==='model-form'){
    const args={model:$('#model-choice').value,limit_usd:Number($('#model-limit').value)};document.activeElement?.blur();
    await run('model_access',args,value=>{S.meta.research=value;S.modelChoice=null;render();toast('Modelis ir išlaidų riba išsaugoti.');});
  }
  if(form.id==='settings-form')await run('settings',{vm_bundle:$('#vm_bundle').value,disk_image:$('#disk_image').value},()=>toast('Programos keliai išsaugoti.'));
  if(form.id==='local-form')await run('local_control',{selected:[...form.querySelectorAll('input:checked')].map(v=>v.value)},value=>{S.results=value.results;$('#local-output').textContent='Kontrolė baigta. '+value.report.files.length+' failų atsakymai išsaugoti; darbo kopijos išvalytos.';toast('Vietinė kontrolė baigta.');});
});
$('#refresh').addEventListener('click',()=>refresh());$('#shade').addEventListener('click',closeLabDrawer);
window.aegisQuit=async()=>{if(S.busy||S.lab?.busy){toast('Palauk, kol baigsis ir bus išsaugotas vykdomas veiksmas.');return;}const value=await run('close');if(value?.closed)window.webkit.messageHandlers.aegis.postMessage({native:'quit'});};
refresh();setInterval(()=>{if(!document.hidden&&!S.drawer)refresh(false);},20000);
