package web

// Operating system updates in the admin UI: card in Settings → Updates and
// the dashboard banner. Plain strings spliced into spaHTML (no template
// literals: Go raw string). All plans refer to the box's clock, so its times
// are shown as sent, not converted to the browser's time zone.

const osuCSS = `
.osu-days{margin:.7rem 0 .9rem;display:flex;flex-wrap:wrap;gap:.3rem .9rem;align-items:center}
.osu-days label{display:inline-flex;flex-direction:row;gap:.35rem;align-items:center;margin:0;font-size:.9rem}
.osu-days input{width:auto;margin:0}
.osu-list{max-height:18em;overflow:auto;margin-top:.4rem}
.osu-list td,.osu-list th{font-size:.84rem;padding:.25rem .6rem .25rem 0;text-align:left;overflow-wrap:anywhere}
#osu-body details summary{cursor:pointer;color:var(--muted);margin-top:.5rem}
#osu-body h4{margin:1.1rem 0 .4rem}
#osu-body pre{white-space:pre-wrap;font-size:.8rem;max-height:16em;overflow:auto}
`

const osuJS = `
// --- Operating system updates --------------------------------------------------
Object.assign(I18N.de,{"osuTitle":"Betriebssystem","osuHint":"Aktualisiert die Pakete des Systems unter MPVPN (Kernel, OpenSSL, SSH …) aus den Paketquellen der Distribution – sofort oder zu einem geplanten Zeitpunkt. Ein Wechsel auf eine neue Hauptversion der Distribution passiert nie automatisch.","osuSys":"System","osuEnd":"Sicherheitsupdates bis","osuEnded":"Dieses System bekommt seit {d} keine Sicherheitsupdates mehr. „Keine Updates“ heißt hier nicht „sicher“ – bitte die Distribution auf eine neue Version heben.","osuBuilt":"Image gebaut am","osuStale":"Das MPVPN-Image ist vom {d}. Neue Images erscheinen mindestens wöchentlich, diesem fehlen also Sicherheitsupdates (Kernel, OpenSSL …). Bitte das neue Image einspielen und die Box neu starten.","osuWait":"Verfügbare Updates","osuNone":"keine","osuNever":"noch nicht geprüft","osuSec":"{n} Sicherheit","osuChecked":"Zuletzt geprüft","osuLast":"Letzte Installation","osuLastN":"{n} Pakete","osuRebooted":"mit Neustart","osuFailed":"fehlgeschlagen","osuNext":"Nächster Lauf","osuClock":"Uhr der Box","osuPkgs":"Pakete anzeigen","osuPkg":"Paket","osuOld":"Installiert","osuNew":"Neu","osuNewDep":"neu dazu","osuLog":"Ausgabe","osuBusy":{"checking":"Suche nach Updates …","installing":"Updates werden eingespielt – die Box nicht ausschalten …","rebooting":"Die Box startet neu …"},"osuRb":"Neustart nötig","osuRbWhy":{"system":"von der Distribution verlangt","kernel":"neuer Kernel installiert:","modules":"Module des laufenden Kernels sind ersetzt:","libs":"alte Bibliotheken noch in Benutzung von:"},"osuCheck":"Jetzt prüfen","osuApply":"Jetzt einspielen","osuApply2":"Wirklich einspielen? Klicke erneut.","osuReboot":"Box neu starten","osuReboot2":"Alle Verbindungen brechen kurz ab. Klicke erneut.","osuPlanT":"Zeitplan","osuMode":"Verhalten","osuModes":{"off":"Aus – nicht von selbst prüfen","notify":"Nur melden (täglich prüfen)","auto":"Zum Zeitplan automatisch einspielen"},"osuRhythm":"Rhythmus","osuDaily":"täglich","osuWeekly":"an Wochentagen","osuMonthly":"an Monatstagen","osuMDays":"Monatstage (1–28, mit Komma)","osuTime":"Uhrzeit","osuScope":"Umfang","osuAll":"alle Updates","osuSecOnly":"nur Sicherheitsupdates","osuRbA":"Neustart danach","osuRbNever":"nie automatisch","osuRbNeed":"wenn nötig, sofort","osuSave":"Zeitplan speichern","osuOnceT":"Einmalig planen","osuOnce":"Datum und Uhrzeit (Uhr der Box)","osuOnceSet":"Planen","osuOnceDel":"Planung löschen","osuOnceIs":"Einmalig geplant für","osuPlanned":"geplant","osuApk":"Alpine kennzeichnet Sicherheitsupdates nicht; es werden immer alle Updates der installierten Version eingespielt.","osuNotes":{"image":"Das System ist Teil des MPVPN-Images und wird mit ihm erneuert (Karte „Updates“ oben).","openwrt":"OpenWrt wird über die Firmware aktualisiert (sysupgrade). Einzelne Pakete hochzuziehen kann das Gerät unbrauchbar machen, deshalb zeigt MPVPN hier nur an.","diskless":"Das System läuft aus dem Arbeitsspeicher; eingespielte Pakete wären nach dem Neustart weg. Bitte das Boot-Medium erneuern.","ostree":"Dieses System wird als Ganzes aktualisiert – bitte sein eigenes Update-Werkzeug benutzen.","unknown":"Für dieses System kennt MPVPN keinen Paketmanager.","unattended":"Zusätzlich ist hier „unattended-upgrades“ aktiv; die Distribution spielt also auch selbst Updates ein."},"osuBlock":{"vault":"Kein automatischer Neustart möglich: Das Vault-Passwort steht nicht in vault.env, die Box bliebe nach dem Neustart gesperrt."},"osuBan":"{n} Updates für das Betriebssystem","osuGo":"Ansehen"});
Object.assign(I18N.en,{"osuTitle":"Operating system","osuHint":"Updates the packages of the system below MPVPN (kernel, OpenSSL, SSH …) from the distribution's repositories – now or at a planned time. It never switches to a new major release of the distribution by itself.","osuSys":"System","osuEnd":"Security updates until","osuEnded":"This system has had no security updates since {d}. \"No updates\" does not mean \"secure\" here – please upgrade the distribution.","osuBuilt":"Image built on","osuStale":"The MPVPN image dates from {d}. New images appear at least weekly, so this one lacks security updates (kernel, OpenSSL …). Please install the new image and reboot the box.","osuWait":"Available updates","osuNone":"none","osuNever":"not checked yet","osuSec":"{n} security","osuChecked":"Last check","osuLast":"Last install","osuLastN":"{n} packages","osuRebooted":"with reboot","osuFailed":"failed","osuNext":"Next run","osuClock":"Clock of the box","osuPkgs":"Show packages","osuPkg":"Package","osuOld":"Installed","osuNew":"New","osuNewDep":"added","osuLog":"Output","osuBusy":{"checking":"Looking for updates …","installing":"Installing updates – do not switch the box off …","rebooting":"The box is rebooting …"},"osuRb":"Reboot needed","osuRbWhy":{"system":"requested by the distribution","kernel":"new kernel installed:","modules":"modules of the running kernel were replaced:","libs":"old libraries still in use by:"},"osuCheck":"Check now","osuApply":"Install now","osuApply2":"Really install? Click again.","osuReboot":"Reboot the box","osuReboot2":"All connections drop for a moment. Click again.","osuPlanT":"Schedule","osuMode":"Behaviour","osuModes":{"off":"Off – never check on its own","notify":"Notify only (daily check)","auto":"Install automatically as scheduled"},"osuRhythm":"Rhythm","osuDaily":"daily","osuWeekly":"on weekdays","osuMonthly":"on days of the month","osuMDays":"Days of the month (1–28, comma)","osuTime":"Time","osuScope":"Scope","osuAll":"all updates","osuSecOnly":"security updates only","osuRbA":"Reboot afterwards","osuRbNever":"never automatically","osuRbNeed":"when needed, at once","osuSave":"Save schedule","osuOnceT":"Plan once","osuOnce":"Date and time (clock of the box)","osuOnceSet":"Plan","osuOnceDel":"Remove plan","osuOnceIs":"Planned once for","osuPlanned":"planned","osuApk":"Alpine does not mark security updates; all updates of the installed release are always installed.","osuNotes":{"image":"The system is part of the MPVPN image and is renewed with it (card “Updates” above).","openwrt":"OpenWrt is updated through its firmware (sysupgrade). Upgrading single packages can break the device, so MPVPN only shows them.","diskless":"The system runs from RAM; installed packages would be gone after a reboot. Please renew the boot medium.","ostree":"This system is updated as a whole – please use its own update tool.","unknown":"MPVPN knows no package manager for this system.","unattended":"“unattended-upgrades” is active here as well, so the distribution also installs updates by itself."},"osuBlock":{"vault":"No automatic reboot possible: the vault password is not in vault.env, the box would stay locked after the reboot."},"osuBan":"{n} operating system updates","osuGo":"Show"});
const OSU_DAYS=['mon','tue','wed','thu','fri','sat','sun'];
let osuPoll=0,osuArm='';
function osuTime(s){s=String(s||'');const d=s.slice(0,10),h=s.slice(11,16);return lang()==='de'?d.split('-').reverse().join('.')+' '+h:d+' '+h}
function osuDayName(i){return new Date(Date.UTC(2024,0,1+i)).toLocaleDateString(lang(),{weekday:'short',timeZone:'UTC'})}
function osuBanner(o){
  let h='<div class="upd-banner" id="osu-banner">';
  if(o.busy)h+='<strong>'+esc(o.name)+':</strong> '+esc(t('osuBusy')[o.busy]||o.busy)+' ';
  else if(o.waiting)h+='<strong>'+esc(t('osuBan').replace('{n}',num(o.waiting)))+'</strong> '+(o.security?'<span class="badge bad">'+esc(t('osuSec').replace('{n}',num(o.security)))+'</span> ':'');
  if(o.reboot&&!o.busy)h+='<span class="badge warn">'+t('osuRb')+'</span> ';
  h+='<button type="button" class="btn-sm" id="osu-go" onclick="updGoto(\'osu-card\')">'+t('osuGo')+'</button>';
  if(o.support_end)h+='<div class="err small">'+esc(t('osuEnded').replace('{d}',osuTime(o.support_end).trim()))+'</div>';
  if(o.stale_since)h+='<div class="err small">'+esc(t('osuStale').replace('{d}',osuTime(o.stale_since).trim()))+'</div>';
  if(o.error&&!o.busy)h+='<div class="err small">'+t('osuLast')+' '+t('osuFailed')+': '+esc(trErr(o.error))+'</div>';
  return h+'</div>'}
function osuSel(id,opts,v){return '<select id="'+id+'">'+opts.map(o=>'<option value="'+o[0]+'"'+(o[0]===v?' selected':'')+'>'+esc(o[1])+'</option>').join('')+'</select>'}
async function renderOSUpdate(){
  const el=document.getElementById('osu-body');if(!el)return;
  const s=await api('/api/osupdate');if(!s||!s.os){el.textContent=(s&&s.error)||'–';return}
  const r=s.result||{},ps=r.packages||[],sec=ps.filter(p=>p.security).length,o=s.os,row=(a,b)=>'<tr><th>'+a+'</th><td>'+b+'</td></tr>';
  const image=o.kind==='image',manual=o.kind==='manual',can=!manual&&!image;
  let h='';
  if(!s.supported&&!image)h+='<p class="err" id="osu-eol">'+esc(t('osuEnded').replace('{d}',osuTime(o.support_end).trim()))+'</p>';
  if(s.stale)h+='<p class="err" id="osu-stale">'+esc(t('osuStale').replace('{d}',osuTime(o.built).trim()))+'</p>';
  h+='<table class="kv">'+row(t('osuSys'),esc(o.name)+(o.manager?' <span class="muted">('+esc(o.manager)+')</span>':''));
  if(o.support_end&&s.supported&&!image)h+=row(t('osuEnd'),esc(osuTime(o.support_end)));
  if(o.built)h+=row(t('osuBuilt'),esc(osuTime(o.built)));
  if(!image){
    h+=row(t('osuWait'),r.checked_at?(ps.length?'<span class="badge warn">'+ps.length+'</span>'+(sec?' <span class="badge bad">'+esc(t('osuSec').replace('{n}',sec))+'</span>':''):'<span class="badge ok">'+t('osuNone')+'</span>'):t('osuNever'));
    if(r.checked_at)h+=row(t('osuChecked'),esc(osuTime(r.checked_at)));}
  if(s.last)h+=row(t('osuLast'),esc(osuTime(s.last.at))+' – '+(s.last.error?'<span class="badge bad">'+t('osuFailed')+'</span>':esc(t('osuLastN').replace('{n}',num(s.last.count)))+(s.last.rebooted?', '+t('osuRebooted'):'')));
  if(s.planned)h+=row(t('osuOnceIs'),'<strong>'+esc(osuTime(s.planned))+'</strong>');
  if(s.next)h+=row(t('osuNext'),'<strong id="osu-next">'+esc(osuTime(s.next))+'</strong>');
  h+=row(t('osuClock'),esc(osuTime(s.now))+' <span class="muted">('+esc(s.zone)+')</span>')+'</table>';
  if(o.note)h+='<p class="hint" id="osu-note">'+esc(t('osuNotes')[o.note]||o.note)+'</p>';
  if(s.notice)h+='<p class="err">'+esc(trErr(s.notice))+'</p>';
  if(r.busy)h+='<p id="osu-busy"><strong>'+esc(t('osuBusy')[r.busy]||r.busy)+'</strong></p>';
  if(r.error)h+='<p class="err">'+esc(trErr(r.error))+'</p>';
  if((r.reboot||[]).length&&!r.busy){h+='<p id="osu-reboot"><span class="badge warn">'+t('osuRb')+'</span></p><ul class="small">';
    for(const x of r.reboot)h+='<li>'+esc((t('osuRbWhy')[x.code]||x.code)+' '+(x.detail||''))+'</li>';h+='</ul>'}
  if(ps.length){h+='<details id="osu-pkgs"><summary>'+t('osuPkgs')+' ('+ps.length+')</summary><div class="osu-list"><table><thead><tr><th>'+t('osuPkg')+'</th><th>'+t('osuOld')+'</th><th>'+t('osuNew')+'</th></tr></thead><tbody>';
    for(const p of ps)h+='<tr><td>'+esc(p.name)+(p.security?' <span class="badge bad">'+esc(t('osuSec').replace('{n}','').trim())+'</span>':'')+'</td><td>'+(p.old?esc(p.old):'<span class="muted">'+t('osuNewDep')+'</span>')+'</td><td>'+esc(p.new||'')+'</td></tr>';
    h+='</tbody></table></div></details>'}
  if((r.log||[]).length)h+='<details id="osu-log"'+(r.busy==='installing'?' open':'')+'><summary>'+t('osuLog')+'</summary><pre class="conf">'+esc(r.log.join('\n'))+'</pre></details>';
  if(!image){
    const dis=r.busy?' disabled':'';
    h+='<div class="form-actions start"><button type="button" class="btn-sm btn-ghost" id="osu-check"'+dis+' onclick="osuDo(this,\'check\')">'+t('osuCheck')+'</button>';
    if(can&&ps.length)h+=' <button type="button" class="btn-sm" id="osu-apply"'+dis+' onclick="osuDo(this,\'apply\',t(\'osuApply2\'))">'+t('osuApply')+'</button>';
    if((r.reboot||[]).length)h+=' <button type="button" class="btn-sm btn-red" id="osu-rb"'+dis+' onclick="osuDo(this,\'reboot\',t(\'osuReboot2\'))">'+t('osuReboot')+'</button>';
    h+=' <span id="osu-msg" role="status"></span></div>'}
  if(image){el.className='';el.innerHTML=h;return}
  // schedule: kept as it is while the user edits it
  const days=String(s.days||'sun').split(/[ ,]+/),rh=s.days==='daily'?'daily':(/^[0-9]/.test(s.days)?'monthly':'weekly');
  let f='<h4>'+t('osuPlanT')+'</h4><div class="form-grid dh-grid"><label><span>'+t('osuMode')+'</span>'+osuSel('osu-mode',(can?['off','notify','auto']:['off','notify']).map(k=>[k,t('osuModes')[k]]),s.mode)+'</label>';
  if(can){
    f+='<label><span>'+t('osuRhythm')+'</span>'+osuSel('osu-rh',[['daily',t('osuDaily')],['weekly',t('osuWeekly')],['monthly',t('osuMonthly')]],rh)+'</label>';
    f+='<label><span>'+t('osuTime')+'</span><input type="time" id="osu-time" value="'+esc(s.time)+'"></label>';
    if(o.security_info)f+='<label><span>'+t('osuScope')+'</span>'+osuSel('osu-scope',[['all',t('osuAll')],['security',t('osuSecOnly')]],s.security?'security':'all')+'</label>';
    f+='<label><span>'+t('osuRbA')+'</span>'+osuSel('osu-rba',[['never',t('osuRbNever')],['if-needed',t('osuRbNeed')]],s.reboot_auto?'if-needed':'never')+'</label>';
    f+='<label id="osu-mdw"><span>'+t('osuMDays')+'</span><input id="osu-md" inputmode="numeric" value="'+esc(rh==='monthly'?s.days:'1')+'"></label></div>';
    f+='<div class="osu-days" id="osu-wd">';
    OSU_DAYS.forEach((d,i)=>{f+='<label><input type="checkbox" value="'+d+'"'+((rh==='weekly'?days.includes(d):d==='sun')?' checked':'')+'>'+esc(osuDayName(i))+'</label>'});
  }
  f+='</div>';
  if(can&&!o.security_info)f+='<p class="hint">'+t('osuApk')+'</p>';
  if(s.reboot_block&&can)f+='<p class="hint" id="osu-block">'+esc(t('osuBlock')[s.reboot_block]||s.reboot_block)+'</p>';
  f+='<div class="form-actions start"><button type="button" class="btn-sm" id="osu-save" onclick="osuSave()">'+t('osuSave')+'</button> <span id="osu-smsg" role="status"></span></div>';
  if(can){f+='<h4>'+t('osuOnceT')+'</h4><div class="form-grid dh-grid"><label><span>'+t('osuOnce')+'</span><input type="datetime-local" id="osu-once" min="'+esc(s.now)+'" value="'+esc(String(s.planned||'').slice(0,16))+'"></label></div>';
    f+='<div class="form-actions start"><button type="button" class="btn-sm" id="osu-once-set" onclick="osuPlan(false)">'+t('osuOnceSet')+'</button>'+(s.planned?' <button type="button" class="btn-sm btn-ghost" id="osu-once-del" onclick="osuPlan(true)">'+t('osuOnceDel')+'</button>':'')+' <span id="osu-omsg" role="status"></span></div>'}
  const open=id=>{const d=document.getElementById(id);return d&&d.open},keep=['osu-pkgs','osu-log'].filter(open);
  let st=document.getElementById('osu-state'),fo=document.getElementById('osu-form');
  if(!st){el.className='';el.innerHTML='<div id="osu-state"></div><div id="osu-form"></div>';st=document.getElementById('osu-state');fo=document.getElementById('osu-form')}
  if(!osuArm){st.innerHTML=h;for(const id of keep){const d=document.getElementById(id);if(d)d.open=true}}
  if(!fo.dataset.dirty){fo.innerHTML=f;fo.oninput=()=>{fo.dataset.dirty='1';osuRhythm()};osuRhythm()}
  clearTimeout(osuPoll);if(r.busy)osuPoll=setTimeout(renderOSUpdate,2000)}
function osuRhythm(){const rh=document.getElementById('osu-rh');if(!rh)return;
  document.getElementById('osu-wd').hidden=rh.value!=='weekly';document.getElementById('osu-wd').style.display=rh.value!=='weekly'?'none':'';
  document.getElementById('osu-mdw').style.display=rh.value!=='monthly'?'none':''}
function osuFresh(){const f=document.getElementById('osu-form');if(f)delete f.dataset.dirty;return renderOSUpdate()}
async function osuDo(btn,what,confirm){
  if(confirm&&osuArm!==what){osuArm=what;const old=btn.textContent;btn.textContent=confirm;setTimeout(()=>{if(osuArm===what)osuArm='';if(btn.isConnected)btn.textContent=old},6000);return}
  osuArm='';btn.disabled=true;
  const r=await send('POST','/api/osupdate/'+what);
  if(!r.ok){btn.disabled=false;msg('osu-msg',r.error);return}
  renderOSUpdate()}
async function osuSave(){
  const v=id=>{const e=document.getElementById(id);return e?e.value:''},b={os_update:v('osu-mode')};
  if(document.getElementById('osu-rh')){
    const rh=v('osu-rh');
    b.os_update_days=rh==='daily'?'daily':(rh==='monthly'?v('osu-md').trim():[...document.querySelectorAll('#osu-wd input:checked')].map(x=>x.value).join(','));
    b.os_update_time=v('osu-time');
    if(!b.os_update_days||(rh==='monthly'&&!/^[0-9]/.test(b.os_update_days))){msg('osu-smsg','os_update_days: ');return}
    if(!b.os_update_time){msg('osu-smsg','os_update_time: ');return}
    if(document.getElementById('osu-scope'))b.os_update_scope=v('osu-scope');
    if(document.getElementById('osu-rba'))b.os_update_reboot=v('osu-rba')}
  const r=await send('PUT','/api/settings',b);
  if(!r.ok){msg('osu-smsg',r.error);return}
  await osuFresh();msg('osu-smsg',t('saved'),true);setTimeout(renderOSUpdate,800)}
async function osuPlan(del){
  const at=del?'':document.getElementById('osu-once').value;
  if(!del&&!at){msg('osu-omsg','planned time: YYYY-MM-DD HH:MM');return}
  const r=await send('POST','/api/osupdate/plan',{at:at});
  if(!r.ok){msg('osu-omsg',r.error);return}
  await osuFresh();if(!del)msg('osu-omsg',t('osuPlanned'),true)}
`
