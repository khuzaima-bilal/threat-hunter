/* ======================= CORE UTILITIES ======================= */
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const REDUCED=window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches;
const mem={};
const store={
 get(k,d){ if(k in mem) return mem[k]; try{const v=localStorage.getItem(k); if(v!=null){mem[k]=JSON.parse(v);return mem[k]}}catch(e){} return d; },
 set(k,v){ mem[k]=v; try{localStorage.setItem(k,JSON.stringify(v))}catch(e){} },
 del(k){ delete mem[k]; try{localStorage.removeItem(k)}catch(e){} }
};
const ICON={
 shield:'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
 grid:'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
 check:'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM8.5 12l2.5 2.5 4.5-5',
 pulse:'M3 12h4l2-6 4 12 2-6h6',
 layers:'M12 3l9 5-9 5-9-5zM3 13l9 5 9-5',
 download:'M12 4v11M7 11l5 5 5-5M5 20h14',
 lock:'M6 11h12v9H6zM8 11V8a4 4 0 018 0v3',
 bolt:'M13 2L4 14h7l-1 8 9-12h-7z',
 search:'M11 4a7 7 0 100 14 7 7 0 000-14zM20 20l-4-4',
 link:'M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1',
 term:'M4 5h16v14H4zM7 10l3 2-3 2M12 15h5'
};
const ico=(n,cls='ico')=>`<svg class="${cls}" viewBox="0 0 24 24" aria-hidden="true"><path d="${ICON[n]}"/></svg>`;
function toast(msg,kind=''){const t=document.createElement('div');t.className='toast '+kind;t.textContent=msg;$('#toasts').appendChild(t);setTimeout(()=>{t.style.transition='opacity .4s';t.style.opacity='0';setTimeout(()=>t.remove(),450)},3800)}
async function copyText(text,btn){try{await navigator.clipboard.writeText(text);toast('Copied to clipboard','g')}catch(e){const ta=$('textarea.sel-copy');if(ta){ta.select()}toast('Select the text and copy it with Ctrl+C','w')}}

/* ======================= CRYPTO ======================= */
const te=new TextEncoder();
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const unhex=h=>new Uint8Array(h.match(/../g).map(x=>parseInt(x,16)));
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const ITER=210000;
async function pbkdf2(pw,salt,iter){const k=await crypto.subtle.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:iter},k,256))}
const sha=async s=>hex(await crypto.subtle.digest('SHA-256',te.encode(s)));
function ct(a,b){if(a.length!==b.length)return false;let r=0;for(let i=0;i<a.length;i++)r|=a.charCodeAt(i)^b.charCodeAt(i);return r===0}
const B32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(bytes){let bits='',out='';for(const b of bytes)bits+=b.toString(2).padStart(8,'0');for(let i=0;i<bits.length;i+=5)out+=B32[parseInt(bits.slice(i,i+5).padEnd(5,'0'),2)];return out}
function b32dec(s){let bits='';for(const c of s.replace(/=+$/,''))bits+=B32.indexOf(c).toString(2).padStart(5,'0');const out=[];for(let i=0;i+8<=bits.length;i+=8)out.push(parseInt(bits.slice(i,i+8),2));return new Uint8Array(out)}
async function hotp(secret,counter,digits=6){const key=await crypto.subtle.importKey('raw',secret,{name:'HMAC',hash:'SHA-1'},false,['sign']);const buf=new ArrayBuffer(8),dv=new DataView(buf);dv.setUint32(0,Math.floor(counter/4294967296));dv.setUint32(4,counter>>>0);const h=new Uint8Array(await crypto.subtle.sign('HMAC',key,buf));const o=h[19]&15;const n=((h[o]&0x7f)<<24)|(h[o+1]<<16)|(h[o+2]<<8)|h[o+3];return String(n%10**digits).padStart(digits,'0')}
const totpStep=(t=Date.now())=>Math.floor(t/30000);
const totpNow=(b32)=>hotp(b32dec(b32),totpStep());
async function totpVerify(b32,code,lastStep){const cur=totpStep();for(const d of [0,-1,1]){const st=cur+d;if(st<=lastStep)continue;if(ct(await hotp(b32dec(b32),st),code))return st}return -1}

/* password policy */
const COMMON=['password','123456','qwerty','letmein','admin','welcome','iloveyou','abc123','passw0rd','p@ssw0rd','12345678','threathunter','changeme','111111'];
function pwChecks(p,u=''){const l=p.toLowerCase();return{len:p.length>=12,up:/[A-Z]/.test(p),lo:/[a-z]/.test(p),di:/\d/.test(p),sy:/[^A-Za-z0-9]/.test(p),cm:p.length>0&&!COMMON.some(c=>l.includes(c))&&!(u.length>=3&&l.includes(u.toLowerCase()))}}
function pwScore(p,u=''){const c=pwChecks(p,u);let s=Object.values(c).filter(Boolean).length;if(p.length>=16)s++;if(/(.)\1{2,}/.test(p))s--;if(!p)return 0;return Math.max(1,Math.min(4,Math.round(s/1.75)))}

/* tamper-evident audit log: every entry stores the SHA-256 of the previous entry */
let auditQ=Promise.resolve();
function audit(ev,user,detail){auditQ=auditQ.then(async()=>{const log=store.get('th_audit',[]).slice();const prev=log.length?log[log.length-1].h:'GENESIS';const e={t:Date.now(),ev,u:user||'-',d:detail||'',p:prev};e.h=await sha([prev,e.t,e.ev,e.u,e.d].join('|'));log.push(e);while(log.length>150)log.shift();store.set('th_audit',log)}).catch(()=>{});return auditQ}
async function verifyChain(){const log=store.get('th_audit',[]);for(let i=0;i<log.length;i++){const e=log[i];const h=await sha([e.p,e.t,e.ev,e.u,e.d].join('|'));if(h!==e.h)return{ok:false,at:i};if(i>0&&e.p!==log[i-1].h)return{ok:false,at:i}}return{ok:true,n:log.length}}

/* ======================= DETECTION ENGINE ======================= */
const SEV=['CRITICAL','HIGH','MEDIUM','LOW'];
const SEVRANK={CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1};
const PTS={LOW:1,MEDIUM:3,HIGH:5,CRITICAL:10};
const TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];
const ISOLATE_AT=15,INVESTIGATE_AT=10,CHAIN_AT=3;
const DEFAULTS={
'events.csv':`10:02:15,win10-pc,sysmon,1,student,powershell.exe -enc VwBy...
10:03:00,ubuntu-srv,auditd,4738,root,usermod -aG sudo backup
10:04:10,win10-pc,sysmon,3,student,chrome.exe connect 142.250.0.1:443
10:05:30,win10-pc,system,7045,student,service WinUpdateSvc installed
10:06:10,win10-pc,security,4720,student,user support$ created
10:07:00,hr-laptop,sysmon,1,ali,excel.exe opened payroll.xlsx
10:08:45,win10-pc,security,1102,student,audit log cleared
10:09:30,ubuntu-srv,auditd,2,root,apt update
11:30:00,hr-laptop,security,4698,it-admin,task BackupJob created
12:15:20,hr-laptop,security,4698,ali,task Updater created
12:30:00,ubuntu-srv,auditd,2,root,cron.daily ran
13:00:00,win10-pc,sysmon,3,student,firefox.exe connect 93.184.216.34:443`,
'rules.txt':`# id|source|event_id|substring|severity|technique|tactic|description
100200|sysmon|1|-enc|HIGH|T1059.001|Execution|Encoded PowerShell command
100201|security|4720||HIGH|T1136.001|Persistence|New local user account created
100202|security|4698||MEDIUM|T1053.005|Persistence|Scheduled task created
100203|system|7045||HIGH|T1543.003|Persistence|New service installed
100205|security|1102||HIGH|T1070.001|Defense Evasion|Audit log cleared
100206|sysmon|10|mimikatz|CRITICAL|T1003.001|Credential Access|LSASS credential dumping
100207|security|4688|net user /domain|LOW|T1087.002|Discovery|Domain account discovery
100208|security|4688|psexec|HIGH|T1021.002|Lateral Movement|Remote service execution (PsExec)
100300|auditd|4738|usermod -aG|CRITICAL|T1098|Persistence|User added to privileged group`,
'whitelist.txt':`# user,rule_id
it-admin,100202`
};
const BAD_EVENTS=`10:02:15,win10-pc,sysmon,1,student,powershell.exe -enc VwBy
this,line,is,short
99:99:99,win10-pc,sysmon,1,student,bad time
10:03:00,ubuntu-srv,auditd,abc,root,usermod -aG sudo backup
10:04:10,win10-pc,sysmon,3,student,chrome.exe connect 1.1.1.1:443`;
const RECS={Execution:'Capture the process tree, decode the command line and kill the parent process.',Persistence:'Review the new service, task or account against change tickets. Remove it if unapproved.','Defense Evasion':'Treat the host as compromised. Preserve remaining logs and forward them off the host.','Credential Access':'Rotate credentials that touched this host and check for lateral logons.','Lateral Movement':'Block the source host at the firewall and review logons on the target.',Discovery:'Compare against normal admin activity for this user. Watch for follow-up actions.'};

function parseEvents(text){const events=[],errors=[];(text||'').split(/\r?\n/).forEach((raw,i)=>{const ln=i+1;if(!raw.trim())return;const p=raw.split(',');if(p.length<6){errors.push({line:ln,reason:'expected 6 fields, found '+p.length,raw});return}const m=/^(\d{2}):(\d{2}):(\d{2})$/.exec(p[0].trim());if(!m||+m[1]>23||+m[2]>59||+m[3]>59){errors.push({line:ln,reason:'invalid time "'+p[0].trim()+'"',raw});return}if(!/^\d+$/.test(p[3].trim())){errors.push({line:ln,reason:'non-numeric event_id "'+p[3].trim()+'"',raw});return}events.push({line:ln,time:p[0].trim(),host:p[1].trim(),src:p[2].trim().toLowerCase(),eid:+p[3],user:p[4].trim(),msg:p.slice(5).join(',').trim()})});return{events,errors}}
function parseRules(text){const rules=[],errors=[];(text||'').split(/\r?\n/).forEach((raw,i)=>{const s=raw.trim();if(!s||s[0]==='#')return;const p=raw.split('|');if(p.length<8||!/^\d+$/.test(p[0].trim())||!/^\d+$/.test(p[2].trim())||!SEVRANK[p[4].trim().toUpperCase()]){errors.push({line:i+1,reason:'malformed rule',raw});return}rules.push({id:+p[0],src:p[1].trim().toLowerCase(),eid:+p[2],sub:p[3].trim(),sev:p[4].trim().toUpperCase(),tech:p[5].trim(),tactic:p[6].trim(),desc:p.slice(7).join('|').trim()})});mergeSort(rules,(a,b)=>a.id-b.id);return{rules,errors}}
function parseWhitelist(text){const wl=[];(text||'').split(/\r?\n/).forEach(raw=>{const s=raw.trim();if(!s||s[0]==='#')return;const p=s.split(',');if(p.length===2&&/^\d+$/.test(p[1].trim()))wl.push({user:p[0].trim(),rule:+p[1]})});return wl}
/* hand-written merge sort (stable) */
function mergeSort(a,cmp){if(a.length<2)return a;const m=a.length>>1,l=mergeSort(a.slice(0,m),cmp),r=mergeSort(a.slice(m),cmp);let i=0,j=0,k=0;while(i<l.length&&j<r.length)a[k++]=cmp(l[i],r[j])<=0?l[i++]:r[j++];while(i<l.length)a[k++]=l[i++];while(j<r.length)a[k++]=r[j++];return a}
const alertCmp=(a,b)=>(SEVRANK[b.sev]-SEVRANK[a.sev])||(a.time<b.time?-1:a.time>b.time?1:0);
function linearSearch(events,kw){const k=kw.toLowerCase();return events.filter(e=>e.msg.toLowerCase().includes(k))}
function binarySearchRule(rules,id){let lo=0,hi=rules.length-1;while(lo<=hi){const mid=(lo+hi)>>1;if(rules[mid].id===id)return rules[mid];if(rules[mid].id<id)lo=mid+1;else hi=mid-1}return null}
function runEngine(events,rules,wl){
 const alerts=[],suppressed=[];
 for(const ev of events){for(const r of rules){if(r.src!==ev.src||r.eid!==ev.eid)continue;if(r.sub&&!ev.msg.toLowerCase().includes(r.sub.toLowerCase()))continue;
  const a={time:ev.time,host:ev.host,rule:r.id,tech:r.tech,tactic:r.tactic,sev:r.sev,user:ev.user,desc:r.desc,msg:ev.msg,src:ev.src,eid:ev.eid,pts:PTS[r.sev],live:!!ev.live};
  (wl.some(w=>w.user===ev.user&&w.rule===r.id)?suppressed:alerts).push(a);break}}
 mergeSort(alerts,alertCmp);
 const hosts={};
 for(const ev of events)hosts[ev.host]=hosts[ev.host]||{name:ev.host,score:0,alerts:[],tactics:[]};
 const chrono=alerts.slice();mergeSort(chrono,(a,b)=>a.time<b.time?-1:a.time>b.time?1:0);
 for(const a of chrono){const h=hosts[a.host];h.score+=a.pts;h.alerts.push(a);if(!h.tactics.includes(a.tactic))h.tactics.push(a.tactic)}
 const hl=Object.values(hosts);
 for(const h of hl){h.status=h.score>=ISOLATE_AT?'ISOLATE':h.score>=INVESTIGATE_AT?'INVESTIGATE':'monitored';h.chain=h.tactics.length>=CHAIN_AT}
 mergeSort(hl,(a,b)=>b.score-a.score||(a.name<b.name?-1:1));
 const matrix={};for(const h of hl){matrix[h.name]={};for(const a of h.alerts)(matrix[h.name][a.tactic]=matrix[h.name][a.tactic]||[]).push(a)}
 let cum=0;const timeline=chrono.map(a=>({label:a.time,y:(cum+=a.pts)}));
 const counts={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};for(const a of alerts)counts[a.sev]++;
 return{alerts,suppressed,hosts:hl,matrix,timeline,counts,chrono};
}
function buildReport(res,ctx){
 const L=[];const line=(s='')=>L.push(s);
 line('THREAT HUNTER INCIDENT REPORT');line('Generated '+new Date().toLocaleString());line('='.repeat(60));
 line('Events analyzed : '+ctx.events);line('Rules active    : '+ctx.rules);line('Alerts raised   : '+res.alerts.length);line('Suppressed      : '+res.suppressed.length);line('');
 line('ALERTS (severity, then time)');line('-'.repeat(60));
 res.alerts.forEach(a=>line(`[${a.sev.padEnd(8)}] ${a.time} ${a.host.padEnd(11)} ${a.tech.padEnd(10)} ${a.tactic} | ${a.desc} (user ${a.user})`));
 line('');line('HOST RISK');line('-'.repeat(60));
 res.hosts.forEach(h=>{line(`${h.name.padEnd(12)} score ${String(h.score).padStart(3)}  ${h.status}${h.chain?'  ATTACK CHAIN: '+h.tactics.join(' -> '):''}`)});
 line('');line('TACTIC x HOST HEATMAP');line('-'.repeat(60));
 res.hosts.forEach(h=>{const cells=TACTICS.filter(t=>(res.matrix[h.name][t]||[]).length).map(t=>`${t}=${res.matrix[h.name][t].length}`);line(h.name.padEnd(12)+(cells.join(', ')||'no activity'))});
 if(res.suppressed.length){line('');line('SUPPRESSED BY WHITELIST');line('-'.repeat(60));res.suppressed.forEach(a=>line(`${a.time} ${a.host} user ${a.user} rule ${a.rule} (${a.tech})`))}
 return L.join('\n');
}
/* ======================= BACKGROUND PARTICLES (antigravity field) ======================= */
(function(){
 const c=$('#bg'),x=c.getContext('2d');let W=0,H=0,P=[],mx=-9999,my=-9999,dpr=1,run=true;
 function size(){dpr=Math.min(2,window.devicePixelRatio||1);W=innerWidth;H=innerHeight;c.width=W*dpr;c.height=H*dpr;x.setTransform(dpr,0,0,dpr,0,0);const n=REDUCED?0:Math.min(130,Math.floor(W*H/13000));P=[];for(let i=0;i<n;i++)P.push({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.3,vy:-(.15+Math.random()*.5),r:1+Math.random()*1.8,h:Math.random()<.2?265:Math.random()<.5?188:160})}
 addEventListener('resize',size);size();
 addEventListener('pointermove',e=>{mx=e.clientX;my=e.clientY});
 addEventListener('pointerleave',()=>{mx=my=-9999});
 addEventListener('pointerdown',e=>{for(const p of P){const dx=p.x-e.clientX,dy=p.y-e.clientY,d=Math.hypot(dx,dy)||1;if(d<260){const f=(260-d)/260*9;p.vx+=dx/d*f;p.vy+=dy/d*f}}});
 document.addEventListener('visibilitychange',()=>{run=!document.hidden;if(run)loop()});
 function loop(){if(!run)return;x.clearRect(0,0,W,H);
  for(const p of P){const dx=p.x-mx,dy=p.y-my,d=Math.hypot(dx,dy);if(d<150&&d>0){const f=(150-d)/150*.6;p.vx+=dx/d*f;p.vy+=dy/d*f}
   p.vx*=.97;p.vy=p.vy*.97+(-.3)*.03;p.x+=p.vx;p.y+=p.vy;if(p.y<-10){p.y=H+10;p.x=Math.random()*W}if(p.x<-10)p.x=W+10;if(p.x>W+10)p.x=-10;if(p.y>H+20)p.y=-10}
  for(let i=0;i<P.length;i++){const a=P[i];for(let j=i+1;j<P.length;j++){const b=P[j],d=Math.hypot(a.x-b.x,a.y-b.y);if(d<115){x.strokeStyle=`hsla(${a.h},90%,60%,${(1-d/115)*.22})`;x.lineWidth=1;x.beginPath();x.moveTo(a.x,a.y);x.lineTo(b.x,b.y);x.stroke()}}
   const dm=Math.hypot(a.x-mx,a.y-my);if(dm<170){x.strokeStyle=`hsla(${a.h},100%,70%,${(1-dm/170)*.5})`;x.beginPath();x.moveTo(a.x,a.y);x.lineTo(mx,my);x.stroke()}
   x.fillStyle=`hsla(${a.h},95%,65%,.85)`;x.beginPath();x.arc(a.x,a.y,a.r,0,6.283);x.fill()}
  requestAnimationFrame(loop)}
 loop();
})();

/* ======================= CLOUD ACCOUNT SYNC (private per claude.ai user) ======================= */
const cloud={on:false,db:null,id:null,cache:{},ready:null};
const acctDoc=n=>'data/users/'+cloud.id+'/acct_'+hex(te.encode(n));
function saveUsers(users){for(const [n,r] of Object.entries(users)){if(cloud.cache[n]!==JSON.stringify(r))r.mod=Date.now()}store.set('th_users',users);cloudPush(users)}
async function cloudPush(users){if(!cloud.on)return;for(const [n,r] of Object.entries(users)){const j=JSON.stringify(r);if(cloud.cache[n]===j)continue;try{await cloud.db.doc(acctDoc(n)).set({name:n,rec:r,updated:Date.now()});cloud.cache[n]=j}catch(e){}}}
function paintCloud(){const t=cloud.on?'Accounts sync to your claude.ai account, so you can sign in from any device where you open this page while signed in to claude.ai. Only you can read them.':'Accounts are saved in this browser only.';const a=$('#cloudBadge');if(a)a.textContent=t;const b=$('#cloudRow');if(b)b.textContent=cloud.on?'Synced to your claude.ai account (private)':'This browser only'}
cloud.ready=(async()=>{try{
 if(!(window.claude&&claude.use))return;
 const user=await claude.use('user'),db=await claude.use('db');if(!user||!db)return;
 const id=await user.id();if(!id)return;cloud.db=db;cloud.id=id;
 const snap=await db.collection('data/users/'+id).get();const local=store.get('th_users',{});
 snap.docs.forEach(d=>{const x=d.data();if(!x||!x.name||!x.rec)return;cloud.cache[x.name]=JSON.stringify(x.rec);const l=local[x.name];if(!l||(x.rec.mod||0)>=(l.mod||0))local[x.name]=x.rec});
 store.set('th_users',local);cloud.on=true;await cloudPush(local);
}catch(e){cloud.on=false}finally{paintCloud();if(Object.keys(store.get('th_users',{})).length&&$('#msg').textContent.startsWith('No operator')){msg('Account found. Sign in below.','ok');setStep('login')}}})();

/* ======================= AUTH FLOW ======================= */
const AUTH_FEATURES=[
 ['PBKDF2-SHA256 hashing','210,000 rounds with a unique salt per account'],
 ['Two-factor codes (TOTP)','RFC 6238 codes that cannot be replayed'],
 ['Progressive lockout','Wait time doubles after every extra failure'],
 ['Bot filters','Human check, honeypot field and minimum fill time'],
 ['Hash-chained audit log','Editing any past entry breaks the chain'],
 ['Idle session timeout','Signs out after 5 minutes without activity'],
 ['One-time recovery codes','Stored only as SHA-256 hashes'],
 ['Uniform errors','Unknown users and bad passwords look identical']
];
(function buildHero(){
 const words=['Hunt','Threats.','Map','Tactics.','Stop','Attacks.'];const h=$('#heroH');
 h.innerHTML=words.map((w,i)=>`<span class="${i>=2&&i<4?'grad':''}" style="animation-delay:${.15+i*.12}s">${w}</span>`).join(' ');
 $('#secList').innerHTML=AUTH_FEATURES.map((f,i)=>`<li style="animation-delay:${.9+i*.12}s"><svg viewBox="0 0 24 24" style="animation-delay:${1.1+i*.12}s"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg><div><b>${f[0]}</b>${f[1]}</div></li>`).join('');
})();
const card=$('#card');
card.addEventListener('pointermove',e=>{if(REDUCED)return;const r=card.getBoundingClientRect(),px=(e.clientX-r.left)/r.width,py=(e.clientY-r.top)/r.height;card.style.setProperty('--ry',((px-.5)*7).toFixed(2)+'deg');card.style.setProperty('--rx',((.5-py)*7).toFixed(2)+'deg');card.style.setProperty('--gx',px*100+'%');card.style.setProperty('--gy',py*100+'%')});
card.addEventListener('pointerleave',()=>{card.style.setProperty('--rx','0deg');card.style.setProperty('--ry','0deg')});

let chal=null,formShown=Date.now(),pending=null,lockTimer=null,vaTimer=null,recMode=false,authBusy=false,session=null;
function newChal(){const a=2+Math.floor(Math.random()*8),b=2+Math.floor(Math.random()*8),sub=Math.random()<.35&&a>b;chal={q:sub?`${a} − ${b}`:`${a} + ${b}`,a:sub?a-b:a+b};$('#chal').textContent=chal.q+' = ?';$('#lh').value=''}
function msg(text,kind='err'){const m=$('#msg');m.textContent=text;m.className=text?('show '+kind):''}
function shake(){card.classList.remove('shake');void card.offsetWidth;card.classList.add('shake')}
function setStep(s){
 for(const [id,on] of [['fLogin',s==='login'],['fOtp',s==='otp'],['fReg',s==='reg'],['enroll',s==='enroll']])$('#'+id).hidden=!on;
 $('#tabs').hidden=!(s==='login'||s==='reg');
 $$('#tabs button').forEach(b=>b.classList.toggle('on',b.dataset.t===s));
 const T={login:['Operator sign in','Authenticate to open the console'],otp:['Second factor','Confirm it is really you'],reg:['Create operator account','Strong password and two-factor enrollment'],enroll:['Set up two-factor','Add the key, then save your recovery codes']}[s];
 $('#ctitle').textContent=T[0];$('#csub').textContent=T[1];
 if(s==='login'){newChal();formShown=Date.now()}
 clearInterval(vaTimer);if(s==='otp'){startVA()}
}
$('#tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;msg('');setStep(b.dataset.t);refreshLock()});
$$('[data-eye]').forEach(b=>b.addEventListener('click',()=>{const i=$('#'+b.dataset.eye);const show=i.type==='password';i.type=show?'text':'password';b.textContent=show?'HIDE':'SHOW'}));
['lp','rp'].forEach((id,k)=>{const el=$('#'+id),cap=$('#caps'+(k+1));el.addEventListener('keydown',e=>cap.classList.toggle('on',!!(e.getModifierState&&e.getModifierState('CapsLock'))));el.addEventListener('blur',()=>cap.classList.remove('on'))});

function lockState(){const lk=store.get('th_lock',{fails:0,until:0});return lk}
function refreshLock(){clearInterval(lockTimer);const btn=$('#bLogin');const tick=()=>{const lk=lockState(),left=Math.ceil((lk.until-Date.now())/1000);if(left>0){btn.disabled=true;msg(`Too many failed attempts. Try again in ${left}s.`,'err')}else{if(btn.disabled&&!authBusy){btn.disabled=false;msg('')}clearInterval(lockTimer)}};tick();if(lockState().until>Date.now())lockTimer=setInterval(tick,500)}
function registerFail(u,why){const lk=lockState();lk.fails++;if(lk.fails>=3)lk.until=Date.now()+Math.min(300000,15000*2**(lk.fails-3));store.set('th_lock',lk);audit('LOGIN_FAIL',u||'-',why+' (streak '+lk.fails+')');shake();refreshLock()}
function busy(btn,on){authBusy=on;btn.classList.toggle('load',on);btn.disabled=on}
const DUMMY_SALT=new Uint8Array(16);

$('#fLogin').addEventListener('submit',async e=>{
 e.preventDefault();if(authBusy)return;const lk=lockState();if(lk.until>Date.now()){refreshLock();return}
 const u=$('#lu').value.trim().toLowerCase(),p=$('#lp').value;
 if(!u||!p){msg('Enter your username and password.');return}
 if($('#hp').value||Date.now()-formShown<1200){audit('BOT_BLOCKED',u,'honeypot or fill time');msg('Request blocked. Please try again.');shake();setStep('login');return}
 if(parseInt($('#lh').value,10)!==chal.a){msg('Human check answer is wrong.');newChal();shake();return}
 const btn=$('#bLogin');busy(btn,true);msg('Deriving key (210,000 rounds)...','info');
 try{
  await Promise.race([cloud.ready,new Promise(r=>setTimeout(r,6000))]);
  const users=store.get('th_users',{}),rec=users[u];
  const h=await pbkdf2(p,rec?unhex(rec.salt):DUMMY_SALT,rec?rec.iter:ITER);
  if(rec&&ct(h,rec.hash)){pending={u,tries:0};recMode=false;busy(btn,false);msg('');$('#lp').value='';setStep('otp');$('#otp').value='';$('#otp').focus();audit('PASSWORD_OK',u,'awaiting second factor')}
  else{busy(btn,false);registerFail(u,'bad credentials');if(lockState().until<=Date.now())msg('Invalid username or password.')}
 }catch(err){busy(btn,false);msg('Secure crypto is unavailable in this browser context.')}
 newChal();
});
function startVA(){const ring=$('#vaRing'),C=2*Math.PI*16;ring.style.strokeDasharray=C;const upd=async()=>{if(!pending)return;const rec=store.get('th_users',{})[pending.u];if(!rec)return;const code=await totpNow(rec.totp);$('#vaCode').textContent=code.slice(0,3)+' '+code.slice(3);const left=30-((Date.now()/1000)%30);ring.style.strokeDashoffset=C*(1-left/30)};upd();vaTimer=setInterval(upd,1000);$('#va').hidden=recMode}
$('#useRec').addEventListener('click',()=>{recMode=!recMode;$('#otp').value='';$('#otp').maxLength=recMode?11:6;$('#otp').placeholder=recMode?'xxxxx-xxxxx':'000000';$('#otp').classList.toggle('otp',!recMode);$('#otpLbl').textContent=recMode?'Recovery code':'Authentication code';$('#useRec').textContent=recMode?'Use authenticator code':'Use a recovery code';$('#va').hidden=recMode;$('#otpInfo').textContent=recMode?'Enter one of your saved recovery codes. It will be used up.':'Enter the 6-digit code from your authenticator app.'});
$('#otpBack').addEventListener('click',()=>{pending=null;msg('');setStep('login')});
$('#otp').addEventListener('input',e=>{if(!recMode)e.target.value=e.target.value.replace(/\D/g,'').slice(0,6)});
$('#fOtp').addEventListener('submit',async e=>{
 e.preventDefault();if(authBusy||!pending)return;const code=$('#otp').value.trim();if(!code)return;
 const btn=$('#bOtp');busy(btn,true);
 try{
  const users=store.get('th_users',{}),rec=users[pending.u];let ok=false,how='totp';
  if(recMode){const hsh=await sha('rec:'+code.toLowerCase());const i=rec.rec.indexOf(hsh);if(i>=0){rec.rec.splice(i,1);ok=true;how='recovery';saveUsers(users)}}
  else{const st=await totpVerify(rec.totp,code,rec.last||0);if(st>0){rec.last=st;saveUsers(users);ok=true}}
  busy(btn,false);
  if(ok){await finishLogin(pending.u,how)}
  else{pending.tries++;audit('OTP_FAIL',pending.u,'attempt '+pending.tries);shake();if(pending.tries>=3){registerFail(pending.u,'second factor failed x3');pending=null;msg('Second factor failed three times. Start again.');setStep('login');refreshLock()}else msg('That code is not valid or was already used.');$('#otp').value='';$('#otp').focus()}
 }catch(err){busy(btn,false);msg('Verification failed. Try again.')}
});

/* registration */
const rp=$('#rp');
function paintRules(){const c=pwChecks(rp.value,$('#ru').value);$$('#rules li').forEach(li=>li.classList.toggle('ok',!!c[li.dataset.r]));const s=pwScore(rp.value,$('#ru').value);const cols=['','#f43f5e','#fb923c','#eab308','#34f5a8'];$$('#meter i').forEach((b,i)=>b.style.background=i<s?cols[s]:'')}
function userState(){const u=$('#ru').value.trim().toLowerCase();if(!u)return{k:'',t:''};if(!/^[a-z0-9_.-]{3,20}$/.test(u))return{k:'wait',t:'3-20 characters: letters, digits, dot, dash, underscore'};return store.get('th_users',{})[u]?{k:'no',t:'\u2717 "'+u+'" is already taken. Try another username.'}:{k:'ok',t:'\u2713 "'+u+'" is available'}}
function paintAvail(){const s=userState(),a=$('#ruAvail');a.className='avail '+s.k;a.textContent=s.t}
let availT=null;$('#ru').addEventListener('input',()=>{clearTimeout(availT);const a=$('#ruAvail');a.className='avail wait';a.textContent=$('#ru').value?'Checking...':'';availT=setTimeout(async()=>{await Promise.race([cloud.ready,new Promise(r=>setTimeout(r,3000))]);paintAvail()},250)});
rp.addEventListener('input',paintRules);$('#ru').addEventListener('input',paintRules);
$('#fReg').addEventListener('submit',async e=>{
 e.preventDefault();if(authBusy)return;const u=$('#ru').value.trim().toLowerCase(),p=rp.value;
 if(!/^[a-z0-9_.-]{3,20}$/.test(u)){msg('Username must be 3-20 characters: letters, digits, dot, dash, underscore.');return}
 const c=pwChecks(p,u);if(!Object.values(c).every(Boolean)){msg('Password does not meet every rule in the checklist.');return}
 if(p!==$('#rc').value){msg('Passwords do not match.');return}
 const users=store.get('th_users',{});if(users[u]){msg('That username is already taken. Choose another one.');paintAvail();$('#ru').focus();shake();return}
 const btn=$('#bReg');busy(btn,true);msg('Creating account...','info');
 try{
  const salt=rnd(16),hash=await pbkdf2(p,salt,ITER),secret=b32enc(rnd(20)),codes=[];
  const recHashes=[];for(let i=0;i<8;i++){const r=hex(rnd(5));const code=r.slice(0,5)+'-'+r.slice(5);codes.push(code);recHashes.push(await sha('rec:'+code))}
  users[u]={salt:hex(salt),iter:ITER,hash,totp:secret,rec:recHashes,last:0,created:Date.now()};saveUsers(users);
  audit('ACCOUNT_CREATED',u,'PBKDF2 '+ITER+' rounds, TOTP enrolled');
  $('#enSecret').textContent=secret.match(/.{1,4}/g).join(' ');$('#enCodes').innerHTML=codes.map(c=>`<code>${c}</code>`).join('');
  busy(btn,false);msg('Account created.','ok');setStep('enroll');rp.value='';$('#rc').value='';paintRules();$('#lu').value=u;
 }catch(err){busy(btn,false);msg('Could not create the account in this browser context.')}
});
$('#enDone').addEventListener('click',()=>{msg('Account ready. Sign in below.','ok');setStep('login');$('#lp').focus()});

async function finishLogin(u,how){
 const tok=hex(rnd(24));store.set('th_lock',{fails:0,until:0});
 session={u,tok,start:Date.now(),fp:(await sha(tok)).slice(0,12),how};
 audit('LOGIN_SUCCESS',u,'second factor via '+how);
 pending=null;$('#auth').classList.add('unlock');
 await grantOverlay(u,()=>{$('#auth').hidden=true;$('#app').hidden=false;document.body.classList.add('inapp');enterApp()});
}
function logout(reason){
 if(!session)return;audit(reason==='timeout'?'SESSION_TIMEOUT':'LOGOUT',session.u,'');
 session=null;stopLive();clearInterval(clockT);clearInterval(idleT);closeDrawer();closeModal();
 $('#app').hidden=true;$('#auth').hidden=false;$('#auth').classList.remove('unlock');document.body.classList.remove('inapp');
 recMode=false;setStep('login');msg(reason==='timeout'?'You were signed out after 5 minutes of inactivity.':'You have been signed out.',reason==='timeout'?'info':'ok');refreshLock();
}
(function init(){
 if(!(window.crypto&&crypto.subtle)){msg('This page needs a secure (HTTPS) context for cryptography.');$('#bLogin').disabled=true;return}
 const first=!Object.keys(store.get('th_users',{})).length;
 setStep(first?'reg':'login');
 if(first)msg('No operator accounts yet. Create the first one to begin.','info');
 refreshLock();
})();
/* ======================= APP STATE ======================= */
const IDLE_MS=5*60*1000,WARN_MS=30*1000;
const S={files:null,useBad:false,missing:false,res:null,err:null,counts:{events:0,rules:0},live:[],liveOn:false,contained:new Set(),page:'overview',noAnim:false,filter:{q:'',sev:'ALL',sort:'sev'},liveClock:13*3600+5*60};
let clockT=null,idleT=null,liveT=null,lastAct=Date.now(),warnOpen=false;
function loadFiles(){const saved=store.get('th_files',null);S.files=Object.assign({},DEFAULTS,saved||{})}
function saveFiles(){store.set('th_files',S.files)}
function readFile(name){if(S.missing&&name==='events.csv'){const e=new Error("ENOENT: no such file or directory, open 'events.csv'");e.code='ENOENT';throw e}if(S.useBad&&name==='events.csv')return BAD_EVENTS;return S.files[name]}
function rerun(){
 S.err=null;
 try{
  const ev=parseEvents(readFile('events.csv')),ru=parseRules(readFile('rules.txt')),wl=parseWhitelist(readFile('whitelist.txt'));
  const events=ev.events.concat(S.live);
  S.skipped=ev.errors;S.rules=ru.rules;S.wl=wl;S.events=events;
  S.res=runEngine(events,ru.rules,wl);S.counts={events:events.length,rules:ru.rules.length};
 }catch(e){S.err=e;S.res=null}
}
const atRisk=()=>S.res?S.res.hosts.filter(h=>h.status!=='monitored').length:0;
const hostStatus=h=>S.contained.has(h.name)?'CONTAINED':h.status;

/* ======================= CHARTS ======================= */
const SEVCOL={CRITICAL:'var(--red)',HIGH:'var(--amber)',MEDIUM:'var(--yellow)',LOW:'var(--cyan)'};
const STCOL=s=>s==='ISOLATE'?'var(--red)':s==='INVESTIGATE'?'var(--amber)':s==='CONTAINED'?'var(--violet)':'var(--green)';
function ring(score,status){const C=2*Math.PI*34,f=Math.min(1,score/20);return `<svg class="ring" viewBox="0 0 80 80" role="img" aria-label="${score} risk points"><circle cx="40" cy="40" r="34" class="rg-bg"/><circle cx="40" cy="40" r="34" class="rg-fg" style="stroke:${STCOL(status)}" stroke-dasharray="${C}" stroke-dashoffset="${C}" data-off="${C*(1-f)}" transform="rotate(-90 40 40)"/><text x="40" y="43" class="rg-n">${score}</text><text x="40" y="56" class="rg-l">RISK PTS</text></svg>`}
function donut(c){const tot=SEV.reduce((a,k)=>a+c[k],0);const R=62,C=2*Math.PI*R;let off=0,segs='';if(!tot)return '<p class="mini" style="text-align:center;padding:40px 0">No alerts yet.</p>';
 for(const k of SEV){const v=c[k];if(!v)continue;const len=C*v/tot;segs+=`<circle class="seg" cx="90" cy="90" r="${R}" fill="none" style="stroke:${SEVCOL[k]}" stroke-width="24" stroke-dasharray="0 ${C}" data-dash="${Math.max(0,len-3)} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 90 90)"/>`;off+=len}
 return `<svg viewBox="0 0 180 180" style="max-width:230px;margin:0 auto"><circle cx="90" cy="90" r="${R}" fill="none" stroke="var(--line)" stroke-width="24" opacity=".5"/>${segs}<text x="90" y="92" text-anchor="middle" style="font:900 26px var(--display);fill:var(--fg)">${tot}</text><text x="90" y="108" text-anchor="middle" class="ax">ALERTS</text></svg><div class="legend">${SEV.filter(k=>c[k]).map(k=>`<span><i style="background:${SEVCOL[k]}"></i>${k}: ${c[k]}</span>`).join('')}</div>`}
function niceMax(m){const steps=[5,10,20,30,40,50,60,80,100,150,200,300,500];return steps.find(s=>s>=m)||Math.ceil(m/100)*100}
function lineChart(pts){if(!pts.length)return '<p class="mini" style="text-align:center;padding:40px 0">No data.</p>';const W=460,H=230,L=34,R=14,T=14,B=32,mx=niceMax(Math.max(...pts.map(p=>p.y)));const X=i=>L+(pts.length===1?.5:i/(pts.length-1))*(W-L-R),Y=v=>T+(1-v/mx)*(H-T-B);
 let g='';for(let i=0;i<=4;i++){const v=mx*i/4,y=Y(v);g+=`<line class="grid-l" x1="${L}" x2="${W-R}" y1="${y}" y2="${y}"/><text class="ax" x="${L-6}" y="${y+3}" text-anchor="end">${Math.round(v)}</text>`}
 const d=pts.map((p,i)=>(i?'L':'M')+X(i).toFixed(1)+' '+Y(p.y).toFixed(1)).join(' ');const area=d+` L${X(pts.length-1)} ${Y(0)} L${X(0)} ${Y(0)} Z`;
 const step=Math.max(1,Math.ceil(pts.length/6));const xl=pts.map((p,i)=>i%step===0||i===pts.length-1?`<text class="ax" x="${X(i)}" y="${H-12}" text-anchor="middle">${p.label.slice(0,5)}</text>`:'').join('');
 const dots=pts.map((p,i)=>`<circle cx="${X(i)}" cy="${Y(p.y)}" r="${i===pts.length-1?5:3.2}" fill="var(--cyan)"><title>${p.label} total ${p.y}</title></circle>`).join('');
 return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Cumulative risk over time"><defs><linearGradient id="ag" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#22d3ee" stop-opacity=".35"/><stop offset="1" stop-color="#22d3ee" stop-opacity="0"/></linearGradient></defs>${g}<path class="areap" d="${area}"/><path class="linep" d="${d}" pathLength="1" stroke-dasharray="1" stroke-dashoffset="1"/>${dots}${xl}</svg>`}
function barChart(hosts){if(!hosts.length)return '<p class="mini" style="text-align:center;padding:40px 0">No hosts.</p>';const W=460,H=230,L=34,R=14,T=14,B=32,mx=niceMax(Math.max(1,...hosts.map(h=>h.score)));const Y=v=>T+(1-v/mx)*(H-T-B);const bw=Math.min(80,(W-L-R)/hosts.length*.6);let g='';
 for(let i=0;i<=4;i++){const v=mx*i/4,y=Y(v);g+=`<line class="grid-l" x1="${L}" x2="${W-R}" y1="${y}" y2="${y}"/><text class="ax" x="${L-6}" y="${y+3}" text-anchor="end">${Math.round(v)}</text>`}
 const slot=(W-L-R)/hosts.length;const bars=hosts.map((h,i)=>{const cx=L+slot*(i+.5),y=Y(h.score);return `<rect class="barr" x="${cx-bw/2}" y="${y}" width="${bw}" height="${Math.max(2,H-B-y)}" rx="4" style="fill:${STCOL(h.status)};animation-delay:${i*.12}s"><title>${esc(h.name)}: ${h.score} points</title></rect><text class="ax" x="${cx}" y="${y-5}" text-anchor="middle" style="fill:var(--fg)">${h.score}</text><text class="ax" x="${cx}" y="${H-12}" text-anchor="middle">${esc(h.name)}</text>`}).join('');
 return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Host risk comparison">${g}${bars}</svg>`}
function animateIn(root){requestAnimationFrame(()=>requestAnimationFrame(()=>{$$('.rg-fg',root).forEach(c=>c.style.strokeDashoffset=c.dataset.off);$$('.seg',root).forEach(c=>c.style.strokeDasharray=c.dataset.dash);$$('.linep',root).forEach(c=>c.style.strokeDashoffset=0);$$('.areap',root).forEach(c=>c.style.opacity=1)}));
 $$('[data-count]',root).forEach(el=>{const to=+el.dataset.count;if(REDUCED||S.noAnim){el.textContent=to;return}const t0=performance.now();(function f(t){const p=Math.min(1,(t-t0)/900);el.textContent=Math.round(to*(1-Math.pow(1-p,3)));if(p<1)requestAnimationFrame(f)})(t0)})}

/* ======================= VIEWS ======================= */
const views={};
const noRes=()=>`<div class="banner" role="alert">${esc(S.err?S.err.message:'No data loaded.')}<br><span style="color:var(--mute)">Open the Files page, untick "Simulate missing file" and press Apply &amp; Re-run Engine.</span></div>`;
const hostLink=n=>`<span class="host-c mono" style="color:var(--cyan)">${esc(n)}</span>`;
views.overview=()=>{
 const r=S.res;if(!r)return noRes();
 const hosts=r.hosts,n=hosts.length,cx=230;
 const pos=hosts.map((h,i)=>({h,x:n===1?cx:cx+(i-(n-1)/2)*Math.min(150,380/Math.max(1,n-1)),y:178}));
 const topo=`<svg class="topo" viewBox="0 0 460 250" role="img" aria-label="Live endpoint topology"><text x="14" y="22" class="ax">LIVE ENDPOINT TOPOLOGY</text><text x="446" y="22" class="ax" text-anchor="end" style="fill:var(--green)">${n} NODES MONITORED</text>
 <g><path d="M${cx},58 L${cx+190},58 A190 190 0 0 0 ${cx+190*Math.cos(0.6)},${58-190*Math.sin(0.6)} Z" fill="rgba(34,211,238,.12)"><animateTransform attributeName="transform" type="rotate" from="0 ${cx} 58" to="360 ${cx} 58" dur="6s" repeatCount="indefinite"/></path></g><circle cx="${cx}" cy="58" r="30" fill="none" stroke="var(--cyan)" opacity=".25"><animate attributeName="r" values="22;40;22" dur="3.5s" repeatCount="indefinite"/><animate attributeName="opacity" values=".5;0;.5" dur="3.5s" repeatCount="indefinite"/></circle>
 ${pos.map((p,i)=>{const col=STCOL(hostStatus(p.h));return `<line x1="${cx}" y1="58" x2="${p.x}" y2="${p.y}" stroke="${col}" stroke-width="1.5" stroke-dasharray="5 5" opacity=".8"><animate attributeName="stroke-dashoffset" from="0" to="-20" dur="1.2s" repeatCount="indefinite"/></line><circle r="3" fill="${col}"><animateMotion dur="${2.2+i*.4}s" repeatCount="indefinite" path="M${cx},58 L${p.x},${p.y}"/></circle>`}).join('')}
 <circle cx="${cx}" cy="58" r="17" fill="#06202a" stroke="var(--cyan)" stroke-width="2"/><text x="${cx}" y="62" text-anchor="middle" style="font:700 9px var(--mono);fill:var(--cyan)">SOC</text>
 ${pos.map(p=>{const st=hostStatus(p.h),col=STCOL(st);return `<g><circle cx="${p.x}" cy="${p.y}" r="17" fill="#07121f" stroke="${col}" stroke-width="2"/><text x="${p.x}" y="${p.y+4}" text-anchor="middle" style="font:700 10px var(--mono);fill:var(--fg)">${p.h.score}</text><text x="${p.x}" y="${p.y+36}" text-anchor="middle" style="font:600 10px var(--mono);fill:var(--fg)">${esc(p.h.name)}</text><text x="${p.x}" y="${p.y+48}" text-anchor="middle" style="font:8px var(--mono);fill:${col}">[${st}]</text></g>`}).join('')}</svg>`;
 const feats=[['shield','Detection Rules','Signature matching on telemetry event IDs and custom substring payload inspection.','var(--cyan)'],['grid','MITRE ATT&CK Mapping','Maps raw endpoint behavior to Enterprise ATT&CK techniques and 14 core tactics.','var(--violet)'],['check','Whitelist Suppression','Suppresses verified admin tasks by user and rule ID. Add or restore with one click.','var(--green)'],['pulse','Host Risk Scoring','Weighted points (LOW 1, MEDIUM 3, HIGH 5, CRITICAL 10) with auto-triage thresholds.','var(--amber)'],['layers','Attack Chain Detection','Flags multi-stage intrusions when 3 or more distinct tactics fire on one host.','var(--red)'],['download','Report Export','Plain-text incident reports with sorted alerts, risk tables and heatmaps.','var(--cyan)'],
 ['bolt','Live telemetry stream','Inject simulated events and watch scores, chains and charts react in real time.','var(--green)','new'],['lock','Tamper-evident audit log','Every sign-in and response action is hash-chained. Verify it on the Security page.','var(--violet)','new'],['term','Response actions','Contain a host from its card and record the action in the audit trail.','var(--amber)','new']];
 const belt=r.chrono.slice().reverse().concat(r.suppressed.map(a=>Object.assign({},a,{sup:1}))).slice(0,8).map(a=>`<b>${a.sup?'WHITELIST':'MATCHED'}</b>${esc(a.time)} [${esc(a.host)}] ${esc(a.src)} ID=${a.eid} ${esc(a.msg.slice(0,34))} -> ${esc(a.tech)} (${a.sev})`).join('');
 return `
 <section class="hero"><div><span class="badge"><span class="dot"></span>Autonomous SOC telemetry &amp; ATT&amp;CK engine</span>
  <h1>Hunt Threats. <span class="grad">Map Tactics.</span> Stop Attacks.<span class="caret">&nbsp;</span></h1>
  <p>Real-time endpoint event correlation mapped to the MITRE ATT&amp;CK framework. Inspect raw Sysmon, Auditd and Security logs, filter benign administrative noise, and isolate multi-tactic adversary chains before exfiltration.</p>
  <div class="cta"><button class="btn sm" style="padding:12px 20px" data-go="console">&gt;_ Launch console</button><button class="btn sm ghost" style="padding:12px 20px" data-go="heatmap">View MITRE map</button><button class="btn sm ghost" style="padding:12px 20px" data-live="1">${S.liveOn?'Stop live stream':'Start live stream'}</button></div></div>
  <div>${topo}</div></section>
 <div class="grid g5">
  <div class="stat s-cyan"><b data-count="${S.counts.events}">0</b><span>Events analyzed</span></div>
  <div class="stat s-vio"><b data-count="${S.counts.rules}">0</b><span>Rules active</span></div>
  <div class="stat s-amb"><b data-count="${r.alerts.length}">0</b><span>Alerts raised</span></div>
  <div class="stat s-grn"><b data-count="${r.suppressed.length}">0</b><span>Suppressed by whitelist</span></div>
  <div class="stat s-red"><b data-count="${atRisk()}">0</b><span>Hosts at risk</span></div></div>
 <div class="panel"><h3 style="color:var(--cyan)">Detection engine pipeline</h3><div class="pipe">${['Events','Rules','Whitelist Filter','Alerts','Risk Score','Attack Chain','Report'].map((s,i,a)=>`<span class="st" style="animation-delay:${i*.9}s"><em>0${i+1}.</em> ${s}</span>${i<a.length-1?'<span class="ar">&rsaquo;</span>':''}`).join('')}</div></div>
 <div class="grid g3">${feats.map(f=>`<div class="panel feat ${f[4]||''}"><div class="ic" style="color:${f[3]}">${ico(f[0])}</div><h4>${f[1]}</h4><p>${f[2]}</p></div>`).join('')}</div>
 <div class="ticker"><span class="tag"><span class="dot"></span>LIVE FEED</span><div style="overflow:hidden;flex:1"><span class="belt">${belt}</span></div></div>`};

views.dashboard=()=>{
 const r=S.res;if(!r)return noRes();
 return `
 <div class="ph"><div><h2>SOC Telemetry Dashboard</h2><p>Real-time metrics computed directly from the active detection engine state</p></div><div class="toolbar"><button class="btn sm ghost" data-live="1">${S.liveOn?'Stop live stream':'Start live stream'}</button><button class="btn sm ghost" data-go="alerts">Inspect all ${r.alerts.length} alerts &rarr;</button></div></div>
 <div class="grid g3">${r.hosts.slice(0,3).map(hostCard).join('')}</div>
 <div class="grid g3">
  <div class="panel chart"><h3>Alerts by severity</h3>${donut(r.counts)}</div>
  <div class="panel chart"><h3>Cumulative risk timeline</h3>${lineChart(r.timeline)}</div>
  <div class="panel chart"><h3>Host risk score comparison</h3>${barChart(r.hosts)}</div></div>
 <div class="panel"><h3 style="color:var(--green)">${ico('pulse')} Prioritized alert feed (sorted by severity &amp; time) <span class="sp" style="flex:1"></span><span class="mono" style="color:var(--mute);font-weight:400;text-transform:none">${r.suppressed.length} benign event(s) suppressed</span></h3>
  <div class="feed">${r.alerts.map((a,i)=>`<div class="frow" data-alert="${i}" tabindex="0" role="button"><span class="pill sev-${a.sev}">${a.sev}</span><span class="mono" style="color:var(--mute)">${esc(a.time)}</span><span class="mono" style="color:var(--cyan)">${esc(a.host)}</span><span class="mono" style="color:#b9a8ff">[${esc(a.tech)} | ${esc(a.tactic)}]</span><span>${esc(a.desc)}</span><span class="sp"></span><span class="mono">user: <span style="color:var(--green)">${esc(a.user)}</span> (+${a.pts} pts)</span></div>`).join('')||'<p class="mini">No alerts.</p>'}</div></div>`};
function hostCard(h){const st=hostStatus(h);return `<div class="panel host b-${h.status}"><div class="host-top"><div><h3>${esc(h.name)}</h3><div style="margin:8px 0 4px"><span class="pill st-${st}">${st==='monitored'?'monitored':st}</span> <span class="mono" style="color:var(--mute);font-size:11px">&nbsp;${h.alerts.length} alert${h.alerts.length===1?'':'s'}</span></div></div>${ring(h.score,st)}</div>${h.chain?`<div class="chain"><b>ATTACK CHAIN DETECTED (${h.tactics.length} TACTICS)</b><span class="mono">${h.tactics.map(esc).join(' -&gt; ')}</span></div>`:`<div class="tact">Tactics observed: ${h.tactics.length?h.tactics.map(esc).join(', '):'none'}</div>`}</div>`}

function filteredAlerts(){const r=S.res,f=S.filter;let a=r.alerts.filter(x=>(f.sev==='ALL'||x.sev===f.sev)&&(!f.q||[x.host,x.tech,x.tactic,x.user,x.desc,x.rule,x.sev].join(' ').toLowerCase().includes(f.q.toLowerCase())));a=a.slice();if(f.sort==='time')mergeSort(a,(p,q)=>p.time<q.time?-1:1);else if(f.sort==='host')mergeSort(a,(p,q)=>p.host<q.host?-1:p.host>q.host?1:alertCmp(p,q));return a}
function alertRows(list){return list.map(a=>`<tr class="click ${a.live?'newrow':''}" data-key="${esc(a.time)}|${esc(a.host)}|${a.rule}|${esc(a.user)}" tabindex="0"><td><span class="pill sev-${a.sev}">${a.sev}</span></td><td class="mono">${esc(a.time)}</td><td class="host-c">${esc(a.host)}</td><td class="mono">${a.rule}</td><td class="tech">${esc(a.tech)}</td><td>${esc(a.tactic)}</td><td class="usr">${esc(a.user)}</td><td>${esc(a.desc)}</td></tr>`).join('')||'<tr><td colspan="8" style="color:var(--mute);text-align:center;padding:30px">No alerts match this filter.</td></tr>'}
views.alerts=()=>{
 const r=S.res;if(!r)return noRes();const f=S.filter;
 return `<div class="ph"><div><h2>Detection Alerts Queue</h2><p>Click any alert row to inspect the full telemetry payload and MITRE ATT&amp;CK metadata</p></div>
 <div class="toolbar"><input class="search" id="fq" placeholder="Filter host, technique, user..." value="${esc(f.q)}" aria-label="Filter alerts"><select class="sel" id="fs" aria-label="Severity">${['ALL',...SEV].map(s=>`<option value="${s}" ${f.sev===s?'selected':''}>${s==='ALL'?'All severities':s}</option>`).join('')}</select><select class="sel" id="fo" aria-label="Sort"><option value="sev" ${f.sort==='sev'?'selected':''}>Sort: Severity &rarr; Time</option><option value="time" ${f.sort==='time'?'selected':''}>Sort: Time</option><option value="host" ${f.sort==='host'?'selected':''}>Sort: Host</option></select><button class="btn sm ghost" id="rep">Export report</button></div></div>
 <div class="panel" style="padding:6px"><div class="tbl-wrap"><table><thead><tr><th>Level</th><th>Time</th><th>Host</th><th>Rule</th><th>Technique</th><th>Tactic</th><th>User</th><th>Description</th></tr></thead><tbody id="atb">${alertRows(filteredAlerts())}</tbody></table></div></div>
 <div class="panel sup"><h3>${ico('check')} Suppressed by whitelist (${r.suppressed.length})</h3><div class="feed">${r.suppressed.map(a=>`<div class="sup-row"><span><b style="color:var(--green)">[SUPPRESSED]</b> ${esc(a.time)} | ${hostLink(a.host)} | user: <b>${esc(a.user)}</b> | rule: <span style="color:#b9a8ff">${a.rule}</span> (${esc(a.tech)})</span><span style="color:var(--mute)">${esc(a.msg)}</span><button class="btn sm ghost" data-restore="${esc(a.user)},${a.rule}">Restore alerting</button></div>`).join('')||'<p class="mini">Nothing suppressed.</p>'}</div></div>`};

views.hosts=()=>{
 const r=S.res;if(!r)return noRes();
 return `<div class="ph"><div><h2>Monitored Endpoint Hosts</h2><p>Isolation threshold: &ge; ${ISOLATE_AT} pts | Investigate threshold: &ge; ${INVESTIGATE_AT} pts | Attack chain: &ge; ${CHAIN_AT} distinct tactics</p></div></div>
 <div class="grid g3">${r.hosts.map(h=>{const st=hostStatus(h),c=S.contained.has(h.name);return `<div class="panel host b-${h.status}"><div class="host-top"><div><h3>${esc(h.name)}</h3><div style="margin-top:8px"><span class="pill st-${st}">STATUS: ${st}</span></div></div>${ring(h.score,st)}</div>
  ${h.chain?`<div class="chain"><b>MULTI-TACTIC ATTACK CHAIN DETECTED</b><span class="mono">Progression: ${h.tactics.map(esc).join(' -&gt; ')}</span></div>`:''}
  <div class="mono" style="font-size:10.5px;color:var(--mute);letter-spacing:.1em">ATTACK TIMELINE (${h.alerts.length} ALERTS)</div>
  <ul class="tl">${h.alerts.map(a=>`<li><span class="t">${esc(a.time)}</span><span class="pill sev-${a.sev}">${a.sev}</span><span class="m">${esc(a.tech)} &bull; ${esc(a.tactic)}</span><span class="d">${esc(a.desc)}</span></li>`).join('')||'<li><span class="d" style="color:var(--mute)">No alerts</span></li>'}</ul>
  <div class="actions">${h.status==='monitored'&&!c?'':`<button class="btn sm ${c?'ghost':'danger'}" data-contain="${esc(h.name)}">${c?'Release host':'Contain host'}</button>`}<button class="btn sm ghost" data-go="heatmap">View heatmap</button></div></div>`}).join('')}</div>`};

views.heatmap=()=>{
 const r=S.res;if(!r)return noRes();
 return `<div class="ph"><div><h2>MITRE ATT&amp;CK Tactic &times; Host Heatmap</h2><p>14 Enterprise ATT&amp;CK tactics across monitored hosts. Click any active cell to inspect mapped alerts.</p></div></div>
 <div class="panel hm"><table><thead><tr><th style="color:var(--cyan)">Host / Tactic</th>${TACTICS.map(t=>`<th>${t}</th>`).join('')}</tr></thead><tbody>${r.hosts.map(h=>`<tr><td class="mono" style="font-weight:700">${esc(h.name)}</td>${TACTICS.map(t=>{const n=(r.matrix[h.name][t]||[]).length;return `<td class="c ${n>=2?'a2':n?'a1':''}" ${n?`data-h="${esc(h.name)}" data-t="${t}" tabindex="0"`:''}>${n}</td>`}).join('')}</tr>`).join('')}</tbody></table></div>
 <div id="hmDetail"></div>`};

views.files=()=>{
 const names=Object.keys(S.files);const cur=S.curFile&&S.files[S.curFile]!=null?S.curFile:names[0];S.curFile=cur;
 return `<div class="ph"><div><h2>Telemetry &amp; Rule Data Files</h2><p style="color:var(--green)">Note: edits take effect the next time you load the file (or click Apply &amp; Re-run).</p></div>
 <div class="toolbar"><label class="tog am"><input type="checkbox" id="tBad" ${S.useBad?'checked':''}>Use events_bad.csv</label><label class="tog rd"><input type="checkbox" id="tMiss" ${S.missing?'checked':''}>Simulate missing file</label><button class="btn sm" id="apply">Apply &amp; re-run engine</button></div></div>
 <div class="files"><div class="panel"><h3 style="color:var(--mute);font-size:10.5px">SOC data directory</h3><div class="fl">${names.map(n=>`<button data-file="${n}" class="${n===cur?'on':''}">${ico('layers')}${n}</button>`).join('')}</div><button class="btn sm ghost" id="resetF" style="margin-top:14px;width:100%">Reset all files to defaults</button></div>
 <div class="panel"><div style="display:flex;justify-content:space-between;margin-bottom:10px" class="mono"><span style="color:var(--cyan)">Editing: ${cur}</span><span style="color:var(--mute)" id="lc"></span></div><div class="editor"><div class="gut" id="gut"></div><textarea class="ta" id="ta" spellcheck="false" aria-label="File contents"></textarea></div>
 ${S.skipped&&S.skipped.length?`<p class="mini" style="margin-top:12px;color:var(--amber)">Last run skipped ${S.skipped.length} bad line(s): ${S.skipped.map(e=>'line '+e.line+' ('+esc(e.reason)+')').join('; ')}</p>`:''}</div></div>`};

views.security=()=>{
 const u=store.get('th_users',{})[session.u]||{};
 return `<div class="ph"><div><h2>Security Center</h2><p>Session, credentials and tamper-evident audit trail</p></div></div>
 <div class="grid g3">
  <div class="panel"><h3 style="color:var(--cyan)">${ico('lock')} Current session</h3><dl class="kv"><dt>Operator</dt><dd class="mono">${esc(session.u)}</dd><dt>Session ID</dt><dd class="mono">${esc(session.fp)}&hellip;</dd><dt>Signed in</dt><dd>${new Date(session.start).toLocaleTimeString()}</dd><dt>Second factor</dt><dd>${esc(session.how)}</dd><dt>Idle timeout</dt><dd class="mono" id="idleLeft">--</dd></dl><button class="btn sm danger" id="so2">Sign out now</button></div>
  <div class="panel"><h3 style="color:var(--green)">${ico('check')} Credential posture</h3><dl class="kv"><dt>Hashing</dt><dd>PBKDF2-SHA256, ${u.iter||ITER} rounds</dd><dt>Salt</dt><dd class="mono">${esc((u.salt||'').slice(0,12))}&hellip; (unique)</dd><dt>2FA</dt><dd>TOTP, 30 s step, replay-protected</dd><dt>Recovery</dt><dd>${(u.rec||[]).length} unused code(s)</dd><dt>Created</dt><dd>${u.created?new Date(u.created).toLocaleDateString():'-'}</dd><dt>Storage</dt><dd id="cloudRow"></dd></dl></div>
  <div class="panel"><h3 style="color:var(--violet)">${ico('shield')} Change password</h3><form id="fPw" autocomplete="off"><label class="fld"><span>Current password</span><input class="inp" id="pw0" type="password" autocomplete="current-password"></label><label class="fld"><span>New password</span><input class="inp" id="pw1" type="password" autocomplete="new-password"></label><div id="pwMsg" class="mini" style="min-height:18px"></div><button class="btn sm" type="submit">Update password</button></form></div></div>
 <div class="panel" style="margin-top:16px"><h3>${ico('layers')} Audit log <span style="flex:1"></span><button class="btn sm ghost" id="vchain">Verify chain integrity</button></h3><div id="chainRes" class="mini"></div><div class="tbl-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>User</th><th>Detail</th><th>Hash</th></tr></thead><tbody id="alog"></tbody></table></div></div>`};
views.console=()=>`<div class="ph"><div><h2>Interactive SOC Terminal Simulator</h2><p>Menu-driven C++ / SOC console logic running live in browser memory</p></div><div class="qk" id="qk">${[1,2,3,4,5,6,7,8,9].map(n=>`<button data-q="${n}">Choice ${n}</button>`).join('')}</div></div>
 <div class="term"><div class="term-bar"><span class="tl-dots"><i style="background:#ff5f57"></i><i style="background:#febc2e"></i><i style="background:#28c840"></i></span><span class="mono" style="font-size:12px">threat_hunter.exe &mdash; SOC Interactive Console</span><span style="flex:1"></span><span class="mono" style="font-size:11px;color:var(--green)" id="cstate"></span><button class="btn sm danger" data-go="overview">&larr; Exit console</button></div><div class="term-body" id="tout" tabindex="0"></div><div class="term-in"><b id="cprompt">Enter choice (1-10):</b><input id="tin" autocomplete="off" spellcheck="false" aria-label="Console input" placeholder="Type command and press Enter..."></div></div>`;
views.tests=()=>`<div class="ph"><div><h2>Automated Engine Verification Suite</h2><p>Validates edge cases, custom sorting, binary/linear search, and bad-line telemetry parsing</p></div><button class="btn sm" id="runT" style="padding:13px 22px">&#9654; Run all tests</button></div>
 <div class="panel"><div style="display:flex;justify-content:space-between" class="mono"><span style="color:var(--mute);font-size:11px;letter-spacing:.1em">TEST EXECUTION PROGRESS</span><span style="color:var(--green)" id="tp">0%</span></div><div class="bar" style="margin-top:10px"><i id="tbar"></i></div></div>
 <div class="panel" style="margin-top:16px;padding:6px"><div class="tbl-wrap"><table><thead><tr><th>ID</th><th>Test case</th><th>Category</th><th>Assertion output</th><th>Status</th></tr></thead><tbody>${TESTS.map(t=>`<tr id="r-${t.id}"><td class="tech" style="color:var(--cyan)">${t.id}</td><td style="white-space:normal;min-width:260px"><b>${t.name}</b><div style="color:var(--mute);font-size:12px">${t.desc}</div></td><td class="tech">${t.cat}</td><td class="mono" id="o-${t.id}" style="white-space:normal;min-width:200px;color:var(--mute)">Ready to execute</td><td><span class="pill tc-n" id="s-${t.id}">PENDING</span></td></tr>`).join('')}</tbody></table></div></div>`;
/* ======================= ROUTER & SHELL ======================= */
const PAGES=[['overview','Overview'],['dashboard','Dashboard'],['console','Console'],['alerts','Alerts'],['hosts','Hosts'],['heatmap','MITRE Heatmap'],['files','Files'],['tests','Tests'],['security','Security']];
function enterApp(){
 loadFiles();rerun();CON=null;lastAct=Date.now();
 $('#uname').textContent=session.u;
 $('#links').innerHTML=PAGES.map(p=>`<button data-go="${p[0]}">${p[1]}</button>`).join('');
 tickClock();clearInterval(clockT);clockT=setInterval(tickClock,1000);clearInterval(idleT);idleT=setInterval(idleCheck,1000);
 const h=(location.hash||'').slice(1);show(PAGES.some(p=>p[0]===h)?h:'overview');
}
function tickClock(){$('#clock').textContent=new Date().toLocaleTimeString();const el=$('#idleLeft');if(el&&session){const left=Math.max(0,IDLE_MS-(Date.now()-lastAct));el.textContent=Math.floor(left/60000)+'m '+String(Math.floor(left/1000)%60).padStart(2,'0')+'s'}}
function go(p){try{if(location.hash!=='#'+p)history.replaceState(null,'','#'+p)}catch(e){}show(p)}
window.addEventListener('hashchange',()=>{if(!session)return;const h=location.hash.slice(1);if(PAGES.some(p=>p[0]===h)&&h!==S.page)show(h)});
let destroy=null;
function show(p,keep){
 if(!session)return;if(destroy){destroy();destroy=null}
 S.page=p;$$('#links button').forEach(b=>b.classList.toggle('on',b.dataset.go===p));
 const v=$('#view');const y=keep?scrollY:0;S.noAnim=!!keep;v.classList.toggle('noanim',!!keep);
 v.innerHTML=views[p]();
 afterRender(p,v);animateIn(v);if(!keep){wipe();const hh=$('.ph h2',v);if(hh)scramble(hh,hh.textContent,650)}if(!keep)scrollTo(0,0);else scrollTo(0,y);
}
function afterRender(p,v){
 if(p==='alerts'){
  const re=()=>{$('#atb').innerHTML=alertRows(filteredAlerts())};
  $('#fq').addEventListener('input',e=>{S.filter.q=e.target.value;re()});$('#fs').addEventListener('change',e=>{S.filter.sev=e.target.value;re()});$('#fo').addEventListener('change',e=>{S.filter.sort=e.target.value;re()});
  $('#rep').addEventListener('click',openReport);
 }
 if(p==='files')wireFiles();
 if(p==='security')wireSecurity();
 if(p==='console')wireConsole();
 if(p==='tests')$('#runT').addEventListener('click',runTests);
}
document.addEventListener('click',e=>{
 const g=e.target.closest('[data-go]');if(g){go(g.dataset.go);return}
 const lv=e.target.closest('[data-live]');if(lv){toggleLive();return}
 const al=e.target.closest('[data-alert]');if(al){openAlert(S.res.alerts[+al.dataset.alert]);return}
 const tr=e.target.closest('#atb tr[data-key]');if(tr){const a=S.res.alerts.find(x=>`${x.time}|${x.host}|${x.rule}|${x.user}`===tr.dataset.key);if(a)openAlert(a);return}
 const rs=e.target.closest('[data-restore]');if(rs){removeWhitelist(rs.dataset.restore);return}
 const ct=e.target.closest('[data-contain]');if(ct){containHost(ct,ct.dataset.contain);return}
 const hm=e.target.closest('td[data-h]');if(hm){heatDetail(hm.dataset.h,hm.dataset.t);return}
});
document.addEventListener('keydown',e=>{if((e.key==='Enter'||e.key===' ')&&e.target.matches('[data-alert],#atb tr,td[data-h]')){e.preventDefault();e.target.click()}if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&session){e.preventDefault();openPalette()}if(e.key==='Escape'){closeDrawer();closeModal()}});
$('#logout').addEventListener('click',()=>logout());
$('#palBtn').addEventListener('click',openPalette);

/* idle timeout */
['pointerdown','keydown','pointermove','scroll'].forEach(ev=>addEventListener(ev,()=>{if(session&&!warnOpen)lastAct=Date.now()},{passive:true}));
function idleCheck(){if(!session)return;const idle=Date.now()-lastAct;
 if(idle>=IDLE_MS){warnOpen=false;logout('timeout');return}
 if(idle>=IDLE_MS-WARN_MS&&!warnOpen){warnOpen=true;showModal(`<h3>Still there?</h3><p class="mini" style="margin:10px 0 16px">For your security this session ends in <b id="wl" style="color:var(--amber)">30</b> seconds.</p><button class="btn sm" id="stay">Stay signed in</button>`);$('#stay').addEventListener('click',()=>{warnOpen=false;lastAct=Date.now();closeModal()})}
 if(warnOpen){const w=$('#wl');if(w)w.textContent=Math.max(0,Math.ceil((IDLE_MS-idle)/1000))}}

/* drawer, modal, palette */
function closeDrawer(){$('#drawer').classList.remove('open');$('#scrim').classList.remove('open')}
$('#scrim').addEventListener('click',closeDrawer);
function showModal(html,cls=''){const m=$('#modal');m.hidden=false;m.className='modal';m.innerHTML=`<div class="box ${cls}">${html}</div>`;m.onclick=e=>{if(e.target===m&&!warnOpen)closeModal()}}
function closeModal(){const m=$('#modal');m.hidden=true;m.innerHTML=''}
function openAlert(a){if(!a)return;const t=a.tech.split('.');const url='https://attack.mitre.org/techniques/'+t[0]+(t[1]?'/'+t[1]:'')+'/';const d=$('#drawer');
 d.innerHTML=`<span class="pill sev-${a.sev}">${a.sev}</span><h3>${esc(a.desc)}</h3><dl class="kv"><dt>Host</dt><dd class="mono" style="color:var(--cyan)">${esc(a.host)}</dd><dt>Time</dt><dd class="mono">${esc(a.time)}</dd><dt>User</dt><dd class="mono" style="color:var(--green)">${esc(a.user)}</dd><dt>Rule</dt><dd class="mono">${a.rule}</dd><dt>Technique</dt><dd class="mono"><a href="${url}" target="_blank" rel="noopener">${esc(a.tech)}</a></dd><dt>Tactic</dt><dd>${esc(a.tactic)}</dd><dt>Risk points</dt><dd>+${a.pts}</dd></dl>
 <div class="mono" style="font-size:10.5px;color:var(--mute);letter-spacing:.1em">RAW TELEMETRY</div><pre class="raw">${esc(a.time)} ${esc(a.host)} ${esc(a.src)} ID=${a.eid} user=${esc(a.user)}\n${esc(a.msg)}</pre>
 <div class="mono" style="font-size:10.5px;color:var(--mute);letter-spacing:.1em">RECOMMENDED RESPONSE</div><p style="margin:6px 0 18px">${esc(RECS[a.tactic]||'Review the event in context and escalate if it is not expected.')}</p>
 <div class="actions"><button class="btn sm" id="dWl">Mark as benign (whitelist ${esc(a.user)} for rule ${a.rule})</button><button class="btn sm ghost" id="dX">Close</button></div>`;
 d.classList.add('open');$('#scrim').classList.add('open');$('#dX').onclick=closeDrawer;$('#dWl').onclick=()=>{addWhitelist(a.user,a.rule);closeDrawer()}}
function addWhitelist(user,rule){const line=`${user},${rule}`;if(!parseWhitelist(S.files['whitelist.txt']).some(w=>w.user===user&&w.rule===rule)){S.files['whitelist.txt']+=(S.files['whitelist.txt'].endsWith('\n')?'':'\n')+line;saveFiles();audit('WHITELIST_ADD',session.u,line)}rerun();show(S.page,true);toast(`Whitelisted ${user} for rule ${rule}`,'g')}
function removeWhitelist(line){const [u,r]=line.split(',');S.files['whitelist.txt']=S.files['whitelist.txt'].split('\n').filter(l=>{const p=l.trim().split(',');return !(p[0]===u&&p[1]===r)}).join('\n');saveFiles();audit('WHITELIST_REMOVE',session.u,line);rerun();show(S.page,true);toast('Alerting restored','g')}
function containHost(btn,name){if(S.contained.has(name)){S.contained.delete(name);audit('HOST_RELEASED',session.u,name);toast(name+' released from containment','g');show(S.page,true);return}
 if(btn.dataset.arm){S.contained.add(name);audit('HOST_CONTAINED',session.u,name);toast(name+' contained (simulated network isolation)','w');show(S.page,true);return}
 btn.dataset.arm=1;btn.textContent='Confirm containment?';setTimeout(()=>{if(btn.isConnected){delete btn.dataset.arm;btn.textContent='Contain host'}},3500)}
function heatDetail(h,t){const list=(S.res.matrix[h]||{})[t]||[];$('#hmDetail').innerHTML=`<div class="panel" style="margin-top:16px"><h3 style="color:var(--cyan)">${esc(h)} &middot; ${esc(t)} (${list.length})</h3><div class="feed">${list.map(a=>`<div class="frow" data-alert="${S.res.alerts.indexOf(a)}" tabindex="0" role="button"><span class="pill sev-${a.sev}">${a.sev}</span><span class="mono">${esc(a.time)}</span><span class="mono" style="color:#b9a8ff">${esc(a.tech)}</span><span>${esc(a.desc)}</span><span class="sp"></span><span class="mono">user: ${esc(a.user)}</span></div>`).join('')}</div></div>`;$('#hmDetail').scrollIntoView({behavior:REDUCED?'auto':'smooth',block:'nearest'})}
function openReport(){const txt=buildReport(S.res,{events:S.counts.events,rules:S.counts.rules});showModal(`<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px"><h3 style="font-size:16px">Incident report</h3><div class="toolbar"><button class="btn sm" id="cpRep">Copy report</button><button class="btn sm ghost" id="xRep">Close</button></div></div><textarea class="inp mono sel-copy" readonly rows="18" style="font-size:12px;white-space:pre">${esc(txt)}</textarea><p class="mini" style="margin-top:8px">Downloads are blocked inside this page, so copy the text and paste it into your document.</p>`);$('#cpRep').onclick=()=>copyText(txt);$('#xRep').onclick=closeModal;audit('REPORT_EXPORT',session.u,'')}
function openPalette(){const items=PAGES.map(p=>({l:'Go to '+p[1],k:p[0],f:()=>go(p[0])})).concat([{l:S.liveOn?'Stop live stream':'Start live stream',k:'live',f:toggleLive},{l:'Export incident report',k:'report',f:()=>S.res&&openReport()},{l:'Sign out',k:'logout',f:()=>logout()}]);let sel=0,list=items;
 showModal(`<div class="pal"><input id="pq" placeholder="Type a command or page..." autocomplete="off" aria-label="Command palette"><div id="pl"></div></div>`);const draw=()=>{$('#pl').innerHTML=list.map((x,i)=>`<button data-i="${i}" class="${i===sel?'on':''}"><span>${x.l}</span><span class="kbd">${x.k}</span></button>`).join('')||'<p class="mini">No matches</p>'};draw();
 const q=$('#pq');q.focus();q.addEventListener('input',()=>{list=items.filter(x=>x.l.toLowerCase().includes(q.value.toLowerCase()));sel=0;draw()});
 q.addEventListener('keydown',e=>{if(e.key==='ArrowDown'){sel=Math.min(list.length-1,sel+1);draw();e.preventDefault()}else if(e.key==='ArrowUp'){sel=Math.max(0,sel-1);draw();e.preventDefault()}else if(e.key==='Enter'&&list[sel]){closeModal();list[sel].f()}});
 $('#pl').addEventListener('click',e=>{const b=e.target.closest('button');if(b){const f=list[+b.dataset.i].f;closeModal();f()}})}

/* live telemetry stream */
const LIVE_POOL=[
 ['win10-pc','sysmon',10,'student','mimikatz.exe sekurlsa::logonpasswords'],['hr-laptop','security',4688,'ali','psexec.exe \\\\fin-srv cmd.exe'],['ubuntu-srv','auditd',2,'root','apt upgrade'],
 ['hr-laptop','security',4698,'ali','task SyncHelper created'],['win10-pc','security',4688,'student','net user /domain'],['dc-01','security',4720,'svc-temp','user helpdesk2 created'],
 ['dc-01','sysmon',1,'svc-temp','powershell.exe -enc SQBFAFgA'],['dc-01','security',1102,'svc-temp','audit log cleared'],['ubuntu-srv','sysmon',3,'www-data','curl connect 185.220.101.4:443']];
function pushLive(){const p=LIVE_POOL[Math.floor(Math.random()*LIVE_POOL.length)];S.liveClock+=20+Math.floor(Math.random()*90);const s=S.liveClock,t=[Math.floor(s/3600),Math.floor(s/60)%60,s%60].map(n=>String(n).padStart(2,'0')).join(':');
 S.live.push({line:0,time:t,host:p[0],src:p[1],eid:p[2],user:p[3],msg:p[4],live:true});const before=S.res?S.res.alerts.length:0;rerun();
 if(S.res&&S.res.alerts.length>before){const a=S.res.alerts.find(x=>x.live&&x.time===t);if(a)toast(`${a.sev}: ${a.desc} on ${a.host}`,a.sev==='CRITICAL'||a.sev==='HIGH'?'e':'w')}
 if(['overview','dashboard','alerts','hosts','heatmap'].includes(S.page)&&!$('#drawer').classList.contains('open')&&$('#modal').hidden)show(S.page,true)}
function toggleLive(){S.liveOn?stopLive():startLive();if(session&&['overview','dashboard'].includes(S.page))show(S.page,true)}
function startLive(){S.liveOn=true;audit('LIVE_STREAM_ON',session.u,'');toast('Live telemetry stream started','g');liveT=setInterval(pushLive,3500)}
function stopLive(){S.liveOn=false;clearInterval(liveT);liveT=null}

/* ======================= FILES / SECURITY WIRING ======================= */
function wireFiles(){
 const ta=$('#ta'),gut=$('#gut'),lc=$('#lc');const paint=()=>{const n=ta.value.split('\n').length;gut.textContent=Array.from({length:n},(_,i)=>i+1).join('\n');lc.textContent=n+' lines'};
 const shownText=()=>S.curFile==='events.csv'&&S.useBad?BAD_EVENTS:S.files[S.curFile];
 ta.value=shownText();paint();ta.addEventListener('input',()=>{S.files[S.curFile]=ta.value;saveFiles();paint()});ta.addEventListener('scroll',()=>{gut.scrollTop=ta.scrollTop});
 $$('[data-file]').forEach(b=>b.addEventListener('click',()=>{S.curFile=b.dataset.file;show('files')}));
 $('#tBad').addEventListener('change',e=>{S.useBad=e.target.checked;show('files')});$('#tMiss').addEventListener('change',e=>{S.missing=e.target.checked});
 $('#apply').addEventListener('click',()=>{S.live=[];rerun();audit('ENGINE_RERUN',session.u,'bad='+S.useBad+' missing='+S.missing);if(S.err)toast(S.err.message,'e');else toast(`Engine re-run: ${S.res.alerts.length} alerts, ${S.skipped.length} bad line(s) skipped`,'g');show('files')});
 $('#resetF').addEventListener('click',()=>{S.files=Object.assign({},DEFAULTS);saveFiles();S.useBad=false;S.missing=false;rerun();toast('Files reset to defaults','g');show('files')});
}
async function wireSecurity(){
 const render=async()=>{const log=store.get('th_audit',[]).slice().reverse();$('#alog').innerHTML=log.map(e=>`<tr><td class="mono">${new Date(e.t).toLocaleTimeString()}</td><td><span class="pill ${/FAIL|BLOCK|TIMEOUT/.test(e.ev)?'sev-HIGH':/SUCCESS|CREATED/.test(e.ev)?'st-monitored':'sev-LOW'}">${esc(e.ev)}</span></td><td class="usr">${esc(e.u)}</td><td style="white-space:normal">${esc(e.d)}</td><td class="mono" style="color:var(--mute)">${esc(e.h.slice(0,10))}&hellip;</td></tr>`).join('')};
 await auditQ;render();paintCloud();
 $('#so2').addEventListener('click',()=>logout());
 $('#vchain').addEventListener('click',async()=>{const r=await verifyChain();$('#chainRes').innerHTML=r.ok?`<span style="color:var(--green)">Chain intact. ${r.n} entries verified, each linked to the hash before it.</span>`:`<span style="color:var(--red)">Chain broken at entry ${r.at+1}. The log was modified.</span>`});
 $('#fPw').addEventListener('submit',async e=>{e.preventDefault();const out=$('#pwMsg'),users=store.get('th_users',{}),rec=users[session.u];const p0=$('#pw0').value,p1=$('#pw1').value;out.style.color='var(--red)';
  if(!Object.values(pwChecks(p1,session.u)).every(Boolean)){out.textContent='New password needs 12+ characters with upper, lower, digit and symbol.';return}
  const h=await pbkdf2(p0,unhex(rec.salt),rec.iter);if(!ct(h,rec.hash)){out.textContent='Current password is incorrect.';audit('PW_CHANGE_FAIL',session.u,'');return}
  const salt=rnd(16);rec.salt=hex(salt);rec.iter=ITER;rec.hash=await pbkdf2(p1,salt,ITER);saveUsers(users);audit('PW_CHANGED',session.u,'new salt issued');out.style.color='var(--green)';out.textContent='Password updated with a fresh salt.';$('#pw0').value=$('#pw1').value='';await auditQ;render()})}

/* ======================= CONSOLE ======================= */
let CON=null;
function conReset(){CON={mode:'menu',ev:null,ru:null,wl:null,res:null,tmp:null}}
function wireConsole(){
 const o=$('#tout');
 if(!CON){conReset();CONLOG=[];print('Microsoft Windows / SOC Shell [Version 10.0.26100]','d');print('(c) Air University Islamabad - CS-111 Threat Hunter Simulator.','d');menu()}
 else{CONLOG.forEach(l=>{const d=document.createElement('div');d.className='ln '+l[1];d.textContent=l[0];o.appendChild(d)});o.scrollTop=o.scrollHeight;prompt1(CON.prompt)}
 const inp=$('#tin');inp.focus();inp.addEventListener('keydown',e=>{if(e.key==='Enter'){const v=inp.value;inp.value='';handle(v.trim())}});
 $('#qk').addEventListener('click',e=>{const b=e.target.closest('[data-q]');if(b)handle(b.dataset.q)});o.addEventListener('click',()=>inp.focus());
 conState();
}
let CONLOG=[];
function print(t,cls=''){CONLOG.push([t,cls]);const o=$('#tout');if(o){const d=document.createElement('div');d.className='ln '+cls;d.textContent=t;o.appendChild(d);o.scrollTop=o.scrollHeight}}
function conState(){const el=$('#cstate');if(!el||!CON)return;const s=[CON.ev?'EVENTS_LOADED':'NO_EVENTS',CON.ru?'RULES_LOADED':'NO_RULES'];if(CON.res)s.push('DETECTED');el.textContent='STATE: '+s.join(' | ')}
function menu(){['='.repeat(44),'Endpoint Threat Hunter & MITRE ATT&CK Mapper','Simulation - all data is invented','='.repeat(44),'MAIN MENU','1 Load events','2 Load rules and whitelist','3 Run detection','4 Show alerts (sorted)','5 Search','6 Host risk and attack chain','7 Tactic x host heatmap','8 Manage whitelist','9 Export report','10 Exit'].forEach((l,i)=>print(l,i<4?'d':''));prompt1('Enter choice (1-10):')}
function prompt1(p){const el=$('#cprompt');if(el)el.textContent=p;CON.prompt=p}
function handle(line){
 print(`${CON.prompt} ${line}`,'c');
 const m=CON.mode;
 if(m==='menu'){const n=/^\d+$/.test(line)?+line:NaN;if(!(n>=1&&n<=10)){print(`Invalid input "${line}". Please enter a number from 1 to 10.`,'e');return prompt1('Enter choice (1-10):')}return choice(n)}
 if(m==='search'){if(line==='1'){CON.mode='kw';return prompt1('Keyword:')}if(line==='2'){CON.mode='rid';return prompt1('Rule ID:')}print('Enter 1 or 2.','e');return prompt1('Search type (1 keyword, 2 rule id):')}
 if(m==='kw'){const r=linearSearch(CON.ev.events,line);print(r.length?`Linear search found ${r.length} event(s):`:`Linear search: "${line}" not found.`,r.length?'':'w');r.forEach(e=>print(`  ${e.time} ${e.host} ${e.src} ID=${e.eid} ${e.user} ${e.msg}`));return back()}
 if(m==='rid'){if(!/^\d+$/.test(line)){print('Rule ID must be numeric.','e');return back()}const r=binarySearchRule(CON.ru.rules,+line);print(r?`Binary search found rule ${r.id}: ${r.desc} (${r.tech}, ${r.tactic}, ${r.sev})`:`Binary search: rule ${line} not found.`,r?'':'w');return back()}
 if(m==='wl'){if(line==='1'){CON.wl.forEach(w=>print(`  ${w.user} -> rule ${w.rule}`));if(!CON.wl.length)print('  (empty)','d');return back()}if(line==='2'){CON.mode='wlu';return prompt1('User:')}if(line==='3'){CON.mode='wlr';return prompt1('Remove entry number:')}print('Enter 1, 2 or 3.','e');return prompt1('Whitelist: 1 list, 2 add, 3 remove:')}
 if(m==='wlu'){if(!line){print('User cannot be empty.','e');return back()}CON.tmp=line;CON.mode='wla';return prompt1('Rule ID:')}
 if(m==='wla'){if(!/^\d+$/.test(line)){print('Rule ID must be numeric.','e');return back()}CON.wl.push({user:CON.tmp,rule:+line});print(`Added ${CON.tmp} -> ${line}. Re-run detection (3) to apply.`);CON.res=null;conState();return back()}
 if(m==='wlr'){const i=+line-1;if(!(i>=0&&i<CON.wl.length)){print('No such entry.','e');return back()}const w=CON.wl.splice(i,1)[0];print(`Removed ${w.user} -> ${w.rule}.`);CON.res=null;conState();return back()}
}
function back(){CON.mode='menu';print('');menu()}
function need(a,b){if(a&&!CON.ev){print('Load events first (choice 1).','e');return false}if(b&&!CON.ru){print('Load rules and whitelist first (choice 2).','e');return false}return true}
function choice(n){
 if(n===1){try{const r=parseEvents(readFile('events.csv'));CON.ev=r;print(`Loaded ${r.events.length} valid event(s).`);r.errors.forEach(e=>print(`  Skipping line ${e.line}: ${e.reason}`,'w'))}catch(e){print('Error: '+e.message,'e')}}
 else if(n===2){try{const r=parseRules(readFile('rules.txt'));CON.ru=r;CON.wl=parseWhitelist(readFile('whitelist.txt'));print(`Loaded ${r.rules.length} rule(s) and ${CON.wl.length} whitelist entr${CON.wl.length===1?'y':'ies'}.`);r.errors.forEach(e=>print(`  Skipping rule line ${e.line}: ${e.reason}`,'w'))}catch(e){print('Error: '+e.message,'e')}}
 else if(n===3){if(!need(1,1))return back();CON.res=runEngine(CON.ev.events,CON.ru.rules,CON.wl);print(`Detection complete: ${CON.res.alerts.length} alert(s) raised, ${CON.res.suppressed.length} suppressed by whitelist.`)}
 else if(n===4){if(!CON.res){print('Run detection first (choice 3).','e');return back()}CON.res.alerts.forEach(a=>print(`[${a.sev.padEnd(8)}] ${a.time} ${a.host.padEnd(11)} ${a.tech.padEnd(10)} ${a.tactic} - ${a.desc} (user ${a.user})`,a.sev==='CRITICAL'?'e':a.sev==='HIGH'?'w':''));if(!CON.res.alerts.length)print('No alerts.','d')}
 else if(n===5){if(!need(1,1))return back();CON.mode='search';return prompt1('Search type (1 keyword, 2 rule id):')}
 else if(n===6){if(!CON.res){print('Run detection first (choice 3).','e');return back()}CON.res.hosts.forEach(h=>{print(`${h.name.padEnd(12)} score ${String(h.score).padStart(3)}  ${h.status}`,h.status==='ISOLATE'?'e':h.status==='INVESTIGATE'?'w':'');if(h.chain)print(`  ATTACK CHAIN: ${h.tactics.join(' -> ')}`,'e')})}
 else if(n===7){if(!CON.res){print('Run detection first (choice 3).','e');return back()}const short=t=>t.slice(0,4);print('HOST'.padEnd(12)+TACTICS.map(short).join(' '));CON.res.hosts.forEach(h=>print(h.name.padEnd(12)+TACTICS.map(t=>String((CON.res.matrix[h.name][t]||[]).length).padStart(4)).join(' ')))}
 else if(n===8){if(!need(0,1))return back();CON.mode='wl';return prompt1('Whitelist: 1 list, 2 add, 3 remove:')}
 else if(n===9){if(!CON.res){print('Run detection first (choice 3).','e');return back()}print(buildReport(CON.res,{events:CON.ev.events.length,rules:CON.ru.rules.length}))}
 else if(n===10){print('Goodbye. Returning to overview...','d');setTimeout(()=>go('overview'),500);return}
 conState();back();
}

/* ======================= TESTS ======================= */
const parseMenu=(s,lo,hi)=>{s=String(s).trim();if(!/^\d+$/.test(s))return null;const n=+s;return n>=lo&&n<=hi?n:null};
const T0=()=>{const ev=parseEvents(DEFAULTS['events.csv']),ru=parseRules(DEFAULTS['rules.txt']),wl=parseWhitelist(DEFAULTS['whitelist.txt']);return{ev,ru,wl,res:runEngine(ev.events,ru.rules,wl)}};
const TESTS=[
 {id:'TC-01',name:'Invalid Menu Input Validation',desc:'Rejects alphabetic strings ("abc") and out-of-range integers (99).',cat:'Input Guard',run(){const a=parseMenu('abc',1,10),b=parseMenu('99',1,10),c=parseMenu('4',1,10);return[a===null&&b===null&&c===4,'abc and 99 rejected, 4 accepted']}},
 {id:'TC-02',name:'Missing File Handling',desc:'Returns explicit ENOENT error when file loader simulates missing source.',cat:'File I/O',run(){const o=S.missing;S.missing=true;let code='none';try{readFile('events.csv')}catch(e){code=e.code}S.missing=o;return[code==='ENOENT','Loader threw '+code]}},
 {id:'TC-03',name:'Bad CSV Lines Skipped with Line Numbers',desc:'Skips malformed field count, invalid time "99:99:99", and non-numeric event_id.',cat:'Data Validation',run(){const r=parseEvents(BAD_EVENTS);const L=r.errors.map(e=>e.line).join(',');return[r.events.length===2&&L==='2,3,4','Kept '+r.events.length+', skipped lines '+L]}},
 {id:'TC-04',name:'Whitelist Suppression',desc:'Suppresses (it-admin, 100202) and increments suppressed counter to 1.',cat:'Suppression',run(){const t=T0(),s=t.res.suppressed;return[s.length===1&&s[0].user==='it-admin'&&s[0].rule===100202,'Suppressed '+s.length+' ('+(s[0]?s[0].user+','+s[0].rule:'none')+')']}},
 {id:'TC-05',name:'Multi-Tactic Attack Chain Detection',desc:'Flags win10-pc (score 20, ISOLATE) with 3 distinct tactics as ATTACK CHAIN.',cat:'Correlation',run(){const h=T0().res.hosts.find(x=>x.name==='win10-pc');return[h&&h.score===20&&h.status==='ISOLATE'&&h.chain&&h.tactics.length===3,`win10-pc score ${h.score}, ${h.status}, ${h.tactics.length} tactics`]}},
 {id:'TC-06',name:'Custom Severity & Time Sorting Order',desc:'Places CRITICAL 10:03:00 first, followed by HIGH alerts sorted chronologically.',cat:'Sorting',run(){const a=T0().res.alerts;const highs=a.filter(x=>x.sev==='HIGH').map(x=>x.time);const sorted=highs.slice().sort();return[a[0].sev==='CRITICAL'&&a[0].time==='10:03:00'&&highs.join()===sorted.join(),`First ${a[0].sev} ${a[0].time}; HIGH order ${highs.join(' ')}`]}},
 {id:'TC-07',name:'Linear & Binary Search (Found / Not Found)',desc:'Finds keyword "sudo" via linear search and Rule 100300 via binary search.',cat:'Algorithms',run(){const t=T0();const l1=linearSearch(t.ev.events,'sudo').length,l2=linearSearch(t.ev.events,'zzz').length,b1=binarySearchRule(t.ru.rules,100300),b2=binarySearchRule(t.ru.rules,999);return[l1===1&&l2===0&&!!b1&&b2===null,`linear ${l1}/${l2}, binary ${b1?'found':'miss'}/${b2?'found':'miss'}`]}},
 {id:'TC-08',name:'Empty File Graceful Handling',desc:'Handles 0-byte events.csv safely without crashing or NaN scores.',cat:'Edge Case',run(){const r=parseEvents('');const res=runEngine(r.events,parseRules(DEFAULTS['rules.txt']).rules,[]);const ok=res.alerts.length===0&&res.hosts.every(h=>Number.isFinite(h.score));return[ok,'0 events, 0 alerts, no NaN']}}];
async function runTests(){
 const btn=$('#runT');btn.disabled=true;let pass=0;$('#tbar').style.width='0';
 for(const t of TESTS){const s=$('#s-'+t.id),o=$('#o-'+t.id);s.className='pill tc-r';s.textContent='RUNNING';await new Promise(r=>setTimeout(r,REDUCED?10:320));let ok=false,txt='';try{[ok,txt]=t.run()}catch(e){txt='Exception: '+e.message}
  s.className='pill '+(ok?'tc-p':'tc-f');s.textContent=ok?'PASSED':'FAILED';o.style.color=ok?'var(--green)':'#ff8aa1';o.textContent=txt;if(ok)pass++;const done=TESTS.indexOf(t)+1;$('#tbar').style.width=(done/TESTS.length*100)+'%';$('#tp').textContent=Math.round(done/TESTS.length*100)+'%'}
 btn.disabled=false;audit('TESTS_RUN',session.u,pass+'/'+TESTS.length+' passed');toast(`${pass} of ${TESTS.length} tests passed`,pass===TESTS.length?'g':'e')}
/* ======================= EXTRA MOTION ======================= */
function scramble(el,text,dur=700){if(!el)return;if(REDUCED){el.textContent=text;return}const ch='\u2588\u2593\u2592\u2591<>/\\|#@$%&01';const t0=performance.now();(function f(t){const p=Math.min(1,(t-t0)/dur),n=Math.floor(p*text.length);let s='';for(let i=0;i<text.length;i++)s+=(i<n||text[i]===' ')?text[i]:ch[Math.floor(Math.random()*ch.length)];el.textContent=s;if(p<1)requestAnimationFrame(f);else el.textContent=text})(t0)}
function wipe(){if(REDUCED)return;const w=$('#wipe');w.classList.remove('go');void w.offsetWidth;w.classList.add('go')}
function grantOverlay(u,onMid){return new Promise(res=>{const o=document.createElement('div');o.id='grant';o.innerHTML=`<div class="g-in"><svg class="g-svg" viewBox="0 0 120 120" aria-hidden="true"><circle class="g-r" cx="60" cy="60" r="20"/><circle class="g-r r2" cx="60" cy="60" r="20"/><circle class="g-r r3" cx="60" cy="60" r="20"/><path class="g-s" d="M60 20l31 11v24c0 21-13 34-31 40-18-6-31-19-31-40V31z"/><path class="g-c" d="M44 60l11 11 21-24"/></svg><h2 id="gt"></h2><p>Identity verified. Opening the console for <b>${esc(u)}</b></p></div>`;document.body.appendChild(o);scramble($('#gt'),'ACCESS GRANTED',900);
 setTimeout(()=>{onMid();o.classList.add('out');setTimeout(()=>{o.remove();res()},520)},REDUCED?10:1800)})}
/* spotlight, tilt and ripple (event delegation) */
let spotRaf=0;
document.addEventListener('pointermove',e=>{if(REDUCED||spotRaf)return;spotRaf=requestAnimationFrame(()=>{spotRaf=0;const pn=e.target.closest&&e.target.closest('.panel');if(pn){const r=pn.getBoundingClientRect();pn.style.setProperty('--mx',(e.clientX-r.left)+'px');pn.style.setProperty('--my',(e.clientY-r.top)+'px')}
 const t=e.target.closest&&e.target.closest('.tilt3d');if(t){const r=t.getBoundingClientRect(),px=(e.clientX-r.left)/r.width-.5,py=(e.clientY-r.top)/r.height-.5;t.style.setProperty('--ty',(px*10).toFixed(1)+'deg');t.style.setProperty('--tx',(-py*10).toFixed(1)+'deg')}})});
document.addEventListener('pointerout',e=>{const t=e.target.closest&&e.target.closest('.tilt3d');if(t&&!t.contains(e.relatedTarget)){t.style.setProperty('--tx','0deg');t.style.setProperty('--ty','0deg')}});
document.addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('.btn');if(!b||REDUCED)return;const r=b.getBoundingClientRect(),s=Math.max(r.width,r.height)*2,sp=document.createElement('span');sp.className='ripple';sp.style.cssText=`width:${s}px;height:${s}px;left:${e.clientX-r.left-s/2}px;top:${e.clientY-r.top-s/2}px`;b.appendChild(sp);setTimeout(()=>sp.remove(),650)});
new MutationObserver(()=>{$$('#view .stat,#view .feat').forEach(x=>x.classList.add('tilt3d'))}).observe($('#view'),{childList:true});
/* simulated threat feed on the login screen */
(function(){const pool=[['bl','BLOCKED  185.220.101.4   brute-force on /login'],['ok','OK       T1059.001 encoded PowerShell flagged'],['bl','BLOCKED  45.155.205.9     credential stuffing'],['ok','OK       whitelist match it-admin / 100202'],['al','ALERT    T1070.001 audit log cleared (win10-pc)'],['bl','BLOCKED  honeypot field tripped by bot'],['ok','OK       TOTP replay rejected'],['al','ALERT    T1098 user added to sudo (ubuntu-srv)'],['ok','OK       PBKDF2 verify 210000 rounds'],['bl','BLOCKED  3 failures, lockout 15s'],['ok','OK       audit chain verified']];let i=0;const box=$('#fb');
 function add(){if(!box||$('#auth').hidden||document.hidden)return;const p=pool[i++%pool.length],d=document.createElement('div');d.className=p[0];d.textContent=new Date().toLocaleTimeString([], {hour12:false})+'  '+p[1];box.appendChild(d);while(box.children.length>6)box.firstChild.remove()}
 for(let k=0;k<4;k++)add();setInterval(add,1500)})();
