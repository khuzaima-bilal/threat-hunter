/* FAQ, footer and built-in assistant. Runs fully in the browser: no API key, nothing is sent anywhere. */
(()=>{
const FAQ=[
['What is Threat Hunter?','A learning SOC console that maps simulated endpoint alerts to MITRE ATT&CK tactics and techniques.','threat hunter project about website'],
['Is the threat data real?','No. All alerts, hosts and logs are simulated for practice.','data real simulated alerts fake'],
['How do I create an account?','Choose Create account, pick a username and a strong password (12+ characters with upper and lower case, a digit and a symbol), then save your 2FA key and recovery codes.','create account register signup password'],
['How does two-factor login work?','After your password, enter the 6-digit TOTP code from an authenticator app. A demo authenticator is shown for practice.','2fa two factor totp code otp authenticator'],
['I lost my authenticator. What now?','Use one of the one-time recovery codes you saved when you created the account.','lost recovery phone backup'],
['Why am I locked out?','Three wrong attempts lock the form, and the wait doubles after each further failure.','locked lockout wrong attempts wait'],
['Why was I signed out?','The session ends after 5 minutes without activity.','signed out logout timeout idle session'],
['Is it safe for real data?','No. The security checks run in your browser. A real system must enforce them on a server.','safe secure production server real']];
if(window.FIREBASE_CONFIG&&window.FIREBASE_CONFIG.apiKey){
  [[2,'Enter your email and a strong password, then click the verification link we email you.'],[3,'Sign-in needs a verified email address and your password.'],[4,'Choose “Forgot password?” and follow the reset link sent to your email.'],[5,'Too many failed attempts are temporarily blocked. Wait, or reset your password.']].forEach(([i,a])=>FAQ[i][1]=a);
  FAQ[3][0]='How is my account verified?';FAQ[4][0]='I forgot my password. What now?';
}
/* Knowledge: [answer, keywords] */
const KB=FAQ.map(f=>[f[1],f[2]]).concat([
['Pages: Overview, Dashboard, Console, Alerts, Hosts, MITRE Heatmap, Files, Tests and Security. Say “open alerts” to jump to one.','pages sections menu features navigate what can do'],
['Overview is the landing page of the console. It summarises the current detection run.','overview home summary'],
['Dashboard charts alerts by severity, the cumulative risk timeline and host risk scores.','dashboard charts graph timeline donut'],
['Alerts lists detections. You can search, filter by severity, sort, open an alert for details and generate a report.','alerts queue filter report export'],
['Hosts shows each endpoint with its risk score and status. You can contain a risky host.','hosts endpoint contain isolate containment'],
['The heatmap shows tactics against hosts. Click a coloured cell to see the alerts behind it.','heatmap matrix cell grid'],
['Files holds the inputs: events.csv (time,host,source,event_id,user,message), rules.txt (id|source|event_id|substring|severity|technique|tactic|description) and whitelist.txt (user,rule_id). Bad lines are skipped and reported.','files csv rules whitelist format upload edit events input parsing'],
['The Console is a menu-driven terminal simulator of the C++ SOC logic. Type a choice number or use the quick buttons.','console terminal command choice menu'],
['Tests runs the verification suite: edge cases, sorting, binary and linear search, and bad-line parsing. Press Run all tests.','test tests suite verify verification'],
['Security shows your session, password hashing, recovery codes, password change and the audit log. Verify chain integrity checks for tampering.','security session audit log chain integrity hash change password'],
['Risk points: LOW 1, MEDIUM 3, HIGH 5, CRITICAL 10. A host at 10 or more is INVESTIGATE, at 15 or more ISOLATE. Alerts across 3 or more tactics mark an attack chain.','score scoring points risk threshold calculated severity chain status'],
['The engine matches each event against rules by source, event ID and optional text, skips whitelisted user and rule pairs, then sorts alerts by severity and time (merge sort).','engine detection work works logic algorithm sort merge matching'],
['A whitelist entry suppresses one rule for one user, for example it-admin and rule 100202. Use it for approved activity only.','whitelist suppress suppressed false positive'],
['Passwords are hashed with PBKDF2-SHA256, 210,000 rounds and a unique salt. Recovery codes are stored as SHA-256 hashes.','pbkdf2 hashing hash salt stored encryption'],
['Lockout starts after 3 failures at 15 seconds and doubles each time, up to 5 minutes.','lockout duration long'],
['Press Ctrl K inside the console to search pages and commands. Escape closes pop-ups.','search shortcut keyboard palette ctrl'],
['It is built with HTML, CSS and vanilla JavaScript, with no build step.','technology tech stack built language javascript html code'],
['Designed by Syed Khuzaima Bilal and Abdullah Ansar.\nAbdullah\'s LinkedIn: linkedin.com/in/abdullah-ansar-91485037a\nAbdullah\'s email: abdullahansar483@gmail.com','who made designed developer author creator contact email linkedin khuzaima bilal abdullah'],
['MITRE ATT&CK is a public knowledge base of attacker tactics (the goal) and techniques (the method).','mitre attack attck framework tactic technique']]);
const TECH={'t1059.001':['powershell encoded','PowerShell abuse (Execution). Decode the command, check the parent process and network connections.'],
't1136.001':['account user created 4720','New local account (Persistence). Confirm there is a ticket; disable it if not.'],
't1053.005':['scheduled task 4698','Scheduled task (Persistence). Check what it runs, when, and who created it.'],
't1543.003':['service installed 7045','New Windows service (Persistence). Check the binary path and signature.'],
't1070.001':['cleared clearing 1102','Event log clearing (Defense Evasion). Treat the host as compromised and preserve remaining logs.'],
't1003.001':['lsass mimikatz dumping','LSASS credential dumping (Credential Access). Isolate the host and rotate credentials.'],
't1087.002':['domain discovery','Domain account discovery (Discovery). Check what the same user did next.'],
't1021.002':['psexec lateral','Remote execution over SMB or PsExec (Lateral Movement). Review logons on the target.'],
't1098':['usermod sudo privileged group','Account manipulation (Persistence). Verify the group change and revert it if unapproved.']};

const near=(a,b)=>{if(a===b||a===b+'s'||b===a+'s')return true;if(a.length<5||Math.abs(a.length-b.length)>1)return false;let i=0;while(a[i]===b[i])i++;const t=a.slice(i),u=b.slice(i);return t.slice(1)===u.slice(1)||t.slice(1)===u||t===u.slice(1)||(t[0]===u[1]&&t[1]===u[0]&&t.slice(2)===u.slice(2))};
const line=x=>`• ${x.time} ${x.host}: ${x.desc} (${x.sev}, ${x.tech})`;
const list=(t,a)=>a.length?t+'\n'+a.slice(0,8).map(line).join('\n')+(a.length>8?`\n…and ${a.length-8} more on the Alerts page.`:''):'No matching alerts in the current data.';
const hostInfo=h=>`${h.name}: ${h.score} risk points, ${hostStatus(h)}${h.chain?', attack chain detected':''}.\n${h.alerts.map(line).join('\n')||'No alerts.'}`;
let lastHost=null;
if(window.FIREBASE_CONFIG&&window.FIREBASE_CONFIG.apiKey){
  KB.forEach(k=>{if(/2fa|authenticator|pbkdf2|locked|lockout|register/.test(k[1]))k[0]='Accounts use your email. Create one, click the verification link, then sign in on any browser. Use “Forgot password?” to get a reset link by email.'});
}
KB.push(['Choose “Forgot password?” on the sign-in card to get a reset link by email. This needs email accounts to be set up in js/config.js.','forgot forget reset recover recovery email verification']);
const reply=q=>{
  const s=q.toLowerCase(),w=s.match(/[a-z0-9]+/g)||[],has=(...k)=>k.some(x=>w.includes(x));
  const res=session&&S.res;
  if(w.length<4&&has('hi','hello','salam','hey','aoa'))return 'Hello! Ask me about any page, your alerts and hosts, or a MITRE technique.';
  if(w.length<5&&has('thanks','thank','shukriya'))return 'You’re welcome.';
  if(has('open','goto','show','go')){
    const p=PAGES.find(p=>w.some(x=>near(x,p[0])));
    if(p&&(has('open','goto','go')||has('page'))){if(!session)return 'Sign in first, then I can open pages for you.';go(p[0]);return `Opened ${p[1]}.`}
  }
  const id=Object.keys(TECH).find(k=>s.includes(k)||s.includes(k.split('.')[0]));
  if(id)return `${id.toUpperCase()}: ${TECH[id][1]}${res?'\n\n'+list('In your data:',res.alerts.filter(x=>x.tech.toLowerCase()===id)):''}`;
  if(res){
    let h=res.hosts.find(h=>s.includes(h.name.toLowerCase())||w.includes(h.name.split('-')[0].toLowerCase()));
    if(!h&&lastHost&&has('it','its','that'))h=res.hosts.find(h=>h.name===lastHost);
    if(h){lastHost=h.name;return hostInfo(h)}
    if(has('worst','riskiest','highest','first','priority')&&res.hosts[0]){lastHost=res.hosts[0].name;return 'Start with the highest risk host.\n'+hostInfo(res.hosts[0])}
    const sev=SEV.find(v=>w.includes(v.toLowerCase()));
    if(sev&&!has('points','score','mean','means'))return list(sev+' alerts:',res.alerts.filter(x=>x.sev===sev));
    if(has('many','count','total','summary','status','report'))return `${res.alerts.length} alerts (${SEV.map(v=>res.counts[v]+' '+v.toLowerCase()).join(', ')}) across ${res.hosts.length} hosts. ${res.suppressed.length} suppressed by the whitelist.`;
    if(has('alerts','detections','threats')&&has('show','list','what','my','current'))return list('Current alerts:',res.alerts);
  }else if(has('my','current','worst','critical','alerts')&&!session&&has('show','list','my','worst','many'))return 'Sign in first. I only show alert and host data inside an authenticated session.';
  let best=null,top=0;
  Object.keys(TECH).forEach(k=>{const n=TECH[k][0].split(' ').filter(y=>w.some(x=>near(x,y))).length*1.5;if(n>top){top=n;best=`${k.toUpperCase()}: ${TECH[k][1]}`}});
  KB.forEach(([ans,keys])=>{const ks=keys.split(' ');const n=w.reduce((t,x)=>t+(x.length>2&&!['what','the','how','can','does','are','for','this','you'].includes(x)&&ks.some(y=>near(x,y))?(x.length>3?1:.6):0),0);if(n>top){top=n;best=ans}});
  if(has('triage','investigate','respond','incident'))return 'Triage: check severity, confirm the host and user, read the evidence, look for related alerts, then contain or close.';
  return best||'I can only answer questions about this website and its detections. Try “which host is worst?”, “explain T1070”, “how is risk scored?” or “open heatmap”.';
};
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text)e.textContent=text;return e};

const extra=()=>{
  const box=el('div','extra'),faq=el('section','faq');
  faq.appendChild(el('h2','','Frequently asked questions'));
  FAQ.forEach(([q,a])=>{const d=el('details');d.append(el('summary','',q),el('p','',a));faq.appendChild(d)});
  const foot=el('footer','credit');
  foot.innerHTML='<p>Designed by Syed Khuzaima Bilal and Abdullah Ansar</p><a href="https://www.linkedin.com/in/abdullah-ansar-91485037a" target="_blank" rel="noopener">linkedin.com/in/abdullah-ansar-91485037a</a><a href="mailto:abdullahansar483@gmail.com">abdullahansar483@gmail.com</a>';
  box.append(faq,foot);return box;
};
['#auth','#app'].forEach(s=>{const host=document.querySelector(s);if(host)host.appendChild(extra())});

const btn=el('button','ai-btn','AI Assistant'),panel=el('div','ai-panel'),log=el('div','ai-log'),chips=el('div','ai-chips'),row=el('div','ai-row'),input=el('input'),send=el('button','','Send');
btn.type=send.type='button';panel.hidden=true;btn.setAttribute('aria-expanded','false');
input.placeholder='Ask about this website';input.setAttribute('aria-label','Ask the assistant');log.setAttribute('aria-live','polite');
const say=(t,me)=>{const p=el('p',me?'me':'bot',t);log.appendChild(p);log.scrollTop=me?log.scrollHeight:p.offsetTop-log.offsetTop};
const ask=t=>{const q=(t||input.value).trim();if(!q)return;say(q,true);input.value='';const wait=el('p','bot','Thinking…');log.appendChild(wait);setTimeout(()=>{wait.remove();say(reply(q))},300)};
['Which host is worst?','Summary of alerts','How is risk scored?','Open heatmap'].forEach(t=>{const c=el('button','',t);c.type='button';c.onclick=()=>ask(t);chips.appendChild(c)});
send.onclick=()=>ask();
panel.addEventListener('keydown',e=>{e.stopPropagation();if(e.key==='Enter'&&e.target===input)ask();if(e.key==='Escape')toggle()});
function toggle(){panel.hidden=!panel.hidden;btn.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)input.focus()}
btn.onclick=toggle;
row.append(input,send);panel.append(log,chips,row);document.body.append(panel,btn);
/* wipe the chat when the session ends so alert data does not stay on screen */
new MutationObserver(()=>{if(document.querySelector('#app').hidden){log.textContent='';lastHost=null;say(hello)}}).observe(document.querySelector('#app'),{attributes:true,attributeFilter:['hidden']});
const hello='Hi, I’m the Threat Hunter assistant. Ask about any page, login, detections or MITRE ATT&CK.';
say(hello);
})();
