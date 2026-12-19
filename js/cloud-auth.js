/* Email accounts with verification and password reset (Firebase Authentication). Active only once js/config.js is filled in. */
(()=>{
const cfg=window.FIREBASE_CONFIG;
if(!cfg||!cfg.apiKey)return;
const old=document.querySelector('#card'),box=document.createElement('div');
box.className=old.className;
old.style.display='none';
old.after(box);
if(!window.firebase){box.textContent='The sign-in service could not load. Check your connection and reload.';return}
firebase.initializeApp(cfg);
const auth=firebase.auth();
box.innerHTML=`<h2 id="caT"></h2>
<form id="caF" novalidate>
<label class="fld"><span>Email</span><input class="inp" id="caE" type="email" autocomplete="email"></label>
<label class="fld" id="caPW"><span>Password</span><input class="inp" id="caP" type="password"></label>
<p id="caM" role="status"></p>
<button class="btn" id="caGo" type="submit"></button>
</form>
<p class="ca-links"><button type="button" data-m="in">Sign in</button><button type="button" data-m="up">Create account</button><button type="button" data-m="reset">Forgot password?</button></p>`;
const q=s=>box.querySelector(s),note=t=>q('#caM').textContent=t;
let mode='in';
const set=m=>{mode=m;note('');q('#caP').value='';
  q('#caT').textContent={in:'Operator sign in',up:'Create account',reset:'Recover your account'}[m];
  q('#caGo').textContent={in:'Sign in',up:'Create account',reset:'Email me a reset link'}[m];
  q('#caPW').hidden=m==='reset';
  q('#caP').autocomplete=m==='up'?'new-password':'current-password'};
box.querySelectorAll('[data-m]').forEach(b=>b.onclick=()=>set(b.dataset.m));
const ERR={'auth/invalid-credential':'Wrong email or password.','auth/invalid-email':'Enter a valid email address.','auth/email-already-in-use':'That email already has an account. Sign in or reset the password.','auth/weak-password':'Choose a stronger password.','auth/too-many-requests':'Too many attempts. Wait a while, then try again.','auth/unauthorized-domain':'Add this website’s domain in Firebase, under Authentication settings.','auth/network-request-failed':'No connection to the sign-in service.'};
q('#caF').onsubmit=async e=>{
  e.preventDefault();
  const email=q('#caE').value.trim(),pw=q('#caP').value;
  if(!email||(mode!=='reset'&&!pw))return note('Fill in every field.');
  if(mode==='up'&&!(pw.length>=12&&/[A-Z]/.test(pw)&&/[a-z]/.test(pw)&&/\d/.test(pw)&&/[^A-Za-z0-9]/.test(pw)))return note('Use 12+ characters with upper and lower case, a digit and a symbol.');
  q('#caGo').disabled=true;note('Please wait…');
  try{
    await auth.setPersistence(firebase.auth.Auth.Persistence.NONE);
    if(mode==='reset'){await auth.sendPasswordResetEmail(email);note('If that email has an account, a reset link is on its way. Check spam too.')}
    else if(mode==='up'){const c=await auth.createUserWithEmailAndPassword(email,pw);await c.user.sendEmailVerification();await auth.signOut();set('in');note('Check your inbox, click the verification link, then sign in.')}
    else{const c=await auth.signInWithEmailAndPassword(email,pw);
      if(!c.user.emailVerified){await c.user.sendEmailVerification();await auth.signOut();note('Verify your email first. We sent the link again.')}
      else{q('#caP').value='';note('');session={u:email,start:Date.now(),fp:c.user.uid.slice(0,12),how:'verified email'};audit('LOGIN_SUCCESS',email,'verified email');
        document.querySelector('#auth').hidden=true;document.querySelector('#app').hidden=false;document.body.classList.add('inapp');enterApp()}}
  }catch(x){note(ERR[x.code]||'Something went wrong. Please try again.')}
  q('#caGo').disabled=false;
};
set('in');
new MutationObserver(()=>{if(document.querySelector('#app').hidden)auth.signOut()}).observe(document.querySelector('#app'),{attributes:true,attributeFilter:['hidden']});
/* the Security page's local-account panels do not apply to email accounts */
new MutationObserver(()=>{const f=document.querySelector('#fPw');if(!f||f.hidden)return;
  f.hidden=true;f.insertAdjacentHTML('afterend','<p class="mini">Sign out and choose “Forgot password?” to change it by email.</p>');
  const cred=f.closest('.grid').children[1],h=cred.querySelector('h3'),dl=cred.querySelector('dl');
  if(dl){dl.hidden=true;h.insertAdjacentHTML('afterend','<p class="mini">Email verified. Passwords are handled by Firebase Authentication.</p>')}
}).observe(document.querySelector('#app'),{childList:true,subtree:true});
})();
