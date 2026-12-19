/* Radar reticle cursor */
(()=>{
if(!matchMedia('(pointer:fine)').matches)return;
const still=matchMedia('(prefers-reduced-motion: reduce)').matches;
const c=document.createElement('canvas'),g=c.getContext('2d');
c.id='hxc';c.setAttribute('aria-hidden','true');document.body.appendChild(c);
const size=()=>{const d=devicePixelRatio||1;c.width=innerWidth*d;c.height=innerHeight*d;g.setTransform(d,0,0,d,0,0)};
size();addEventListener('resize',size);
let x=0,y=0,rx=0,ry=0,on=false,hot=false,typing=false,r=15,trail=[],pings=[];
addEventListener('pointermove',e=>{
  if(e.pointerType==='touch')return;
  x=e.clientX;y=e.clientY;
  if(!on){rx=x;ry=y;on=true;document.documentElement.classList.add('hx')}
  const t=e.target;
  typing=!!t.closest('textarea,input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=button]):not([type=submit])');
  hot=!!t.closest('button,a,select,label,summary,[onclick],tr.click,.frow,.tog,.chip.out,.hm td.a1,.hm td.a2,input[type=checkbox],input[type=range]');
  if(!still)trail.push({x,y,life:1});
},{passive:true});
addEventListener('pointerdown',e=>{if(on&&!still&&e.pointerType!=='touch')pings.push({x:e.clientX,y:e.clientY,t:0})});
document.documentElement.addEventListener('mouseleave',()=>on=false);
document.documentElement.addEventListener('mouseenter',()=>{if(document.documentElement.classList.contains('hx'))on=true});
const ring=(px,py,rad,a,b)=>{g.beginPath();g.arc(px,py,rad,a,b);g.stroke()};
function draw(now){
  requestAnimationFrame(draw);
  g.clearRect(0,0,innerWidth,innerHeight);
  trail=trail.filter(p=>(p.life-=.05)>0);
  pings=pings.filter(p=>(p.t+=.035)<1);
  if(!on)return;
  const col=hot?'#f43f5e':'#22d3ee';
  trail.forEach(p=>{g.globalAlpha=p.life*.55;g.fillStyle='#34f5a8';g.beginPath();g.arc(p.x,p.y,p.life*3,0,7);g.fill()});
  pings.forEach(p=>{g.globalAlpha=1-p.t;g.strokeStyle='#34f5a8';g.lineWidth=2;ring(p.x,p.y,8+p.t*42,0,7)});
  g.globalAlpha=1;
  if(typing)return;
  rx+=(x-rx)*(still?1:.25);ry+=(y-ry)*(still?1:.25);
  r+=((hot?23:15)-r)*.2;
  const a=still?0:now/(hot?220:500);
  g.shadowColor=col;g.shadowBlur=10;g.strokeStyle=col;g.lineWidth=1.5;
  ring(rx,ry,r,0,7);
  if(!still){ /* radar sweep */
    for(let i=0;i<10;i++){g.globalAlpha=.35*(1-i/10);g.fillStyle=col;g.beginPath();g.moveTo(rx,ry);g.arc(rx,ry,r,a-(i+1)*.14,a-i*.14);g.fill()}
    g.globalAlpha=1;
  }
  for(let i=0;i<4;i++){const q=(hot?a/2:0)+i*Math.PI/2;g.beginPath();g.moveTo(rx+Math.cos(q)*(r-4),ry+Math.sin(q)*(r-4));g.lineTo(rx+Math.cos(q)*(r+6),ry+Math.sin(q)*(r+6));g.stroke()}
  g.fillStyle='#fff';g.beginPath();g.arc(x,y,2.5,0,7);g.fill(); /* exact click point */
  g.shadowBlur=0;
}
requestAnimationFrame(draw);
})();
