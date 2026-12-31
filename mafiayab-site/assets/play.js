// پخش نقش (برحسب سناریو، مثل اپ) + ساخت تورنومنت و لیگ
(function(){
const $=id=>document.getElementById(id);
const E=t=>escH(t), F=n=>fa(n);
function shuffle(a){for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[a[i],a[j]]=[a[j],a[i]]}return a}
const READY_NAMES=["برد پیت", "آنجلینا جولی", "لئوناردو دی‌کاپریو", "جانی دپ", "تام کروز", "جولیا رابرتز", "مریل استریپ", "اما واتسون", "اسکارلت جوهانسون", "جنیفر لوپز", "جنیفر آنیستون", "زندیا", "تام هنکس", "رابرت دنیرو", "آل پاچینو", "مورگان فریمن", "دنزل واشنگتن", "ویل اسمیت", "جیم کری", "آدام سندلر", "رایان گاسلینگ", "رایان رینولدز", "کریس همسورث", "کریس ایوانز", "رابرت داونی جونیور", "اما استون", "ناتالی پورتمن", "کیرا نایتلی", "آن هاتاوی", "جودی فاستر", "میشل فایفر", "نیکول کیدمن", "شارلیز ترون", "کیت وینسلت", "ساندرا بولاک", "متیو مک‌کانهی", "هیو جکمن", "بن افلک", "مت دیمون", "جورج کلونی", "کلینت ایستوود", "هریسون فورد", "آرنولد شوارتزنگر", "سیلوستر استالونه", "بروس ویلیس", "کیانو ریوز", "جک نیکلسون", "آنتونی هاپکینز", "شان کانری", "کلارک گیبل", "مارلون براندو", "جیمز دین", "مریلین مونرو", "آدری هپبورن", "الیزابت تیلور", "گریس کلی", "سوفیا لورن", "شکیرا", "ریحانا", "بیانسه", "تیلور سوئیفت", "ادل", "لیدی گاگا", "آریانا گرانده", "سلنا گومز", "جاستین بیبر", "اد شیرن", "برونو مارس", "مایکل جکسون", "مدونا", "التون جان", "فردی مرکوری", "باب مارلی", "انریکه ایگلسیاس", "لیونل مسی", "کریستیانو رونالدو", "نیمار", "محمد صلاح", "کیلیان امباپه", "ارلینگ هالند", "کوین دی‌بروینه", "لوکا مودریچ", "زلاتان ابراهیموویچ", "رونالدینیو", "دیوید بکام", "زین‌الدین زیدان", "علی دایی", "مهدی طارمی", "سردار آزمون", "باراک اوباما", "دونالد ترامپ", "ولادیمیر پوتین", "آنگلا مرکل", "نلسون ماندلا", "مهاتما گاندی", "وینستون چرچیل", "جان اف کندی", "ملکه الیزابت دوم", "آلبرت انیشتین", "مایکل جردن"];
function roleOf(name,scenario){
 const rs=bankRoles||[];
 const hit=rs.find(r=>r.name===name&&scenario&&r.scenario===scenario)||rs.find(r=>r.name===name);
 if(hit)return hit;
 const g=(typeof bankGuideSides!=='undefined'&&bankGuideSides)&&((scenario&&bankGuideSides[scenario+'|'+name])||bankGuideSides[name]);
 if(g)return{name:name,side:g.side,description:g.description||'',scenario:scenario||''};
 // heuristic fallback so composition never shows نامشخص/NaN
 const mafiaLike=/مافیا|شاهکش|ناتاشا|خرابکار|تروریست|ناتو|کیلر|گنگستر|دن مافیا/.test(name);
 return{name:name,side:mafiaLike?'مافیا':'شهروند',description:'',scenario:scenario||''};
}
function lastMoveCardsFor(scenario){
 const all=(typeof bankLastMove!=='undefined'&&bankLastMove)||[];
 const alias={'پدرخوانده (فیلم نت)':'پدرخوانده','پدرخوانده فیلم‌نت':'پدرخوانده'};
 const want=alias[scenario]||scenario;
 return all.filter(c=>c.scenario===want);
}
// ---------- پخش نقش ----------
let deal={scenario:'',counts:{},players:10,names:READY_NAMES.slice(0,10),deck:[],idx:0,revealed:false,extra:[],lastMoves:[]};
window.openDeal=async function(opts){
 hideOverlays();$('playOverlay').classList.add('open');$('playOverlay').scrollTop=0;document.body.style.overflow='hidden';
 if(!opts||opts.push!==false)pushView({view:'deal'},'#deal');
 $('playBody').innerHTML='<p class="lead">در حال بارگذاری سناریوها…</p>';
 await loadBank();drawDealSetup();
};
window.closePlay=function(){closeView(['deal','league'])};
function scenarioOptions(sel){
 return (bankScenarios||[]).map(sc=>`<option value="${E(sc.title)}"${sc.title===sel?' selected':''}>${E(sc.title)} (${F(sc.roles.length)} نقش)</option>`).join('');
}
function dealTotal(){return Object.values(deal.counts).reduce((a,b)=>a+(Number(b)||0),0)}
function pickScenario(title){
 deal.scenario=title;deal.counts={};deal.extra=[];deal.poolQ='';deal.lastMoves=lastMoveCardsFor(title).map(c=>c.scenario+'|'+c.name);
 suggestComposition();
}
function scenarioPool(){
 const sc=(bankScenarios||[]).find(s=>s.title===deal.scenario);
 const pool=sc?sc.roles.slice():[];
 deal.extra.forEach(n=>{if(!pool.includes(n))pool.push(n)});
 return pool;
}
// ترکیب پیشنهادی مثل اپ: برحسب تعداد بازیکن، از نقش‌های همان سناریو
function suggestComposition(){
 const pool=scenarioPool();if(!pool.length){deal.counts={'شهروند ساده':deal.players};return}
 const sc=(bankScenarios||[]).find(x=>x.title===deal.scenario);
 if(sc&&sc.roles.length===deal.players&&!deal.extra.length){const c={};sc.roles.forEach(n=>c[n]=(c[n]||0)+1);deal.counts=c;return}
 const bySide=side=>pool.filter(n=>roleOf(n,deal.scenario).side===side);
 const mafia=bySide('مافیا'),cit=bySide('شهروند'),ind=bySide('مستقل'),semi=bySide('نیمه مستقل'),army=bySide('لشگر سیاه');
 const P=deal.players,counts={};
 const add=(list,n)=>{let i=0;while(n>0&&list.length){const name=list[i%list.length];
   if(name==='شهروند ساده'||name==='مافیای ساده'||counts[name]==null){counts[name]=(counts[name]||0)+1;n--}
   i++;if(i>list.length*3)break}};
 let m=Math.max(1,Math.round(P/3));if(!mafia.length)m=0;
 add(mafia,m);
 let rest=P-Object.values(counts).reduce((a,b)=>a+b,0);
 if(P>=12&&ind.length&&rest>2){add(ind,1);rest--}
 const citRoles=cit.filter(n=>n!=='شهروند ساده');
 add(citRoles,Math.min(rest,Math.max(0,citRoles.length)));
 rest=P-Object.values(counts).reduce((a,b)=>a+b,0);
 if(rest>0)counts['شهروند ساده']=(counts['شهروند ساده']||0)+rest;
 deal.counts=counts;
}
window.dealSuggest=function(){suggestComposition();drawDealSetup()};
window.dealPoolSearch=function(q){deal.poolQ=q;const box=document.getElementById('dealPool');if(box)box.innerHTML=dealPoolHtml()};
window.dealScenario=function(v){pickScenario(v);drawDealSetup()};
window.dealPlayers=function(v){syncDealNames();deal.players=Math.max(3,Math.min(60,parseInt(v)||10));
 while(deal.names.length<deal.players)deal.names.push(READY_NAMES[deal.names.length%READY_NAMES.length]);
 drawDealSetup()};
window.dealCount=function(name,d){
 deal.counts[name]=Math.max(0,(deal.counts[name]||0)+d);
 if(!deal.counts[name])delete deal.counts[name];
 drawDealSetup();
};
window.dealAddExtra=function(name){
 if(!name)return;deal.counts[name]=(deal.counts[name]||0)+1;
 if(!deal.extra.includes(name))deal.extra.push(name);
 drawDealSetup();
};
window.dealAutoCitizen=function(){
 const diff=deal.players-dealTotal();
 if(diff>0)deal.counts['شهروند ساده']=(deal.counts['شهروند ساده']||0)+diff;
 drawDealSetup();
};
window.dealToggleSide=function(side,open){deal.openSides=deal.openSides||{};deal.openSides[side]=open};
window.dealToggleBlock=function(name,open){deal.openBlocks=deal.openBlocks||{};deal.openBlocks[name]=open};
function blk(name){return (deal.openBlocks&&deal.openBlocks[name])?' open':''}
function dealPoolHtml(names){
 names=names||scenarioPool().filter(n=>!deal.poolQ||normFa(n).includes(normFa(deal.poolQ)));
 if(!names.length)return '<p class="lead">نقشی پیدا نشد.</p>';
 const sides=[['مافیا','s-mafia','🔴'],['شهروند','s-cit','🔵'],['مستقل','s-ind','🟡'],['نیمه مستقل','s-semi','⚪'],['لشگر سیاه','s-army','⚫']];
 const known=sides.map(x=>x[0]);
 const groups=sides.map(([side,cls,icon])=>[side,cls,icon,names.filter(n=>(roleOf(n,deal.scenario).side||'')===side)]);
 const unknown=names.filter(n=>!known.includes(roleOf(n,deal.scenario).side||''));
 if(unknown.length)groups.push(['نامشخص','s-unknown','⚪',unknown]);
 deal.openSides=deal.openSides||{};
 return groups.filter(g=>g[3].length).map(([side,cls,icon,list])=>{
  const sel=list.reduce((a,n)=>a+(Number(deal.counts[n])||0),0);
  const open=!!deal.poolQ||deal.openSides[side]===true;
  return `<details class="dealsection ${cls}"${open?' open':''} ontoggle="dealToggleSide('${side}',this.open)">
  <summary><img src="assets/logo.webp" alt="لوگوی مافیایاب"><span>${icon} ${E(side)}</span><span class="selcount">${F(sel)} انتخاب‌شده از ${F(list.length)} نقش</span></summary>
  <div class="dealgridin">${list.map(n=>{const r=roleOf(n,deal.scenario);const c=deal.counts[n]||0;return `
  <div class="dealrow${c?' sel':''}">${typeof rolePhoto==='function'?rolePhoto(r,'dealthumb'):''}<b>${E(n)}</b>
  <div class="pm"><button class="pmbtn" aria-label="کم کردن ${E(n)}" onclick="dealCount('${E(n).replace(/'/g,"\\'")}',-1)">−</button><b>${F(c)}</b><button class="pmbtn" aria-label="اضافه کردن ${E(n)}" onclick="dealCount('${E(n).replace(/'/g,"\\'")}',1)">+</button></div></div>`}).join('')}</div></details>`;
 }).join('');
}
function syncDealNames(){const ins=document.querySelectorAll('.dealNameIn');if(ins.length)deal.names=Array.from(ins).map(x=>x.value.trim());}
window.dealNamesInput=function(i,v){deal.names[i]=v.trim()};
window.dealReadyNames=function(){deal.openBlocks=deal.openBlocks||{};deal.openBlocks.names=true;deal.names=shuffle(READY_NAMES.slice()).slice(0,deal.players);drawDealSetup()};
window.dealClearNames=function(){deal.openBlocks=deal.openBlocks||{};deal.openBlocks.names=true;deal.names=Array(deal.players).fill('');drawDealSetup();const t=document.querySelector('.dealNameIn');if(t)t.focus()};
window.dealToggleLastMove=function(key,on){deal.lastMoves=deal.lastMoves||[];if(on&&!deal.lastMoves.includes(key))deal.lastMoves.push(key);if(!on)deal.lastMoves=deal.lastMoves.filter(x=>x!==key);const el=document.getElementById('lmCount');if(el)el.textContent=F(deal.lastMoves.length)};
window.dealAllLastMoves=function(on){deal.lastMoves=on?lastMoveCardsFor(deal.scenario).map(c=>c.scenario+'|'+c.name):[];drawDealSetup()};
function lastMoveHtml(){
 const cards=lastMoveCardsFor(deal.scenario);
 if(!cards.length)return `<details class="dealsection dealblock"${blk('lastmove')} ontoggle="dealToggleBlock('lastmove',this.open)"><summary><span>🃏 کارت حرکت آخر</span><span class="selcount">ندارد</span></summary><p class="lead" style="padding:0 16px 12px">سناریوی «${E(deal.scenario)}» کارت حرکت آخر ندارد.</p></details>`;
 deal.lastMoves=deal.lastMoves||[];
 return `<details class="dealsection dealblock"${blk('lastmove')} ontoggle="dealToggleBlock('lastmove',this.open)"><summary><span>🃏 کارت حرکت آخر</span><span class="selcount"><span id="lmCount">${F(deal.lastMoves.length)}</span> از ${F(cards.length)} انتخاب‌شده</span></summary>
 <p class="lead" style="padding:0 16px">کارت‌های حرکت آخر سناریوی «${E(deal.scenario)}»</p>
 <div style="text-align:center"><button class="rchip" onclick="dealAllLastMoves(true)">انتخاب همه</button> <button class="rchip" onclick="dealAllLastMoves(false)">حذف همه</button></div>
 <div class="chips" style="padding:12px">${cards.map(c=>{const key=c.scenario+'|'+c.name;const on=deal.lastMoves.includes(key);return `<label class="rchip" style="cursor:pointer"><input type="checkbox" ${on?'checked':''} onchange="dealToggleLastMove('${E(key).replace(/'/g,"\\'")}',this.checked)"> 🃏 ${E(c.name)} <small>(${E(c.color)})</small></label>`}).join('')}</div></details>`;
}
function drawDealSetup(){
 if(!deal.scenario&&(bankScenarios||[]).length)pickScenario(bankScenarios[0].title);
 const total=dealTotal(),diff=deal.players-total;
 const names=scenarioPool().filter(n=>!deal.poolQ||normFa(n).includes(normFa(deal.poolQ))).sort((a,b)=>{
  const sa=roleOf(a,deal.scenario).side,sb=roleOf(b,deal.scenario).side;
  const ord={'مافیا':0,'شهروند':1,'مستقل':2,'نیمه مستقل':3,'لشگر سیاه':4};
  return (ord[sa]??5)-(ord[sb]??5)||a.localeCompare(b,'fa')});
 const sideCount={};Object.entries(deal.counts).forEach(([n,c])=>{const s=roleOf(n,deal.scenario).side||'نامشخص';sideCount[s]=(sideCount[s]||0)+(Number(c)||0)});
 $('playBody').innerHTML=`
 <h2 style="margin-top:0">🎴 پخش <span>نقش</span></h2>
 <p class="lead">مثل اپ: هر بلوک بسته است؛ رویش بزن تا باز شود، هدرش بالا قفل می‌شود و با زدن روی هدر بسته می‌شود.</p>
 <details class="dealsection dealblock"${blk('scenario')} ontoggle="dealToggleBlock('scenario',this.open)"><summary><span>🎬 سناریو و تعداد بازیکن</span><span class="selcount">${E(deal.scenario)} • ${F(deal.players)} نفر</span></summary>
 <div style="padding:0 14px 14px">
 <label class="playlab">🎬 سناریو</label>
 <select class="playin" onchange="dealScenario(this.value)">${scenarioOptions(deal.scenario)}</select>
 <label class="playlab">👥 تعداد بازیکن</label>
 <div class="playrow"><button class="pmbtn" onclick="dealPlayers(${deal.players-1})">−</button>
 <input class="playin" type="number" min="3" max="60" value="${deal.players}" onchange="dealPlayers(this.value)" style="text-align:center">
 <button class="pmbtn" onclick="dealPlayers(${deal.players+1})">+</button></div>
 <p class="lead">ترکیب فعلی: <b style="color:#fbbf24">${F(total)} نقش</b> برای ${F(deal.players)} بازیکن
 ${Object.entries(sideCount).map(([s,n])=>`• ${E(s)}: ${F(n)}`).join(' ')}
 ${diff>0?`<br>⚠️ ${F(diff)} نقش کم است. <button class="rchip" onclick="dealAutoCitizen()">شهروند ساده خودکار (+${F(diff)})</button>`:diff<0?`<br>⚠️ ${F(-diff)} نقش اضافه است؛ از ترکیب کم کن.`:'<br>✅ ترکیب کامل است.'}</p>
 <div style="text-align:center"><button class="bankbtn" onclick="dealSuggest()">✨ ترکیب پیشنهادی برحسب ${F(deal.players)} بازیکن</button></div>
 </div></details>
 <details class="dealsection dealblock"${blk('roles')} ontoggle="dealToggleBlock('roles',this.open)"><summary><span>🎭 انتخاب نقش‌ها</span><span class="selcount">${F(total)} از ${F(deal.players)} نقش</span></summary>
 <div style="padding:0 14px 14px">
 <input class="playin" type="search" placeholder="🔍 جستجو در نقش‌های سناریو «${E(deal.scenario)}»…" value="${E(deal.poolQ||'')}" oninput="dealPoolSearch(this.value)">
 <div class="dealgrid" id="dealPool">${dealPoolHtml(names)}</div>
 <label class="playlab">➕ نقش اضافه از بانک (اختیاری)</label>
 <input class="playin" id="dealExtraSearch" type="search" placeholder="جستجوی نقش در بانک ۴۳۲ نقش…" oninput="dealExtraResults(this.value)">
 <div id="dealExtraResults" class="chips"></div>
 </div></details>
 ${lastMoveHtml()}
 <details class="dealsection dealblock"${blk('names')} ontoggle="dealToggleBlock('names',this.open)"><summary><span>📝 اسم بازیکن‌ها</span><span class="selcount">${F(deal.players)} نفر</span></summary>
 <div style="padding:0 14px 14px">
 <p class="lead">دستی بنویس یا از لیست ۱۰۰ اسم آماده انتخاب کن؛ بعدش قابل ویرایش است.</p>
 <div style="text-align:center"><button class="rchip" onclick="dealReadyNames()">🎲 انتخاب از لیست ۱۰۰ اسم آماده</button> <button class="rchip" onclick="dealClearNames()">✏️ اسم دستی (خالی کن)</button></div>
 ${Array.from({length:deal.players},(_,i)=>`<div class="namerow"><span class="num">${F(i+1)}</span><input class="playin dealNameIn" type="text" placeholder="اسم نفر ${F(i+1)}" value="${E(deal.names[i]||'')}" oninput="dealNamesInput(${i},this.value)"></div>`).join('')}
 </div></details>
 <div style="text-align:center;margin-top:16px">
 <button class="btn" ${diff!==0?'disabled style="opacity:.45"':''} onclick="startDeal()">🎴 تقسیم نقش‌ها و شروع پخش</button></div>`;
}
window.dealExtraResults=function(q){
 const box=$('dealExtraResults');q=normFa(q);
 if(!q){box.innerHTML='';return}
 const hits=(bankRoles||[]).filter(r=>normFa(r.name).includes(q)).slice(0,12);
 box.innerHTML=hits.map(r=>`<button class="rchip" onclick="dealAddExtra('${E(r.name).replace(/'/g,"\\'")}')">+ ${E(r.name)} <small>(${E(r.side)})</small></button>`).join('')||'<span class="lead">پیدا نشد.</span>';
};
window.startDeal=function(){
 syncDealNames();deal.names=deal.names.slice(0,deal.players).map((n,i)=>n||READY_NAMES[i%READY_NAMES.length]);
 const deck=[];
 Object.entries(deal.counts).forEach(([n,c])=>{for(let i=0;i<c;i++)deck.push(n)});
 deal.deck=shuffle(deck);deal.idx=0;deal.revealed=false;
 drawDealCard();
};
function playerName(i){return deal.names[i]||READY_NAMES[i%READY_NAMES.length]}
function drawDealCard(){
 const i=deal.idx,total=deal.deck.length;
 if(i>=total){drawNarrator();return}
 const r=roleOf(deal.deck[i],deal.scenario);
 const cls=r.side==='مافیا'?'mafia':(r.side==='شهروند'?'cit':'ind');
 $('playBody').innerHTML=`
 <h2 style="margin-top:0">🎴 پخش نقش‌ها</h2>
 <p class="lead">سناریو: ${E(deal.scenario)} • نفر ${F(i+1)} از ${F(total)} — گوشی را بده دست <b style="color:#fbbf24">${E(playerName(i))}</b></p>
 <div class="dealcard ${deal.revealed?cls:''}" onclick="dealFlip()">
  ${deal.revealed?`<div class="dealface">${typeof rolePhoto==='function'?rolePhoto(r):''}
    <h2>${E(r.name)}</h2><div>${E(r.side)}${deal.scenario?' • '+E(deal.scenario):''}</div>
    ${r.description?`<p>${E(r.description)}</p>`:''}
    <small>برای پنهان کردن و نفر بعدی، روی کارت بزن</small></div>`
   :`<div class="dealback"><div style="font-size:80px">🎩</div><h2>${E(playerName(i))}</h2><p>روی کارت بزن تا نقشت را ببینی</p></div>`}
 </div>
 <div style="text-align:center;margin-top:14px">
 <button class="btn ghost" onclick="startDeal()">🔀 پخش از اول (بر زدن دوباره)</button>
 <button class="btn ghost" onclick="drawDealSetup()">✏️ ویرایش ترکیب</button></div>`;
 $('playOverlay').scrollTop=0;
}
window.dealFlip=function(){
 if(!deal.revealed){deal.revealed=true;drawDealCard()}
 else{deal.revealed=false;deal.idx++;drawDealCard()}
};
function drawNarrator(){
 $('playBody').innerHTML=`
 <h2 style="margin-top:0">🎙️ صفحه راوی</h2>
 <p class="lead">پخش نقش سناریوی «${E(deal.scenario)}» تمام شد. این لیست فقط برای گرداننده است.</p>
 ${deal.deck.map((n,i)=>{const r=roleOf(n,deal.scenario);return `<div class="kvrow"><b>${E(playerName(i))}</b><span>${E(n)} <small>(${E(r.side)})</small></span></div>`}).join('')}
 ${(deal.lastMoves&&deal.lastMoves.length)?`<h2>🃏 کارت‌های حرکت آخر این بازی (${F(deal.lastMoves.length)})</h2>`+deal.lastMoves.map(k=>{const c=lastMoveCardsFor(deal.scenario).find(x=>x.scenario+'|'+x.name===k);return c?`<div class="kvrow"><b>🃏 ${E(c.name)}</b><span>${E(c.description)} <small>(${E(c.color)})</small></span></div>`:''}).join(''):''}
 <div style="text-align:center;margin-top:16px">
 <button class="btn" onclick="startDeal()">🔀 بازی جدید با همین ترکیب</button>
 <button class="btn ghost" onclick="drawDealSetup()">✏️ ویرایش ترکیب</button>
 <button class="btn ghost" onclick="closePlay()">← بازگشت به سایت</button></div>`;
 $('playOverlay').scrollTop=0;
}
// ---------- تورنومنت و لیگ ----------
let leagues=[];try{leagues=JSON.parse(localStorage.getItem('mafiayab-leagues')||'[]')}catch(e){}
let curLeague=null;let leagueMode='league';
function saveLeagues(){try{localStorage.setItem('mafiayab-leagues',JSON.stringify(leagues))}catch(e){}}
window.openLeague=function(mode,opts){
 if(mode&&typeof mode==='object'){opts=mode;mode='league'}
 leagueMode=mode==='knockout'?'knockout':'league';
 hideOverlays();$('playOverlay').classList.add('open');$('playOverlay').scrollTop=0;document.body.style.overflow='hidden';
 if(!opts||opts.push!==false)pushView({view:'league',mode:leagueMode},'#'+leagueMode);
 drawLeagueHome();
};
function drawLeagueHome(){
 $('playBody').innerHTML=`
 <h2 style="margin-top:0">${leagueMode==='knockout'?'🥊 <span>تورنومنت</span> حذفی':'🏆 <span>لیگ</span>'}</h2>
 <p class="lead">${leagueMode==='knockout'?'تورنومنت حذفی بساز: براکت، برنده هر بازی به مرحله بعد می‌رود تا قهرمان مشخص شود.':'لیگ بساز: همه با همه بازی می‌کنند و جدول امتیاز خودکار حساب می‌شود.'} سناریوی بازی را هم انتخاب کن.</p>
 <label class="playlab">🏷️ اسم مسابقه</label>
 <input class="playin" id="lgName" placeholder="${leagueMode==='knockout'?'مثلاً تورنومنت حذفی جمعه':'مثلاً لیگ پاییزه کافه میدنایت'}">
 <label class="playlab">🎬 سناریو</label>
 <select class="playin" id="lgScenario"><option value="">در حال بارگذاری سناریوها…</option></select>
 <input type="hidden" id="lgFormat" value="${leagueMode}">
 <label class="playlab">👥 بازیکن‌ها / تیم‌ها (هر خط یک نفر)</label>
 <textarea class="playin" id="lgPlayers" rows="6" placeholder="علی&#10;سارا&#10;رضا&#10;مریم…"></textarea>
 <div style="text-align:center;margin-top:14px"><button class="btn" onclick="createLeague()">${leagueMode==='knockout'?'🥊 ساخت تورنومنت':'🏆 ساخت لیگ'}</button></div>
 ${leagues.some(l=>l.format===leagueMode)?`<h2>${leagueMode==='knockout'?'تورنومنت‌های':'لیگ‌های'} ذخیره‌شده</h2>${leagues.map((l,i)=>l.format!==leagueMode?'':`
  <div class="kvrow"><b>${E(l.name)}</b><span>${l.format==='league'?'لیگ':'حذفی'}${l.scenario?' • '+E(l.scenario):''} • ${F(l.players.length)} نفر
  <button class="rchip" onclick="openSavedLeague(${i})">باز کن</button>
  <button class="rchip" onclick="deleteLeague(${i})">حذف</button></span></div>`).join('')}`:''}`;
 loadBank().then(()=>{const s=$('lgScenario');if(s)s.innerHTML=scenarioOptions('شب مافیا')});
}
function roundRobin(players){
 const ps=players.slice();if(ps.length%2)ps.push(null);
 const rounds=[],n=ps.length;
 for(let r=0;r<n-1;r++){
  const round=[];
  for(let i=0;i<n/2;i++){const a=ps[i],b=ps[n-1-i];if(a&&b)round.push({a:a,b:b,sa:'',sb:''})}
  rounds.push(round);ps.splice(1,0,ps.pop());
 }
 return rounds;
}
function knockoutRounds(players){
 let size=1;while(size<players.length)size*=2;
 const seeded=players.slice();while(seeded.length<size)seeded.push(null);
 const first=[];
 for(let i=0;i<size/2;i++){
  const a=seeded[i],b=seeded[size-1-i];
  first.push({a:a,b:b,winner:(!b?a:(!a?b:''))});
 }
 const rounds=[first];let count=size/2;
 while(count>1){count/=2;rounds.push(Array.from({length:count},()=>({a:'',b:'',winner:''})))}
 return rounds;
}
window.createLeague=function(){
 const name=($('lgName').value||'').trim()||'مسابقه مافیا';
 const scenario=$('lgScenario').value||'';
 const format=$('lgFormat').value;
 const players=($('lgPlayers').value||'').split('\n').map(s=>s.trim()).filter(Boolean);
 if(players.length<2){alert('حداقل ۲ بازیکن یا تیم وارد کن.');return}
 if(new Set(players).size!==players.length){alert('اسم‌ها تکراری است؛ هر بازیکن یک اسم یکتا داشته باشد.');return}
 const l={name:name,scenario:scenario,format:format,players:players,
  rounds:format==='league'?roundRobin(players):knockoutRounds(players),created:Date.now()};
 if(format==='knockout')advanceKnockout(l);
 leagues.unshift(l);saveLeagues();curLeague=0;drawLeague();
};
window.openSavedLeague=function(i){curLeague=i;drawLeague()};
window.deleteLeague=function(i){leagues.splice(i,1);saveLeagues();curLeague=null;drawLeagueHome()};
function advanceKnockout(l){
 for(let r=0;r<l.rounds.length-1;r++){
  l.rounds[r].forEach((m,i)=>{
   const next=l.rounds[r+1][Math.floor(i/2)];
   if(i%2===0)next.a=m.winner||'';else next.b=m.winner||'';
   if(next.winner&&next.winner!==next.a&&next.winner!==next.b)next.winner='';
  });
 }
}
window.leagueScore=function(r,i,side,v){
 const l=leagues[curLeague];l.rounds[r][i][side]=v===''?'':Math.max(0,parseInt(v)||0);
 saveLeagues();drawStandings();
};
window.knockWinner=function(r,i,w){
 const l=leagues[curLeague];l.rounds[r][i].winner=w;advanceKnockout(l);saveLeagues();drawLeague();
};
function standings(l){
 const t={};l.players.forEach(p=>t[p]={p:p,pl:0,w:0,d:0,lo:0,gf:0,ga:0,pts:0});
 l.rounds.flat().forEach(m=>{
  if(m.sa===''||m.sb===''||m.sa==null||m.sb==null)return;
  const A=t[m.a],B=t[m.b];A.pl++;B.pl++;A.gf+=m.sa;A.ga+=m.sb;B.gf+=m.sb;B.ga+=m.sa;
  if(m.sa>m.sb){A.w++;B.lo++;A.pts+=3}else if(m.sa<m.sb){B.w++;A.lo++;B.pts+=3}
  else{A.d++;B.d++;A.pts++;B.pts++}
 });
 return Object.values(t).sort((x,y)=>y.pts-x.pts||(y.gf-y.ga)-(x.gf-x.ga)||y.gf-x.gf||x.p.localeCompare(y.p,'fa'));
}
function drawStandings(){
 const el=$('standingsBox');if(!el||curLeague==null)return;
 const l=leagues[curLeague];if(l.format!=='league')return;
 el.innerHTML=`<h2>📊 جدول لیگ</h2><div class="tablewrap"><table class="ltable">
 <tr><th>#</th><th>بازیکن/تیم</th><th>بازی</th><th>برد</th><th>مساوی</th><th>باخت</th><th>امتیاز بازی</th><th>تفاضل</th><th>امتیاز</th></tr>
 ${standings(l).map((x,i)=>`<tr${i===0?' class="top"':''}><td>${F(i+1)}</td><td><b>${E(x.p)}</b></td><td>${F(x.pl)}</td><td>${F(x.w)}</td><td>${F(x.d)}</td><td>${F(x.lo)}</td><td>${F(x.gf)}:${F(x.ga)}</td><td>${F(x.gf-x.ga)}</td><td><b>${F(x.pts)}</b></td></tr>`).join('')}
 </table></div><p class="lead">برد ۳ امتیاز، مساوی ۱ امتیاز.</p>`;
}
const roundName=(l,r)=>{const left=l.rounds.length-r;
 return left===1?'🏆 فینال':left===2?'نیمه‌نهایی':left===3?'یک‌چهارم نهایی':'دور '+F(r+1)};
function drawLeague(){
 const l=leagues[curLeague];if(!l){drawLeagueHome();return}
 let body='';
 if(l.format==='league'){
  body=l.rounds.map((round,r)=>`<h2>هفته ${F(r+1)}</h2>`+round.map((m,i)=>`
   <div class="matchrow"><b>${E(m.a)}</b>
   <input type="number" min="0" value="${m.sa}" onchange="leagueScore(${r},${i},'sa',this.value)" aria-label="امتیاز ${E(m.a)}">
   <span>—</span>
   <input type="number" min="0" value="${m.sb}" onchange="leagueScore(${r},${i},'sb',this.value)" aria-label="امتیاز ${E(m.b)}">
   <b>${E(m.b)}</b></div>`).join('')).join('')
   +'<div id="standingsBox"></div>';
 }else{
  body=l.rounds.map((round,r)=>`<h2>${roundName(l,r)}</h2>`+round.map((m,i)=>{
   if(!m.a&&!m.b)return `<div class="matchrow"><span class="lead">منتظر برنده‌های دور قبل…</span></div>`;
   if(!m.b||!m.a)return `<div class="matchrow"><b>${E(m.a||m.b)}</b><span class="badge act">بدون بازی صعود کرد</span></div>`;
   return `<div class="matchrow"><button class="rchip${m.winner===m.a?' win':''}" onclick="knockWinner(${r},${i},'${E(m.a).replace(/'/g,"\\'")}')">${E(m.a)}${m.winner===m.a?' ✅':''}</button>
   <span>🆚</span>
   <button class="rchip${m.winner===m.b?' win':''}" onclick="knockWinner(${r},${i},'${E(m.b).replace(/'/g,"\\'")}')">${E(m.b)}${m.winner===m.b?' ✅':''}</button></div>`;
  }).join('')).join('');
  const champ=l.rounds[l.rounds.length-1][0].winner;
  if(champ)body+=`<div class="pollbox"><div style="font-size:56px">🏆</div><h2 style="margin:6px">قهرمان: ${E(champ)}</h2></div>`;
 }
 $('playBody').innerHTML=`
 <button class="backbtn" onclick="drawLeagueHome()">← همه‌ی مسابقه‌ها</button>
 <h2 style="margin-top:0">🏆 ${E(l.name)}</h2>
 <p class="lead">${l.format==='league'?'لیگ — همه با همه':'تورنومنت حذفی'}${l.scenario?' • سناریو: '+E(l.scenario):''} • ${F(l.players.length)} بازیکن/تیم. نتیجه‌ها روی همین گوشی ذخیره می‌شود.</p>
 ${body}
 <label class="playlab">📤 متن اشتراک‌گذاری</label>
 <textarea class="playin" id="leagueShare" rows="6" readonly>${E(leagueText(l))}</textarea>
 <div style="text-align:center;margin-top:12px">
 <button class="btn" onclick="shareLeague()">📤 اشتراک‌گذاری / کپی</button>
 <button class="btn ghost" onclick="drawLeagueHome()">مسابقه جدید</button></div>`;
 drawStandings();$('playOverlay').scrollTop=0;
}
function leagueText(l){
 let t='🏆 '+l.name+(l.scenario?' — سناریو: '+l.scenario:'')+'\n';
 if(l.format==='league'){
  t+='جدول لیگ:\n'+standings(l).map((x,i)=>(i+1)+'. '+x.p+' — '+x.pts+' امتیاز ('+x.w+' برد، '+x.d+' مساوی، '+x.lo+' باخت)').join('\n');
 }else{
  l.rounds.forEach((round,r)=>{t+=roundName(l,r).replace('🏆 ','')+': '+round.map(m=>(m.a||'؟')+' × '+(m.b||'؟')+(m.winner?' ← '+m.winner:'')).join(' | ')+'\n'});
  const champ=l.rounds[l.rounds.length-1][0].winner;if(champ)t+='قهرمان: '+champ;
 }
 return t;
}
window.shareLeague=async function(){
 const l=leagues[curLeague],text=leagueText(l);
 const ta=$('leagueShare');if(ta)ta.value=text;
 try{if(navigator.share){await navigator.share({title:l.name,text:text});return}}catch(e){}
 try{await navigator.clipboard.writeText(text);alert('متن مسابقه کپی شد ✅')}
 catch(e){if(ta){ta.select();document.execCommand('copy');alert('متن مسابقه کپی شد ✅')}}
};
// expose for tests
window.__play={shuffle:shuffle,roundRobin:roundRobin,knockoutRounds:knockoutRounds,standings:standings,advanceKnockout:advanceKnockout,deal:deal,roleOf:roleOf,suggestComposition:suggestComposition,pickScenario:pickScenario,READY_NAMES:READY_NAMES,lastMoveCardsFor:lastMoveCardsFor};
})();
