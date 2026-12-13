export function validateEvidence(data,j){
 if(!Array.isArray(data)||data.length>50000)throw Error('Este necesar un tablou JSON cu maximum 50.000 de înregistrări.');
 return data.map((r,i)=>{
  if(r?.target===j.target && Number.isInteger(r.port)&&r.port>0&&r.port<=65535){
   const base={target:r.target,port:r.port};
   if(r.type==='inventory'&&[r.service,r.version].every(x=>typeof x==='string'&&x.trim()&&x.length<=96&&!/[\x00-\x1f]/.test(x)))return {...base,type:r.type,service:r.service,version:r.version};
   if(r.type==='firewall'&&['allow','deny'].includes(r.action)&&typeof r.at==='string'&&/(Z|[+-]\d\d:\d\d)$/.test(r.at)&&Number.isFinite(Date.parse(r.at)))return {...base,type:r.type,at:r.at,action:r.action};
  }
  throw Error('Țintă sau format invalid la înregistrarea '+(i+1));
 });
}
export function review(j,jobs){
 const prior=[...jobs].filter(x=>x.target===j.target&&x.status==='completed'&&x.finished<=j.started&&x.id!==j.id).sort((a,b)=>b.finished.localeCompare(a.finished)).slice(0,10);
 const current=new Map(j.results.map(r=>[r.port,r.state])),open=[...current].filter(([,s])=>s==='open').map(([p])=>p).sort((a,b)=>a-b);
 const baseline=new Map(),changes=[],rare=[];
 for(const x of prior)for(const r of x.results){
  if(!current.has(r.port)||!['open','closed'].includes(r.state))continue;
  const b=baseline.get(r.port)||{n:0,k:0,last:r.state,date:x.finished};
  b.n++;b.k+=Number(r.state==='open');baseline.set(r.port,b);
 }
 let comparable=0;
 for(const [p,b] of baseline){
  const state=current.get(p);if(!['open','closed'].includes(state))continue;
  comparable++;
  if(state!==b.last)changes.push(p+' · '+(state==='open'?'deschis acum':'închis acum')+' față de '+b.date);
  if(state==='open'&&b.n>=3&&b.k===0)rare.push(p);
 }
 const inventory=[],counts={allow:0,deny:0},known=new Set();
 for(const r of j.attachments||[]){
  if(r.type==='inventory'&&current.get(r.port)==='open'){inventory.push(r.port+' · '+r.service+' '+r.version);known.add(r.port);}
  if(r.type==='firewall'&&current.has(r.port)&&Date.parse(r.at)>=Date.parse(j.started)&&Date.parse(r.at)<=Date.parse(j.finished))counts[r.action]++;
 }
 const totals=['open','closed','inconclusive'];
 const allowed=new Set(j.ports);
 const valid=current.size===j.results.length&&j.results.every(r=>allowed.has(r.port)&&totals.includes(r.state))&&(!j.stats||(j.stats.scanned===current.size&&totals.every(s=>j.stats[s]===j.results.filter(r=>r.state===s).length)));
 const claims=[...(j.analysis_ai+' '+j.summary_ai).matchAll(/(?:port(?:ul)?\s+|TCP\/)(\d{1,5})\s+(?:este\s+)?(?:deschis|open)/gi)].filter(m=>current.get(+m[1])!=='open').map(m=>m[1]);
 return {changes,rare,inventory,counts,valid,claims,lines:[
 'Verificare · '+(valid?'Totalurile, stările și unicitatea porturilor sunt coerente.':'Atenție, există neconcordanțe în probe.')+' Verificare textuală limitată la afirmații explicite despre porturi deschise. '+(claims.length?'Fără suport în probe: '+claims.join(', '):'Restul interpretărilor AI necesită verificare umană.'),
 'Istoric · '+prior.length+' scanări complete anterioare pentru această adresă. '+comparable+' porturi comparabile. '+changes.length+' schimbări. '+changes.slice(0,12).join(' / '),
 'Profil actualizat din istoric · '+rare.length+' porturi deschise după cel puțin trei observații exclusiv închise în istoricul analizat. '+rare.slice(0,30).join(', '),
 'Priorități · Verifică schimbările și dacă cele '+open.length+' porturi deschise sunt necesare. Pentru '+(open.length-known.size)+' lipsește inventarul. Accesibilitatea locală nu dovedește expunerea la internet sau existența unei vulnerabilități.',
 'Inventar declarat · '+(inventory.slice(0,20).join(' / ')||'Nicio versiune furnizată pentru porturile deschise.')+' Versiunile provin din fișierul administratorului. Lista completă este în JSON.',
 'Firewall · '+counts.allow+' permiteri și '+counts.deny+' blocări în datele importate pentru țintă, porturile măsurate și intervalul execuției. Coincidența nu dovedește originea traficului. Zero poate indica lipsa datelor.'
 ]};
}
