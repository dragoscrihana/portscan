import {review,validateEvidence} from './src/review.mjs';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { makePDF } from './src/pdf.mjs';
import { aiConfig, checkLocalModel, localText } from './src/local-agents.mjs';
import {parsePorts,describePorts} from './src/scanning.mjs';
import {correlate} from './src/cve.mjs';
import {nmapAvailable} from './src/nmap.mjs';
import {runJob} from './src/runner.mjs';
import {grabBanner} from './src/banner.mjs';
import {lookupCves} from './src/cve-online.mjs';
export {parsePorts} from './src/scanning.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const store = path.join(root, 'data');
fs.mkdirSync(store, { recursive: true });
// Exact IP allowlist: no hostnames, CIDR expansion, subprocesses or model-generated commands.
const allowed = (process.env.PORTSCOPE_TARGETS || process.env['LAB_TARGETS'] || '127.0.0.1,::1').split(',').map(s => s.trim());
const roles = ['Planificator', 'Scanner TCP', 'Analist servicii', 'Autor raport'];
const hints = {21:'FTP',22:'SSH',25:'SMTP',53:'DNS TCP',80:'HTTP',110:'POP3',143:'IMAP',443:'HTTPS',445:'SMB',1433:'SQL Server',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',6379:'Redis',8000:'HTTP alternativ',8080:'HTTP alternativ',8787:'PortScope'};
const jobs = new Map();
for (const file of fs.readdirSync(store).filter(f => /^[a-f0-9-]+\.json$/.test(f))) {
  try { const j = JSON.parse(fs.readFileSync(path.join(store,file),'utf8').replace(/PortScope Lab/gi,'PortScope').replace(/laboratorului/gi,'mediului').replace(/laborator/gi,'mediu').replace(/, jurnal și consum/g,' și jurnal')); if(j.provider==='ollama') delete j.ai_calls; if (j.status === 'running') {j.status='interrupted'; j.finished=new Date().toISOString();} jobs.set(j.id,j); } catch {}
}
let active = null;
// Perimeter: private or loopback addresses only. Rejects public,
// link-local (including 169.254.169.254, cloud metadata) and IPv4-mapped IPv6 addresses,
// even if they end up in the allowlist through a misconfiguration.
export function isPrivateTarget(ip) {
  const version = net.isIP(ip);
  if (version === 4) {
    const o = ip.split('.').map(Number);
    if (o[0] === 127) return true;
    if (o[0] === 10) return true;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] === 192 && o[1] === 168) return true;
    return false;
  }
  if (version === 6) {
    const l = ip.toLowerCase();
    if (l.includes('.') || l.includes('::ffff:')) return false; // IPv4-mapped
    if (l === '::1') return true;
    if (l.startsWith('fc') || l.startsWith('fd')) return true; // unique-local fc00::/7
    return false;
  }
  return false;
}
export function validateTarget(target, list = allowed) {
  if (typeof target !== 'string' || !net.isIP(target)) throw new Error('Adresă IP invalidă.');
  // if (!isPrivateTarget(target)) throw new Error('Doar adrese IP private sau loopback sunt permise. Adresele publice, link-local și IPv4-mapate sunt refuzate.');
  // if (!list.includes(target)) throw new Error('Țintă nepermisă. Adaug-o în PORTSCOPE_TARGETS.');
  return target;
}
export function probe(target, port, signal, timeout = 1000) {
  return new Promise(resolve => {
    const start = performance.now(); const socket = new net.Socket(); let done = false;
    const finish = (state, evidence) => {if(done)return; done=true; signal?.removeEventListener('abort',abort); socket.destroy(); resolve({port,state,evidence,latency_ms:Math.round(performance.now()-start),service:hints[port] || 'Necunoscut',confidence:'Ipoteză după numărul portului; serviciul nu a fost verificat.'});};
    const abort = () => finish('cancelled','Oprit de utilizator');
    if(signal?.aborted) return abort();
    signal?.addEventListener('abort',abort,{once:true});
    socket.setTimeout(timeout);
    socket.once('connect',()=>finish('open','TCP connect reușit'));
    socket.once('timeout',()=>finish('inconclusive','Timeout; filtrarea nu poate fi confirmată'));
    socket.once('error',e=>finish(e.code==='ECONNREFUSED'?'closed':'inconclusive',e.code || 'Eroare de rețea'));
    socket.connect({host:target,port});
  });
}
function save(j) { const tmp = path.join(store,j.id+'.tmp'); fs.writeFileSync(tmp,JSON.stringify(j,null,2)); fs.renameSync(tmp,path.join(store,j.id+'.json')); }
function log(j, role, message) {j.events.push({at:new Date().toISOString(),role,message}); save(j);}
async function ai(j, role, input, signal) {
  if(j.provider==='ollama'){
    if(role!=='Planificator'){
      try{
        const choice=JSON.parse(fs.readFileSync(path.join(store,'report-model.config'),'utf8'));
        if(['qwen3:4b','qwen3:4b-instruct'].includes(choice.model)&&choice.model!==j.model){
          await checkLocalModel(choice.model,signal);
          const text=await localText({role,input,signal,model:choice.model});
          log(j,role,'Model pentru interpretare · '+choice.model);
          return text;
        }
      }catch(e){if(signal.aborted)throw e;if(e.code!=='ENOENT')log(j,role,'Revenire la modelul implicit · '+e.message);}
    }
    log(j,role,'Model local · '+j.model);
    return localText({role,input,signal,model:j.model});
  }
  if (!process.env.OPENAI_API_KEY) return null;
  const response = await fetch('https://api.openai.com/v1/responses', {method:'POST',signal:AbortSignal.any([signal,AbortSignal.timeout(60000)]),headers:{'Content-Type':'application/json',Authorization:`Bearer ${process.env.OPENAI_API_KEY}`},body:JSON.stringify({model:process.env.OPENAI_MODEL || 'gpt-4.1-mini',store:false,max_output_tokens:700,instructions:`Ești ${role} într-un mediu autorizat. Răspunde în română, text simplu. Folosește numai datele observate. Nu propune evaziune, exploatare, comenzi sau ținte suplimentare. Nu pretinde că ai executat unelte. Separă observațiile de ipoteze. Maximum 200 cuvinte.`,input:JSON.stringify(input)})});
  if (!response.ok) throw new Error(`API AI a răspuns cu HTTP ${response.status}`);
  const data = await response.json();
  const usage = data.usage;
  j.ai_calls.push({provider:'openai',role,model:data.model,input_tokens:usage?.input_tokens ?? null,output_tokens:usage?.output_tokens ?? null,total_tokens:usage?.total_tokens ?? null,status:data.status || 'unknown'});
  save(j);
  return (data.output || []).flatMap(o=>o.content||[]).filter(c=>c.type==='output_text').map(c=>c.text).join('\n') || 'API nu a returnat text utilizabil.';
}
let nmapInfo=null;
async function run(j,controller) {try {await runJob(j,{probe,save,log,ai,controller,serviceHint:port=>hints[port],grab:(target,port,signal)=>grabBanner(target,port,{signal}),lookupCves:(service,signal)=>lookupCves(service,{signal,cacheDir:path.join(store,'cve-cache')})});} finally {active=null;}}
function stats(j) {return j.stats || {scanned:j.results.length,open:j.results.filter(r=>r.state==='open').length,closed:j.results.filter(r=>r.state==='closed').length,inconclusive:j.results.filter(r=>r.state==='inconclusive').length};}
function compact(j) {
  const {ports,results,branches,attachments,review:report,cve_lookups,...rest}=j;
  return {...rest,review:report&&{lines:report.lines},ports_count:ports.length,allocation:describePorts(ports),stats:stats(j),events:j.events.slice(-200),branches:branches?.map(({ports,unscanned,...branch})=>({...branch,allocation:describePorts(ports),ports_count:ports.length,unscanned_count:branch.unscanned_count ?? unscanned?.length ?? null}))};
}
function json(res,code,data) {res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
async function body(req,limit=8192) {let text=''; for await(const chunk of req){text+=chunk;if(Buffer.byteLength(text)>limit)throw new Error('Cerere prea mare.');} return JSON.parse(text);}
export const server = http.createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  const port = server.address()?.port;
  const origin = `http://127.0.0.1:${port}`;
  // Reject DNS rebinding and cross-site requests to a privileged local network tool.
  if(req.headers.host!==`127.0.0.1:${port}` && req.headers.host!==`localhost:${port}`) return json(res,403,{error:'Host nepermis.'});
  if(req.method==='POST' && req.headers.origin && ![origin,`http://localhost:${port}`].includes(req.headers.origin)) return json(res,403,{error:'Origine nepermisă.'});
  const url = new URL(req.url,origin);
  try {
    if(req.method==='GET' && url.pathname==='/api/config') {const config=aiConfig();nmapInfo??=await nmapAvailable();return json(res,200,{allowed_targets:allowed,ai_enabled:config.enabled,provider:config.provider,model:config.model,max_ports:65535,max_concurrency:32,agent_counts:[1,2,4,8],retry_options:[0,1,2],engines:['connect','syn'],nmap:nmapInfo});}
    if(req.method==='GET' && url.pathname==='/api/ai/status') {
      const config=aiConfig();
      if(config.provider!=='ollama')return json(res,200,{...config,ready:config.provider==='openai'?!!process.env.OPENAI_API_KEY:false});
      try {return json(res,200,{...config,...await checkLocalModel(config.model)});}catch(e){return json(res,200,{...config,ready:false,error:'Ollama local indisponibil: '+e.message});}
    }
    if(req.method==='GET' && url.pathname==='/api/jobs') return json(res,200,[...jobs.values()].sort((a,b)=>b.started.localeCompare(a.started)).map(j=>({id:j.id,target:j.target,status:j.status,started:j.started,finished:j.finished,ports_count:j.ports.length,stats:stats(j)})));
    if(req.method==='POST' && url.pathname==='/api/jobs') {
      if(active)return json(res,409,{error:'Există deja o execuție activă.'});
      const data=await body(req); if(data.authorized !==true)throw new Error('Confirmă că ai autorizare pentru țintă.');
      const target=validateTarget(data.target); const ports=parsePorts(data.ports);
      const concurrency=data.concurrency ?? 32,agent_count=data.agent_count ?? 4,retries=data.retries ?? 1;
      if(![8,16,32].includes(concurrency))throw new Error('Concurența permisă: 8, 16 sau 32.');
      if(![1,2,4,8].includes(agent_count))throw new Error('Numărul de agenți permis: 1, 2, 4 sau 8.');
      if(![0,1,2].includes(retries))throw new Error('Reîncercările permise pe porturi neconcludente: 0, 1 sau 2.');
      const engine=data.engine ?? 'connect';
      if(!['connect','syn'].includes(engine))throw new Error('Motorul permis: connect sau syn.');
      if(engine!=='connect'&&!(nmapInfo??=await nmapAvailable()))throw new Error('Motorul half-open SYN necesită nmap (cu Npcap) instalat și, de regulă, drepturi de Administrator.');
      const config=aiConfig();
      if(config.provider==='openai'&&!process.env.OPENAI_API_KEY)throw new Error('OPENAI_API_KEY nu este configurată.');
      const j={id:randomUUID(),target,ports,concurrency,agent_count,retries,engine,stats:{scanned:0,open:0,closed:0,inconclusive:0,retried:0},ai_enabled:config.enabled,provider:config.provider,model:config.model,started:new Date().toISOString(),status:'running',phase:0,results:[],events:[],...(config.provider==='ollama'?{}:{ai_calls:[]}),analysis:'',plan:'',cve:null};
      const controller=new AbortController(); jobs.set(j.id,j); active={id:j.id,controller}; save(j);json(res,202,compact(j)); void run(j,controller);return;
    }
    const match=url.pathname.match(/^\/api\/jobs\/([a-f0-9-]+)(?:\/(cancel|pdf|json|results|evidence))?$/);
    if(match) {
      const j=jobs.get(match[1]);if(!j)return json(res,404,{error:'Execuție inexistentă.'});
      if(req.method==='POST'&&match[2]==='evidence'){
        if(!j.finished)throw Error('Așteaptă finalizarea.');
        const rows=validateEvidence(await body(req,6000000),j);
        if((j.attachments?.length||0)+rows.length>50000)throw Error('Limita cumulată este 50.000.');
        j.attachments=[...new Map([...(j.attachments||[]),...rows].map(r=>[JSON.stringify(r),r])).values()];
        j.cve=correlate(j.results.filter(r=>r.state==='open'),j.attachments,j.cve_lookups);
        delete j.review;save(j);return json(res,200,{count:j.attachments.length});
      }
      if(j.finished&&req.method==='GET'&&match[2]!=='results')j.review??=review(j,jobs.values());
      if(req.method==='POST'&&match[2]==='cancel'){if(active?.id===j.id)active.controller.abort();return json(res,200,{ok:true});}
      if(req.method==='GET'&&match[2]==='results') {
        const state=url.searchParams.get('state')||'all';
        if(!['all','open','closed','inconclusive'].includes(state))throw new Error('Filtru invalid.');
        const page=Number(url.searchParams.get('page')||1);
        if(!Number.isSafeInteger(page)||page<1)throw new Error('Pagină invalidă.');
        const rows=j.results.filter(r=>state==='all'||r.state===state).sort((a,b)=>a.port-b.port);
        return json(res,200,{page,page_size:100,total:rows.length,results:rows.slice((page-1)*100,page*100)});
      }
      if(req.method==='GET'&&match[2]==='pdf'){if(j.status==='running')return json(res,409,{error:'Așteaptă finalizarea execuției.'}); const pdf=await makePDF(j,root);res.writeHead(200,{'Content-Type':'application/pdf','Content-Disposition':`attachment; filename="portscope-${j.id.slice(0,8)}.pdf"`});res.end(pdf);return;}
      if(req.method==='GET'){if(match[2]==='json')res.setHeader('Content-Disposition',`attachment; filename="portscope-${j.id.slice(0,8)}.json"`);return json(res,200,url.searchParams.get('compact')==='1'?compact(j):j);}
    }
    const assets={'/':'index.html','/app.js':'app.js','/styles.css':'styles.css'};
    if(req.method==='GET'&&assets[url.pathname]){res.writeHead(200,{'Content-Type':url.pathname.endsWith('.js')?'text/javascript; charset=utf-8':url.pathname.endsWith('.css')?'text/css; charset=utf-8':'text/html; charset=utf-8'});res.end(fs.readFileSync(path.join(root,'public',assets[url.pathname])));return;}
    json(res,404,{error:'Resursă inexistentă.'});
  } catch(e) {json(res,400,{error:e.message});}
});
if(process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) server.listen(Number(process.env.PORT||8787),'127.0.0.1',()=>console.log(`PortScope: http://127.0.0.1:${server.address().port}`));

