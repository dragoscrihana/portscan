import {test,after,before} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import fs from 'node:fs';
import {validateTarget,parsePorts,probe,server} from '../server.mjs';

test('perimetru: refuză IP public, hostnames, ținte nepermise și formate ambigue',()=>{
  assert.equal(validateTarget('127.0.0.1',['127.0.0.1']),'127.0.0.1');
  assert.equal(validateTarget('192.168.1.7',['192.168.1.7']),'192.168.1.7');
  for(const ip of ['8.8.8.8','localhost','127.1','192.168.1.8','169.254.169.254','::ffff:8.8.8.8'])assert.throws(()=>validateTarget(ip,['8.8.8.8','127.0.0.1','169.254.169.254','::ffff:8.8.8.8']));
});
test('buget: porturi valide, deduplicare și plafon strict',()=>{
  assert.deepEqual(parsePorts('80, 443,80'),[80,443]);
  assert.deepEqual(parsePorts('80-82,81,443'),[80,81,82,443]);
  const all=parsePorts('1-65535');assert.equal(all.length,65535);assert.equal(all[0],1);assert.equal(all.at(-1),65535);
  for(const value of ['', '0','65536','100-80','0-65535','1;whoami'])assert.throws(()=>parsePorts(value));
});
test('probă reală: conexiune deschisă, refuz și anulare',async()=>{
  const listener=net.createServer(s=>s.end());await new Promise(r=>listener.listen(0,'127.0.0.1',r));
  const port=listener.address().port;
  assert.equal((await probe('127.0.0.1',port)).state,'open');
  await new Promise(r=>listener.close(r));
  assert.equal((await probe('127.0.0.1',port)).state,'closed');
  const abort=new AbortController();abort.abort();assert.equal((await probe('127.0.0.1',port,abort.signal)).state,'cancelled');
});
let base;
before(async()=>{await new Promise(r=>server.listen(0,'127.0.0.1',r));base=`http://127.0.0.1:${server.address().port}`;});
after(()=>new Promise(r=>server.close(r)));
test('API: autentificarea perimetrului, origine, rezultate reale și raport PDF',async()=>{
  const post=data=>fetch(base+'/api/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  assert.equal((await post({target:'127.0.0.1',ports:'80'})).status,400);
  assert.equal((await post({target:'8.8.8.8',ports:'80',authorized:true})).status,400);
  assert.equal((await fetch(base+'/api/jobs',{method:'POST',headers:{Origin:'https://example.com'},body:'{}'})).status,403);
  const hostStatus=await new Promise((resolve,reject)=>{const req=http.get(base+'/api/config',{headers:{Host:'attacker.example'}},res=>{res.resume();resolve(res.statusCode);});req.on('error',reject);});
  assert.equal(hostStatus,403);
  const created=await post({target:'127.0.0.1',ports:String(server.address().port),authorized:true});assert.equal(created.status,202);
  let j=await created.json();
  for(let n=0;n<100&&j.status==='running';n++){await new Promise(r=>setTimeout(r,40));j=await(await fetch(base+'/api/jobs/'+j.id)).json();}
  assert.equal(j.status,'completed');assert.equal(j.results[0].state,'open');assert.equal(j.ai_calls.length,0);
  const compact=await(await fetch(base+'/api/jobs/'+j.id+'?compact=1')).json();assert.equal(compact.results,undefined);assert.equal(compact.ports,undefined);assert.equal(compact.stats.open,1);assert.equal(compact.ports_count,1);
  const rows=await(await fetch(base+'/api/jobs/'+j.id+'/results?state=open')).json();assert.equal(rows.total,1);assert.equal(rows.results[0].state,'open');
  assert.equal((await fetch(base+'/api/jobs/'+j.id+'/results?page=-1')).status,400);
  const pdf=await fetch(base+'/api/jobs/'+j.id+'/pdf');assert.equal(pdf.status,200);assert.equal(pdf.headers.get('content-type'),'application/pdf');const bytes=Buffer.from(await pdf.arrayBuffer());assert.equal(bytes.subarray(0,5).toString(),'%PDF-');
  fs.mkdirSync(new URL('../tmp/',import.meta.url),{recursive:true});fs.writeFileSync(new URL('../tmp/test-report.pdf',import.meta.url),bytes);
  fs.unlinkSync(new URL('../data/'+j.id+'.json',import.meta.url));
});
test('API: o singură execuție și anulare cu rezultate parțiale',async()=>{
  const start=await fetch(base+'/api/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:'127.0.0.1',ports:'1-65535',authorized:true})});
  let job=await start.json();assert.equal(start.status,202);
  const duplicate=await fetch(base+'/api/jobs',{method:'POST',body:'{}'});assert.equal(duplicate.status,409);
  assert.equal((await fetch(base+'/api/jobs/'+job.id+'/cancel',{method:'POST'})).status,200);
  for(let n=0;n<100&&job.status==='running';n++){await new Promise(r=>setTimeout(r,30));job=await(await fetch(base+'/api/jobs/'+job.id)).json();}
  assert.equal(job.status,'cancelled');assert.ok(job.results.length<65535);assert.equal(job.stats.active,0);assert.ok(job.stats.peak_connections<=32);
  fs.unlinkSync(new URL('../data/'+job.id+'.json',import.meta.url));
});
