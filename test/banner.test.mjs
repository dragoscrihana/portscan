import {test} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {grabBanner,identify,enrich} from '../src/banner.mjs';
import {runJob} from '../src/runner.mjs';

// Local TCP server: onConnect receives the socket and decides what to send.
async function serve(onConnect){
  const server=net.createServer(onConnect);
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  return {port:server.address().port,close:()=>new Promise(r=>server.close(r))};
}
const opts={timeout:300};

test('banner pasiv SSH: produs și versiune OpenSSH',async()=>{
  const s=await serve(c=>c.write('SSH-2.0-OpenSSH_9.3p2 Debian-1\r\n'));
  try{
    const g=await grabBanner('127.0.0.1',s.port,opts);
    assert.equal(g.probe,'pasiv');
    assert.match(g.banner,/OpenSSH_9\.3p2/);
    assert.deepEqual(identify(g),{service:'SSH',product:'OpenSSH',version:'9.3p2'});
  }finally{await s.close();}
});

test('serviciu tăcut: se trimite HEAD și se citește antetul Server',async()=>{
  let request='';
  const s=await serve(c=>c.on('data',d=>{request+=d;if(request.includes('\r\n\r\n'))c.end('HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n');}));
  try{
    const g=await grabBanner('127.0.0.1',s.port,opts);
    assert.equal(g.probe,'HTTP HEAD');
    assert.match(request,/^HEAD \/ HTTP\/1\.0\r\n/);
    assert.deepEqual(identify(g),{service:'HTTP',product:'Apache httpd',version:'2.4.49'});
  }finally{await s.close();}
});

test('salutul binar MySQL / MariaDB este decodat',()=>{
  const greeting=v=>Buffer.concat([Buffer.from([0x20,0,0,0,0x0a]),Buffer.from(v+'\0','latin1'),Buffer.alloc(20)]);
  assert.deepEqual(identify({raw:greeting('8.0.36')}),{service:'MySQL',product:'MySQL',version:'8.0.36'});
  assert.deepEqual(identify({raw:greeting('5.5.5-10.11.6-MariaDB-1')}),{service:'MySQL',product:'MariaDB',version:'10.11.6'});
});

test('FTP, SMTP, Redis și bannere necunoscute',()=>{
  const id=t=>identify({raw:Buffer.from(t)});
  assert.deepEqual(id('220 (vsFTPd 3.0.5)\r\n'),{service:'FTP',product:'vsftpd',version:'3.0.5'});
  assert.equal(id('220 mail.local ESMTP Postfix\r\n').service,'SMTP');
  assert.deepEqual(id('$300\r\n# Server\r\nredis_version:6.0.16\r\n'),{service:'Redis',product:'Redis',version:'6.0.16'});
  assert.equal(id('ceva binar necunoscut'),null);
});

test('pe portul Redis se trimite INFO server, nu HTTP',async()=>{
  // The real port 6379 may be taken; we check the request choice through an injected connect.
  let sent='';
  const s=await serve(c=>c.on('data',d=>{sent+=d;c.end('$20\r\nredis_version:7.2.4\r\n');}));
  try{
    const g=await grabBanner('127.0.0.1',6379,{...opts,connect:()=>net.connect({host:'127.0.0.1',port:s.port})});
    assert.equal(sent,'INFO server\r\n');
    assert.equal(identify(g).version,'7.2.4');
  }finally{await s.close();}
});

test('server complet tăcut: fără banner, cu încercările notate',async()=>{
  const s=await serve(c=>c.resume()); // silent, but reads (otherwise it would not notice the close)
  try{
    const g=await grabBanner('127.0.0.1',s.port,opts);
    assert.equal(g.banner,null);
    assert.equal(g.attempts.length,2);
    const r=enrich({port:s.port,state:'open',service:'Necunoscut'},g);
    assert.equal(r.service,'Necunoscut');assert.equal(r.service_verified,undefined);
  }finally{await s.close();}
});

test('anularea oprește banner grabbing-ul',async()=>{
  const s=await serve(c=>c.resume()); // silent, but reads (otherwise it would not notice the close)
  try{
    const c=new AbortController();setTimeout(()=>c.abort(),50);
    const t=performance.now();
    const g=await grabBanner('127.0.0.1',s.port,{timeout:5000,signal:c.signal});
    assert.ok(performance.now()-t<1000);assert.equal(g.banner,null);
  }finally{await s.close();}
});

test('enrich: serviciul identificat înlocuiește ipoteza după port',()=>{
  const r=enrich({port:8080,state:'open',service:'HTTP alternativ'},{banner:'SSH-2.0-OpenSSH_8.9p1',raw:Buffer.from('SSH-2.0-OpenSSH_8.9p1\r\n'),probe:'pasiv',attempts:[]});
  assert.equal(r.service,'SSH · OpenSSH 8.9p1');assert.equal(r.port_hint,'HTTP alternativ');
  assert.equal(r.service_verified,true);assert.equal(r.version,'8.9p1');
});

test('runner: faza de banner rulează mereu, doar pe porturile deschise, iar versiunea intră în căutarea CVE',async()=>{
  const j={target:'127.0.0.1',ports:[22,23],concurrency:4,agent_count:1,retries:0,provider:'none',ai_enabled:false,
    stats:{scanned:0,open:0,closed:0,inconclusive:0,retried:0},results:[],events:[],phase:0};
  const probe=async(t,port)=>({port,state:port===22?'open':'closed',evidence:'x',latency_ms:1,service:'SSH'});
  const asked=[],looked=[];
  const grab=async(t,port)=>{asked.push(port);return {banner:'SSH-2.0-OpenSSH_9.3p2',raw:Buffer.from('SSH-2.0-OpenSSH_9.3p2\r\n'),probe:'pasiv',attempts:['pasiv: 22 octeți']};};
  const lookupCves=async s=>{looked.push(`${s.product} ${s.version}`);return {product:s.product,version:s.version,findings:[{cve:'CVE-2024-6387',cvss:8.1,severity:'Înalt',kev:false,epss:0.4,affects:'< 9.8',fixed:'9.8',summary:'x',ref:'r'}]};};
  await runJob(j,{probe,grab,lookupCves,save(){},log(){},ai:async()=>null,controller:new AbortController()});
  assert.deepEqual(asked,[22]);
  const open=j.results.find(r=>r.port===22);
  assert.equal(open.service_verified,true);assert.equal(j.stats.banners_identified,1);
  assert.deepEqual(looked,['OpenSSH 9.3p2']);
  assert.ok(j.cve.findings.some(f=>f.cve==='CVE-2024-6387'&&f.port===22&&/banner/.test(f.source)));
});
