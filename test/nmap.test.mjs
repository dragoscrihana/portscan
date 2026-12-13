import {test} from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {toPortSpec,synScan,nmapScan,NMAP_FLAGS} from '../src/nmap.mjs';

test('toPortSpec compactează porturile în intervale scurte',()=>{
  assert.equal(toPortSpec([22,80,443]),'22,80,443');
  assert.equal(toPortSpec([1,2,3,4,5]),'1-5');
  assert.equal(toPortSpec([22,80,81,82,443,1000,1001]),'22,80-82,443,1000-1001');
  assert.equal(toPortSpec(Array.from({length:65535},(_,i)=>i+1)),'1-65535');
});

// Fake nmap: emits XML/stderr and an exit code without running anything.
function fakeNmap(xml,{code=0,stderr=''}={}){
  return ()=>{const ch=new EventEmitter();ch.stdout=new EventEmitter();ch.stderr=new EventEmitter();ch.kill=()=>{};
    queueMicrotask(()=>{if(xml)ch.stdout.emit('data',Buffer.from(xml));if(stderr)ch.stderr.emit('data',Buffer.from(stderr));ch.emit('close',code);});
    return ch;};
}
const XML=`<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh"/></port>
<port protocol="tcp" portid="23"><state state="closed" reason="reset" reason_ttl="64"/></port>
<port protocol="tcp" portid="80"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="http"/></port>
</ports></host></nmaprun>`;

test('synScan parsează stările nmap în modelul PortScope (open/closed/inconclusive)',async()=>{
  const r=await synScan({target:'127.0.0.1',ports:[22,23,80],request:fakeNmap(XML)});
  assert.equal(r.length,3);
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[22].state,'open');assert.equal(byPort[22].nmap_state,'open');
  assert.equal(byPort[23].state,'closed');assert.equal(byPort[23].nmap_state,'closed');
  assert.equal(byPort[80].state,'inconclusive');assert.equal(byPort[80].nmap_state,'filtered'); // filtered → inconclusive, kept in the evidence
  assert.ok(r.every(x=>x.engine==='syn'&&/nmap -sS/.test(x.evidence)));
});

test('serviceHint are prioritate la numele serviciului afișat',async()=>{
  const r=await synScan({target:'127.0.0.1',ports:[22],request:fakeNmap(XML),serviceHint:p=>p===22?'SSH':null});
  assert.equal(r.find(x=>x.port===22).service,'SSH');
});

test('lipsa privilegiilor dă un mesaj clar, nu un rezultat gol tăcut',async()=>{
  await assert.rejects(
    ()=>synScan({target:'127.0.0.1',ports:[22],request:fakeNmap('',{code:1,stderr:'You requested a scan type which requires root privileges.'})}),
    /privilegii|Administrator/);
});

test('extraports: porturile nelistate primesc starea comprimată de nmap (fără rezultate parțiale)',async()=>{
  const xml=`<?xml version="1.0"?><nmaprun><host><ports>
<extraports state="closed" count="3"><extrareasons reason="resets" count="3"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh"/></port>
</ports></host></nmaprun>`;
  const r=await synScan({target:'127.0.0.1',ports:[22,23,24,25],request:fakeNmap(xml)});
  assert.equal(r.length,4); // all 4 requested ports have a state
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[22].state,'open');
  for(const p of [23,24,25]){assert.equal(byPort[p].state,'closed');assert.match(byPort[p].evidence,/extraports/);}
});

test('nmapScan folosește flagul corect per motor și îl notează în dovadă',async()=>{
  const seen={};
  const rec=flag=>(cmd,args)=>{seen[flag]=args;const ch=new EventEmitter();ch.stdout=new EventEmitter();ch.stderr=new EventEmitter();ch.kill=()=>{};
    queueMicrotask(()=>{ch.stdout.emit('data',Buffer.from(XML));ch.emit('close',0);});return ch;};
  for(const engine of Object.keys(NMAP_FLAGS)){
    const r=await nmapScan({engine,target:'127.0.0.1',ports:[22,23,80],request:rec(NMAP_FLAGS[engine])});
    assert.ok(seen[NMAP_FLAGS[engine]].includes(NMAP_FLAGS[engine])); // the flag appears in the nmap arguments
    assert.ok(r.every(x=>x.engine===engine&&x.evidence.includes('nmap '+NMAP_FLAGS[engine])));
  }
});

test('SYN: open|filtered și filtered devin neconcludent, closed rămâne închis',async()=>{
  const xml=`<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="80"><state state="filtered" reason="no-response"/></port>
<port protocol="tcp" portid="81"><state state="closed" reason="reset"/></port>
<port protocol="udp" portid="53"><state state="open" reason="udp-response"/></port>
</ports></host></nmaprun>`;
  const r=await nmapScan({engine:'syn',target:'127.0.0.1',ports:[80,81],request:fakeNmap(xml)});
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[80].state,'inconclusive');assert.equal(byPort[80].nmap_state,'filtered');
  assert.equal(byPort[81].state,'closed');
  assert.equal(byPort[53],undefined); // only TCP ports are collected
  assert.ok(r.every(x=>x.protocol==='tcp'));
});

test('lot gol nu pornește nmap',async()=>{
  let called=false;
  const r=await synScan({target:'127.0.0.1',ports:[],request:()=>{called=true;}});
  assert.deepEqual(r,[]);assert.equal(called,false);
});
