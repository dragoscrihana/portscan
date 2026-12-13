import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parsePorts,balancedPartitions,scanPool,summarizeResults} from '../src/scanning.mjs';
import {runBatchScanAgent} from '../src/local-agents.mjs';
const reply=message=>({ok:true,json:async()=>({model:'fixture',done:true,done_reason:'stop',prompt_eval_count:10,eval_count:5,message:{role:'assistant',...message}})});
const call=args=>({function:{name:'scan_assigned_ports',arguments:args}});

test('toate cele 65535 porturi sunt alocate o singură dată între 8 agenți',()=>{
  const ports=parsePorts('1-65535'),branches=balancedPartitions(ports,8),assigned=branches.flatMap(b=>b.ports);
  assert.equal(branches.length,8);assert.equal(assigned.length,65535);assert.equal(new Set(assigned).size,65535);assert.deepEqual(assigned,ports);
  assert.ok(Math.max(...branches.map(b=>b.ports.length))-Math.min(...branches.map(b=>b.ports.length))<=8);
});
test('scanare paralelă: plafon comun respectat și fără probe duplicate',async()=>{
  const signal=new AbortController().signal,seen=new Set();let active=0,peak=0;
  await Promise.all(balancedPartitions(parsePorts('1-256'),4).map(b=>scanPool(b.ports,8,signal,async port=>{
    assert.ok(!seen.has(port));seen.add(port);active++;peak=Math.max(peak,active);await new Promise(r=>setTimeout(r,2));active--;return {port,state:'closed'};
  })));
  assert.equal(seen.size,256);assert.equal(active,0);assert.ok(peak>1&&peak<=32);
});
test('anularea nu programează alte probe și așteaptă încheierea celor active',async()=>{
  const controller=new AbortController();let started=0,active=0;
  await scanPool(parsePorts('1-100'),8,controller.signal,async port=>{started++;active++;controller.abort();await new Promise(r=>setTimeout(r,2));active--;return {port,state:'cancelled'};});
  assert.equal(active,0);assert.ok(started<=8);
});
test('eroarea unei probe oprește programarea și așteaptă golirea poolului',async()=>{
  let active=0;
  await assert.rejects(()=>scanPool(parsePorts('1-100'),8,undefined,async port=>{active++;try{await new Promise(r=>setTimeout(r,2));if(port===1)throw Error('fixture');return {port,state:'closed'};}finally{active--;}}));
  assert.equal(active,0);
});
test('agentul de lot nu poate extinde porturile sau ținta și execută lotul o singură dată',async()=>{
  let turn=0,executed=0;const bodies=[];
  const result=await runBatchScanAgent({role:'Agent TCP',ports:parsePorts('1-256'),target:'127.0.0.1',model:'fixture',concurrency:8,scan:async port=>{executed++;return {port,state:'closed'};},request:async(url,options)=>{
    bodies.push(JSON.parse(options.body));turn++;
    if(turn===1)return reply({tool_calls:[call({target:'8.8.8.8'}),call({}),call({})]});
    return reply({content:'Rezumat.'});
  }});
  assert.equal(executed,256);assert.equal(result.unscanned,0);
  assert.ok(JSON.stringify(bodies[0]).length<4000);assert.ok(JSON.stringify(bodies[1]).length<6000);
});
test('sumarul pentru AI are dimensiune limitată chiar pentru 65535 porturi deschise',()=>{
  const results=parsePorts('1-65535').map(port=>({port,state:'open',service:'Necunoscut'})),summary=summarizeResults(results);
  assert.equal(summary.counts.open,65535);assert.equal(summary.open_sample.length,32);assert.equal(summary.open_omitted,65503);assert.ok(JSON.stringify(summary).length<4000);
});
