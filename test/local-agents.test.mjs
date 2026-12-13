import {test} from 'node:test';
import assert from 'node:assert/strict';
import {aiConfig,checkLocalModel,partitionPorts,runScanAgent,runBatchScanAgent,localChat,localText} from '../src/local-agents.mjs';

const reply=(message,extra={})=>({ok:true,json:async()=>({model:'fixture:local',done:true,done_reason:'stop',prompt_eval_count:10,eval_count:5,message:{role:'assistant',...message},...extra})});
const tc=(ports,extra={})=>({function:{name:'scan_tcp_ports',arguments:{ports,...extra}}});
const ac=(args={})=>({function:{name:'scan_assigned_ports',arguments:args}});

test('configurație locală independentă de cheia cloud și partiții fără suprapunere',()=>{
  assert.deepEqual(aiConfig({AI_PROVIDER:'ollama',OLLAMA_MODEL:'fixture:local',OPENAI_API_KEY:'unused'}),{provider:'ollama',model:'fixture:local',enabled:true});
  assert.equal(aiConfig({}).provider,'none');assert.throws(()=>aiConfig({AI_PROVIDER:'invalid'}));
  const all=[80,22,5432,8787,9999];const assigned=partitionPorts(all).flatMap(b=>b.ports);
  assert.deepEqual([...assigned].sort((a,b)=>a-b),[...all].sort((a,b)=>a-b));assert.equal(new Set(assigned).size,all.length);
});
test('agentul cere unealta, primește dovezile fără contabilizare locală',async()=>{
  const calls=[],usage=[],scanned=[];let turn=0;
  const result=await runScanAgent({role:'Agent Web',ports:[80,443],target:'127.0.0.1',model:'fixture:local',onUsage:u=>usage.push(u),scan:async port=>{scanned.push(port);return {port,state:'open'};},request:async(url,options)=>{
    calls.push(JSON.parse(options.body));return ++turn===1?reply({tool_calls:[tc([443,80])]}):reply({content:'Am primit două rezultate de la unealtă.'});
  }});
  assert.deepEqual(scanned,[443,80]);assert.deepEqual(result.unscanned,[]);
  assert.equal(calls[1].messages.at(-1).role,'tool');assert.equal(JSON.parse(calls[1].messages.at(-1).content).results[0].observation.state,'open');
  assert.deepEqual(usage,[]);
});
test('validatorul refuză extinderi de țintă, porturi nealocate și dubluri fără trafic',async()=>{
  let scanned=0,turn=0;
  const result=await runScanAgent({role:'Test',ports:[80],target:'127.0.0.1',model:'fixture:local',scan:async()=>{scanned++;},request:async()=>++turn===1?reply({tool_calls:[tc([22]),tc([80],{target:'8.8.8.8'}),tc([80,80])]}):reply({content:'Încheiat'})});
  assert.equal(scanned,0);assert.deepEqual(result.unscanned,[80]);
});
test('portul nu se scanează din nou, iar bucla are un plafon de 4 runde',async()=>{
  let scanned=0,turns=0;
  const result=await runScanAgent({role:'Test',ports:[80],target:'127.0.0.1',model:'fixture:local',scan:async p=>{scanned++;return {port:p,state:'closed'};},request:async()=>{turns++;return reply({tool_calls:[tc([80])]});}});
  assert.equal(turns,4);assert.equal(scanned,1);assert.equal(result.results.length,1);
});
test('textul inventat de model nu devine observație de rețea',async()=>{
  const result=await runScanAgent({role:'Test',ports:[80],target:'127.0.0.1',model:'fixture:local',scan:()=>{throw new Error('nu trebuie apelat');},request:async()=>reply({content:'Portul 80 este deschis.'})});
  assert.deepEqual(result.results,[]);assert.deepEqual(result.unscanned,[80]);
});
test('modele cloud, modele fără tools și răspunsuri incomplete nu declanșează scanări',async()=>{
  await assert.rejects(()=>checkLocalModel('fixture:cloud'),/cloud/);
  let count=0;
  await assert.rejects(()=>checkLocalModel('fixture:local',undefined,async()=>({ok:true,json:async()=>++count===1?{models:[{name:'fixture:local'}]}:{capabilities:['completion']}})),/tool calling/);
  await assert.rejects(()=>localChat({role:'Test',model:'fixture',messages:[],request:async()=>reply({content:'trunchiat'},{done_reason:'length'})}),/incomplet/);
});
test('anularea oprește agentul înainte de inferență sau scanare',async()=>{
  const controller=new AbortController();controller.abort();
  await assert.rejects(()=>runScanAgent({role:'Test',ports:[80],target:'127.0.0.1',model:'fixture',signal:controller.signal,scan:()=>assert.fail('scan'),request:()=>assert.fail('inference')}));
});
test('modul SYN: agentul autorizează prin tool calling, iar unealta rulează batchScan (nmap) pe lotul fix',async()=>{
  let batchCalls=0;const lot=[];let turn=0;
  const batchScan=async ports=>{batchCalls++;lot.push(...ports);return ports.map(p=>({port:p,state:'open',service:'x'}));};
  const result=await runBatchScanAgent({role:'Agent SYN 1',ports:[22,80,443],target:'127.0.0.1',model:'fixture:local',batchScan,request:async()=>++turn===1?reply({tool_calls:[ac({})]}):reply({content:'Rezumat SYN.'})});
  assert.equal(batchCalls,1);assert.deepEqual(lot,[22,80,443]);assert.equal(result.results.length,3);assert.equal(result.unscanned,0);
});
test('modul SYN: a doua execuție și argumentele în plus sunt refuzate, nmap rulează o singură dată',async()=>{
  let batchCalls=0,turn=0;
  const batchScan=async ports=>{batchCalls++;return ports.map(p=>({port:p,state:'open'}));};
  await runBatchScanAgent({role:'Agent SYN 1',ports:[22,80],target:'127.0.0.1',model:'fixture:local',batchScan,request:async()=>++turn===1?reply({tool_calls:[ac({}),ac({}),ac({ports:[1,2]})]}):reply({content:'ok'})});
  assert.equal(batchCalls,1);
});
test('raportul folosește un sumar structurat și refuză textul fără structură',async()=>{
  assert.equal(await localText({role:'Raport',input:{},model:'fixture',request:async()=>reply({content:'{"summary":"Observații locale."}'})}),'Observații locale.');
  await assert.rejects(()=>localText({role:'Raport',input:{},model:'fixture',request:async()=>reply({content:'text liber'})}));
});
