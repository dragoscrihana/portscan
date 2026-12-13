import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runJob} from '../src/runner.mjs';

function makeJob(retries){
  return {target:'127.0.0.1',ports:[80,81],concurrency:4,agent_count:1,retries,provider:'none',ai_enabled:false,
    stats:{scanned:0,open:0,closed:0,inconclusive:0,retried:0},results:[],events:[],phase:0};
}
const harness=probe=>({probe,save(){},log(){},ai:async()=>null,controller:new AbortController()});

test('un port neconcludent este reîncercat până la limită, apoi reclasificat',async()=>{
  const calls={};
  // first probe on each port: inconclusive; second: open
  const probe=async(target,port)=>{calls[port]=(calls[port]||0)+1;
    return calls[port]===1?{port,state:'inconclusive',evidence:'Timeout',latency_ms:1,service:'x'}
                          :{port,state:'open',evidence:'TCP connect reușit',latency_ms:1,service:'x'};};
  const j=makeJob(1);
  await runJob(j,harness(probe));
  assert.equal(calls[80],2);assert.equal(calls[81],2);
  assert.equal(j.stats.open,2);assert.equal(j.stats.inconclusive,0);
  assert.equal(j.stats.retried,2);
  assert.ok(j.results.every(r=>r.attempts===2&&/2 încercări/.test(r.evidence)));
  assert.equal(j.status,'completed');
});

test('fără reîncercare, rezultatul neconcludent rămâne neconcludent',async()=>{
  let count=0;
  const probe=async(target,port)=>{count++;return {port,state:'inconclusive',evidence:'Timeout',latency_ms:1,service:'x'};};
  const j=makeJob(0);
  await runJob(j,harness(probe));
  assert.equal(count,2);assert.equal(j.stats.inconclusive,2);assert.equal(j.stats.retried,0);
});

test('reîncercarea se oprește când portul devine închis (nu insistă)',async()=>{
  const calls={};
  const probe=async(target,port)=>{calls[port]=(calls[port]||0)+1;
    return calls[port]===1?{port,state:'inconclusive',evidence:'Timeout',latency_ms:1,service:'x'}
                          :{port,state:'closed',evidence:'ECONNREFUSED',latency_ms:1,service:'x'};};
  const j=makeJob(2);
  await runJob(j,harness(probe));
  // the second probe returns 'closed', so no third one is made
  assert.equal(calls[80],2);assert.equal(j.stats.closed,2);assert.equal(j.stats.retried,2);
});
