import test from 'node:test';
import assert from 'node:assert/strict';
import {review,validateEvidence} from '../src/review.mjs';
const j={id:'x',target:'127.0.0.1',ports:[443],results:[{port:443,state:'open'}],started:'2026-01-01T01:00:00Z',finished:'2026-01-01T02:00:00Z',analysis_ai:'Portul 80 este deschis'};
test('istoric comparabil și afirmație fără probe',()=>{
 const old=[1,2,3].map(id=>({...j,id,status:'completed',finished:'2025-12-01T01:00:00Z',results:[{port:443,state:'closed'}]}));
 const r=review(j,old);assert.deepEqual(r.rare,[443]);assert.equal(r.changes.length,1);assert.deepEqual(r.claims,['80']);assert.equal(r.valid,true);
 assert.equal(review({...j,results:j.results.concat(j.results)},[]).valid,false);
});
test('inventar, interval și separarea țintelor',()=>{
 const row={target:j.target,port:443,type:'firewall',action:'deny',at:j.started};
 assert.throws(()=>validateEvidence([{...row,target:'::1'}],j));
 const attachments=validateEvidence([row,{...row,at:'2024-01-01T00:00:00Z'},{...row,type:'inventory',service:'demo',version:'1'}],j);
 const r=review({...j,attachments},[]);assert.equal(r.counts.deny,1);assert.deepEqual(r.inventory,['443 · demo 1']);
});
