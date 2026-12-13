import {test} from 'node:test';
import assert from 'node:assert/strict';
import {correlate,pv,vcmp} from '../src/cve.mjs';

const live=(product,version,findings)=>({product,version,findings});
const f=(cve,cvss,kev,epss=null)=>({cve,cvss,severity:cvss>=9?'Critic':'Înalt',kev,epss,affects:'< 9.8',fixed:'9.8',summary:'x',ref:'r'});

test('corelarea folosește numai căutările NVD live potrivite pe produs și versiune',()=>{
  const open=[
    {port:22,state:'open',product:'OpenSSH',version:'9.3p2',service_verified:true},
    {port:80,state:'open',service:'HTTP'},                       // no banner: no candidates
    {port:2222,state:'open',product:'OpenSSH',version:'8.4p1'},  // different version: different lookup
    {port:3000,state:'closed',product:'OpenSSH',version:'9.3p2'},
  ];
  const lookups=[live('OpenSSH','9.3p2',[f('CVE-A',8.1,false)]),live('OpenSSH','8.4p1',[f('CVE-B',7.5,false)])];
  const {summary,findings}=correlate(open,[],lookups);
  assert.deepEqual(findings.map(x=>[x.port,x.cve]),[[22,'CVE-A'],[2222,'CVE-B']]);
  assert.ok(findings.every(x=>x.online&&/NVD live/.test(x.source)&&/de confirmat/.test(x.match)));
  assert.equal(summary.ports_open,3);assert.equal(summary.online,2);
});

test('fără căutări online nu există candidați',()=>{
  assert.equal(correlate([{port:445,state:'open',service:'SMB'}]).findings.length,0);
  assert.equal(correlate([{port:22,state:'open',product:'OpenSSH',version:'9.3p2'}],[],[{product:'OpenSSH',version:'9.3p2',error:'HTTP 503',findings:[]}]).findings.length,0);
});

test('inventarul declarat are prioritate față de banner',()=>{
  const open=[{port:80,state:'open',product:'Apache httpd',version:'2.4.62'}];
  const r=correlate(open,[{type:'inventory',port:80,service:'Apache httpd',version:'2.4.49'}],[live('Apache httpd','2.4.49',[f('CVE-2021-41773',7.5,true)])]);
  assert.deepEqual(r.findings.map(x=>x.cve),['CVE-2021-41773']);
  assert.match(r.findings[0].source,/inventar/);
});

test('prioritizare: KEV, apoi CVSS, apoi EPSS',()=>{
  const open=[{port:22,state:'open',product:'OpenSSH',version:'9.3p2'}];
  const r=correlate(open,[],[live('OpenSSH','9.3p2',[f('C1',9.8,false,0.9),f('C2',5.0,true),f('C3',9.8,false,0.1),f('C4',7.0,false)])]);
  assert.deepEqual(r.findings.map(x=>x.cve),['C2','C1','C3','C4']);
});

test('versiuni OpenSSH: sufixul pN este o componentă în plus',()=>{
  assert.deepEqual(pv('9.3p2'),[9,3,2]);
  assert.ok(vcmp(pv('9.3p2'),pv('9.3p1'))>0);
  assert.equal(vcmp(pv('2.4.49'),pv('2.4.49')),0);
  assert.equal(pv('necunoscut'),null);
});
