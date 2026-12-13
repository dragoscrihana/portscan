export function parsePorts(value) {
  if(typeof value!=='string'||!value.trim()||value.length>8192) throw new Error('Introdu porturi sau intervale, de exemplu 22,80,443 sau 1-65535.');
  const ports=new Set();
  for(const entry of value.trim().split(',')) {
    const match=entry.trim().match(/^(\d+)(?:\s*-\s*(\d+))?$/);
    if(!match) throw new Error('Format invalid. Folosește porturi și intervale separate prin virgulă.');
    const start=Number(match[1]),end=Number(match[2]||match[1]);
    if(start<1||end>65535||start>end||!Number.isInteger(start)||!Number.isInteger(end)) throw new Error('Porturile trebuie să fie între 1 și 65535, iar intervalele în ordine crescătoare.');
    for(let port=start;port<=end;port++)ports.add(port);
  }
  return [...ports].sort((a,b)=>a-b);
}
export function balancedPartitions(ports,count) {
  if(![1,2,4,8].includes(count)) throw new Error('Numărul de agenți trebuie să fie 1, 2, 4 sau 8.');
  const size=Math.ceil(ports.length/count),branches=[];
  for(let index=0;index<count&&index*size<ports.length;index++)branches.push({role:`Agent TCP ${index+1}`,ports:ports.slice(index*size,(index+1)*size)});
  return branches;
}
export function describePorts(ports) {
  if(ports.length<=16)return ports.join(', ');
  return `${ports.length.toLocaleString('ro-RO')} porturi (min ${ports[0]}, max ${ports.at(-1)})`;
}
export async function scanPool(ports,concurrency,signal,scan) {
  if(!Number.isInteger(concurrency)||concurrency<1||concurrency>32)throw new Error('Concurență invalidă.');
  let cursor=0,failure=null;const results=[];
  await Promise.all(Array.from({length:Math.min(concurrency,ports.length)},async()=>{
    while(!failure&&!signal?.aborted&&cursor<ports.length){const port=ports[cursor++];try{const result=await scan(port);if(result.state!=='cancelled')results.push(result);}catch(e){failure=e;}}
  }));
  if(failure)throw failure;
  return results;
}
export function summarizeResults(results,requested=results.length) {
  const counts={open:0,closed:0,inconclusive:0},errors={};const open=[];
  for(const r of results){if(r.state in counts)counts[r.state]++;if(r.state==='open'&&open.length<32)open.push({port:r.port,service_hint:r.service,service_verified:!!r.service_verified,...(r.version?{product:r.product,version:r.version}:{}),...(r.banner?{banner:r.banner.slice(0,120)}:{})});if(r.state==='inconclusive')errors[r.evidence]=(errors[r.evidence]||0)+1;}
  return {requested,scanned:results.length,counts,open_sample:open,open_omitted:Math.max(0,counts.open-open.length),inconclusive_evidence:errors};
}
