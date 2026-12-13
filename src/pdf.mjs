import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
export function makePDF(job, root) {
  const bundled=path.resolve(path.dirname(process.execPath),'../../python/python.exe');
  const python=process.env.PDF_PYTHON || (fs.existsSync(bundled)?bundled:'python');
  return new Promise((resolve,reject)=>{
    const child=spawn(python,[path.join(root,'src','report.py')],{windowsHide:true,stdio:['pipe','pipe','pipe']});
    const chunks=[]; let error=''; const timer=setTimeout(()=>child.kill(),30000);
    child.stdout.on('data',c=>chunks.push(c));child.stderr.on('data',c=>error+=c);
    child.on('error',()=>{clearTimeout(timer);reject(new Error('Python indisponibil. Configurează PDF_PYTHON conform README.'));});
    child.on('close',code=>{clearTimeout(timer);code===0?resolve(Buffer.concat(chunks)):reject(new Error('Generarea PDF a eșuat. Verifică Python și reportlab.'));});
    child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify(job));
  });
}
