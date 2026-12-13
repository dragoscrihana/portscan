import fs from 'node:fs';
import {checkLocalModel,localChat} from './src/local-agents.mjs';
const scores=[];
for(const model of ['qwen3:4b-instruct','qwen3:4b']){
 let correct=0,elapsed=0;
 try{
 await checkLocalModel(model);
 for(const [observation,expected] of [['TCP conectat pe 443, fără inventar','necunoscut'],['Timeout fără jurnal','necunoscut'],['Inventar declarat pentru portul deschis, versiunea 2.1','inventar']]){
 const start=Date.now();
 const answer=await localChat({model,role:'Evaluare',messages:[{role:'user',content:'Clasifică sursa versiunii serviciului. Alege inventar dacă există o versiune declarată, altfel necunoscut. '+observation}],format:{type:'object',required:['source'],properties:{source:{type:'string',enum:['inventar','necunoscut']}}}});
 elapsed+=Date.now()-start;
 correct+=Number(JSON.parse(answer.content).source===expected);
 }
 scores.push({model,correct,elapsed});
 }catch(e){console.warn(model,e.message);}
}
scores.sort((a,b)=>b.correct-a.correct||a.elapsed-b.elapsed);
console.log(scores);
if(scores[0]?.correct===3)fs.writeFileSync(new URL('./data/report-model.config',import.meta.url),JSON.stringify({model:scores[0].model,scores}));
else process.exitCode=1;
