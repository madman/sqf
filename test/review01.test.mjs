import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync,execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import * as fs from 'node:fs'
import {captureLocalSubject,publishLocalRun,readLatestPointer,verifyPublishedRunDir} from '../dist/local-subject/index.js'
function check(name,fn){
 test(name,async t=>{
 const base=fs.mkdtempSync(join(tmpdir(),'review01-')),root=join(base,'repo')
 fs.mkdirSync(root)
 const git=(...args)=>execFileSync('git',['-C',root,...args],{stdio:'pipe'})
 const write=(p,data='sample')=>fs.writeFileSync(join(root,p),data)
 const snap=(hook)=>{const r=captureLocalSubject({startDir:root,beforeFileReadHook:hook});assert.ok(r.ok);return r.subject}
 const pub=(runId,hook)=>publishLocalRun({worktreeRoot:root,runId,subject:snap(),beforeLatestUpdateHook:hook})
 try{
 git('init','-q','--object-format=sha256')
 fs.mkdirSync(join(root,'src'));write('src/a');write('go.mod','module example.com/demo\n');write('z')
 git('add','.');git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','base')
 await fn({root,base,write,snap,pub,git,t})
 }finally{fs.rmSync(base,{recursive:true,force:true})}
 })
}
check('01 volatile names',({root,write,snap})=>{
 const s=snap();fs.mkdirSync(join(root,'.sqf/logs'),{recursive:true});write('.sqf/logs/event')
 assert.equal(snap().manifestDigest,s.manifestDigest)
})
check('02 disappeared file',({root,write,snap})=>{
 write('b');const s=snap(p=>{if(p==='b')fs.unlinkSync(join(root,p))})
 assert.ok(!s.stable&&!s.complete)
})
check('03 mixed snapshot',({write,snap})=>{
 const s=snap(p=>{if(p==='z')write('go.mod','module example.org/new\n')})
 assert.ok(!s.stable&&!s.complete)
})
check('04 POSIX filename',({write,snap})=>{
 write('src\\a','distinct');const s=snap()
 assert.ok(s.entries.some(e=>e.path==='src\\a'&&e.kind==='file'))
})
check('05 parent link',({base,root,snap})=>{
 fs.renameSync(join(root,'src'),join(base,'fixture'))
 fs.symlinkSync(join(base,'fixture'),join(root,'src'))
 assert.ok(!snap().entries.some(e=>e.path==='src/a'&&e.kind==='file'))
})
for(const field of ['runId','manifestDigest','subjectDigest','stable','complete','extra','temporary','duplicate']){
 check('06 metadata '+field,({pub,root})=>{
 const first=pub('first');assert.ok(first.ok)
 const result=pub('next',dir=>{
 const file=join(dir,'complete.json'),b=fs.readFileSync(file,'utf8'),obj=JSON.parse(b)
 if(field==='temporary')return fs.writeFileSync(join(dir,'.tmp-stray'),'x')
 if(field==='duplicate')return fs.writeFileSync(file,'{"runId":"different",'+b.slice(1))
 obj[field]=typeof obj[field]==='boolean'?!obj[field]:'different'
 fs.writeFileSync(file,JSON.stringify(obj))
 })
 assert.equal(result.ok,false)
 assert.equal(readLatestPointer(root).pointer.runId,'first')
 assert.ok(verifyPublishedRunDir(first.runDir).ok)
 })
}
check('07 interrupted',({root,pub})=>{
 assert.ok(pub('first').ok);assert.equal(pub('next',()=>{throw Error('interrupted')}).ok,false)
 assert.equal(readLatestPointer(root).pointer.runId,'first')
})
check('08 read only',({root,pub,t})=>{
 if(process.getuid()===0)return t.skip('needs unprivileged user')
 assert.ok(pub('first').ok);const d=join(root,'.sqf/runs');fs.chmodSync(d,0o555)
 try{assert.equal(pub('next').ok,false);assert.equal(readLatestPointer(root).pointer.runId,'first')}finally{fs.chmodSync(d,0o755)}
})
check('09 concurrent ID',async({root,pub,snap})=>{
 assert.ok(pub('init').ok)
 const mod=new URL('../dist/local-subject/index.js',import.meta.url).href
 const code='import {publishLocalRun} from '+JSON.stringify(mod)+';console.log(JSON.stringify(publishLocalRun('+JSON.stringify({worktreeRoot:root,runId:'collision',subject:snap()})+')))'
 const results=await Promise.all([1,2].map(async()=>JSON.parse((await promisify(execFile)(process.execPath,['--input-type=module','-e',code])).stdout)))
 assert.equal(results.filter(x=>x.ok).length,1)
 assert.equal(results.find(x=>!x.ok).reason,'run_directory_already_exists')
 assert.ok(verifyPublishedRunDir(join(root,'.sqf/runs/collision')).ok)
})
