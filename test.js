import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import worker from './worker.js'
const root='http://127.0.0.1:3107'
test('API and access rules',async t=>{
 const password='temporary-'+crypto.randomUUID()
 const proc=spawn(process.execPath,['server.js'],{env:{...process.env,LOCAL:'1',RENDER:'',PORT:'3107',DB_PATH:':memory:',ADMIN_PASSWORD:password},stdio:'inherit'})
 t.after(()=>proc.kill())
 for(let i=0;i<60;i++){try{if((await fetch(root+'/health')).ok)break}catch{}await new Promise(r=>setTimeout(r,50))}
 let cookie=''
 async function call(path,body,status=200){
 const r=await fetch(root+path,{method:body?'POST':'GET',headers:{cookie,'content-type':'application/json'},body:JSON.stringify(body)})
 if(r.headers.has('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0]
 const text=await r.text()
 assert.equal(r.status,status,text)
 return r.headers.get('content-type').includes('json')?JSON.parse(text):text
 }
 const dash=()=>call('/api/dashboard')
 await call('/api/dashboard',undefined,401)
 await call('/api/login',{password:'no'},401)
 await call('/api/login',{password})
 const {keys}=await call('/api/create',{days:0,count:2})
 assert.equal(keys.length,2)
 const a={key:keys[0],hwid:'a'},b={...a,hwid:'b'}
 const id=(await dash()).keys.find(k=>a.key.endsWith(k.hint)).id
 await call('/api/check',a)
 await call('/api/check',b)
 const results=await Promise.all([a,b].map(body=>fetch(root+'/api/verify',{method:'POST',body:JSON.stringify(body),headers:{'content-type':'application/json'}})))
 assert.deepEqual(results.map(r=>r.status).sort(),[200,403])
 const key=(action,extra={})=>call('/api/key',{id,action,...extra})
 await key('device',{hwid:'a'})
 await call('/api/verify',b,403)
 await call('/api/verify',a)
 await key('deny');await call('/api/verify',a,403);await key('allow')
 await call('/api/block',{hwid:'a'});await call('/api/verify',a,403)
 await call('/api/block',{hwid:'a',remove:true})
 await key('device');await call('/api/verify',b)
 await key('expiry',{days:1})
 assert.ok((await call('/api/verify',b)).expiry>Date.now())
 const file={name:'demo.lua',scope:'private',body:'hello'}
 const f=await call('/api/file',file),raw='/raw/'+f.id
 await call(raw,undefined,403);await call(raw,a,403)
 assert.equal(await call(raw,b),'hello')
 const old=await call('/api/file',{id:f.id,action:'read'})
 await call('/api/file',{...old,body:'updated',scope:'public'})
 await call('/api/file',old,409)
 assert.equal(await call(raw),'updated')
 await call('/api/file',{id:f.id,action:'delete'})
 await call(raw,undefined,404)
 await key('delete');await call('/api/verify',b,403)
 await call('/api/logout',{});await call('/api/dashboard',undefined,401)
})
test('Worker pages and origin',async()=>{
 const request=(path,init)=>worker.fetch(new Request('https://test.workers.dev'+path,init),{})
 for(const path of ['/','/admin','/app.js','/style.css'])assert.equal((await request(path)).status,200)
 assert.equal((await request('/api/login',{method:'POST',headers:{Origin:'https://other.test'}})).status,403)
 assert.equal((await request('/api/check')).status,503)
})
