import {createServer} from 'node:http'
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto'
import {readFileSync} from 'node:fs'
const {DATABASE_URL,ADMIN_PASSWORD,EDGE_SECRET,LOCAL,PORT=3000}=process.env
const local=LOCAL==='1'&&!process.env.RENDER
if(!ADMIN_PASSWORD||ADMIN_PASSWORD.trim().length<12) throw Error("ADMIN_PASSWORD cần ít nhất 12 ký tự")
if(!local&&(!DATABASE_URL||!EDGE_SECRET||EDGE_SECRET.length<32)) throw Error('Thiếu DATABASE_URL hoặc EDGE_SECRET (32+ ký tự)')
let query
if(local){
  const {DatabaseSync}=await import('node:sqlite')
  const db=new DatabaseSync(process.env.DB_PATH||'local.sqlite')
  query=async(s,...args)=>db.prepare(s.replace(/\$(\d+)/g,'?')).all(...[...s.matchAll(/\$(\d+)/g)].map(m=>args[m[1]-1]))
}else{
  const {Pool}=await import('pg')
  const pool=new Pool({connectionString:DATABASE_URL,max:5})
  query=async(s,...args)=>(await pool.query(s,args)).rows
}
for(const sql of [
 'CREATE TABLE IF NOT EXISTS licenses(id text primary key,digest text unique, hint text,label text,state text,device text,expiry bigint,created bigint,hits integer default 0,lastuse bigint)',
 'CREATE TABLE IF NOT EXISTS blocks(device text primary key,label text)',
 'CREATE TABLE IF NOT EXISTS files(id text primary key,name text,body text,scope text,updated bigint)',
 'CREATE TABLE IF NOT EXISTS sessions(token text primary key,expiry bigint)',
 'CREATE TABLE IF NOT EXISTS events(id text primary key,action text,created bigint)'
]) await query(sql)
const hash=s=>createHash('sha256').update(s).digest('hex')
const same=(a,b)=>timingSafeEqual(Buffer.from(hash(a||'')),Buffer.from(hash(b||'')))
const uid=()=>randomBytes(16).toString('hex')
function check(ok,msg='Dữ liệu không hợp lệ',status=400){if(!ok)throw Object.assign(Error(msg),{status})}
function str(v,n=120,min=1){
 check(typeof v==='string'&&v.trim().length>=min&&v.length<=n&&!/[\x00-\x1f]/.test(v))
 return v.trim()
}
const rates=new Map()
function limit(id,n){
 const now=Date.now()
 if(!rates.has(id)||rates.get(id).end<now) rates.set(id,{count:0,end:now+60000})
 check(++rates.get(id).count<=n,'Thử lại sau một phút',429)
}
setInterval(()=>{for(const [k,v] of rates)if(v.end<Date.now())rates.delete(k)
 query('DELETE FROM sessions WHERE expiry<$1',Date.now()).catch(()=>console.error('session cleanup failed'))
},60000).unref()
async function audit(action){
 await query('INSERT INTO events VALUES($1,$2,$3)',uid(),action,Date.now())
 await query('DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY created DESC LIMIT 100 OFFSET 1000)')
}
async function verify(b,bind){
 const key=hash(str(b.key,100)), device=hash(str(b.hwid,256)),now=Date.now()
 const condition="digest=$1 AND state='allow' AND (expiry=0 OR expiry>$2) AND (device IS NULL OR device=$3) AND NOT EXISTS(SELECT 1 FROM blocks WHERE device=$3)"
 const [row]=await query(bind?'UPDATE licenses SET device=$3,hits=hits+1,lastuse=$2 WHERE '+condition+' RETURNING expiry':'SELECT expiry FROM licenses WHERE '+condition,key,now,device)
 check(row,'Key hoặc HWID không hợp lệ, đã bị chặn hoặc hết hạn',403)
 return {valid:true,expiry:Number(row.expiry)}
}
const cookies=local?'noa':'__Host-noa'
createServer(async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Content-Security-Policy',"default-src 'none'; connect-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
 const send=(data,type='application/json')=>{res.setHeader('Content-Type',type+'; charset=utf-8');res.end(type==='application/json'?JSON.stringify(data):data)}
 try{
 const path=req.url.split('?')[0],post=req.method==='POST',now=Date.now()
 if(path==='/health') {await query('SELECT 1');return send({ok:true})}
 if(local&&['/','/admin','/app.js','/style.css'].includes(path)){
 const page=['/','/admin'].includes(path)
 return send(readFileSync('ui'+(page?'/index.html':path)),page?'text/html':path.endsWith('js')?'text/javascript':'text/css')
 }
 check(local||same(req.headers['x-edge-secret'],EDGE_SECRET),'Forbidden',403)
 const ip=local?req.socket.remoteAddress:req.headers['x-client-ip']
 limit(ip,180)
 check(post||req.method==='GET','Method',405)
 let b={}
 if(post){
 check(req.headers['content-type']?.split(';')[0]==='application/json','Cần JSON',415)
 let size=0,parts=[]
 for await(const p of req){size+=p.length;check(size<=6500000,'File quá lớn',413);parts.push(p)}
 try{b=JSON.parse(Buffer.concat(parts).toString())}catch{check(false)}
 check(b&&typeof b==='object')
 }
 const token=hash(ADMIN_PASSWORD+'|'+(req.headers.cookie?.split(/; */).find(i=>i.startsWith(cookies+'='))?.slice(cookies.length+1)||''))
 function cookie(v,age){res.setHeader('Set-Cookie',cookies+'='+v+'; HttpOnly; SameSite=Strict; Path=/; Max-Age='+age+(local?'':'; Secure'))}
 if(path==='/api/login'&&post){
 limit('login'+ip,8)
 check(same(str(b.password,512),ADMIN_PASSWORD.trim()),'Sai mật khẩu',401)
 const secret=uid()+uid()
 await query('INSERT INTO sessions VALUES($1,$2)',hash(ADMIN_PASSWORD+'|'+secret),now+28800000)
 cookie(secret,28800);return send({ok:true})
 }
 if(post&&['/api/check','/api/verify'].includes(path))return send(await verify(b,path==='/api/verify'))
 if(/^\/raw\/[a-f0-9]{32}$/.test(path)){
 const [f]=await query('SELECT body,scope FROM files WHERE id=$1',path.slice(5))
 check(f,'Không tìm thấy file',404)
 if(f.scope==='private'){check(post,'Cần key và HWID',403);await verify(b,true)}
 return send(f.body,'text/plain')
 }
 check((await query('SELECT token FROM sessions WHERE token=$1 AND expiry>$2',token,now)).length,'Cần đăng nhập',401)
 if(path==='/api/logout'&&post){await query('DELETE FROM sessions WHERE token=$1',token);cookie('',0);return send({ok:true})}
 if(path==='/api/dashboard')return send({
 keys:await query('SELECT id,hint,label,state,device,expiry,created,hits,lastuse FROM licenses ORDER BY created DESC'),
 files:await query('SELECT id,name,scope,updated FROM files ORDER BY updated DESC'),
 blocks:await query('SELECT * FROM blocks'),
 events:await query('SELECT action,created FROM events ORDER BY created DESC LIMIT 100')})
 check(post,'Không tìm thấy',404)
 const id=b.id===undefined?uid():str(b.id,32)
 check(/^[a-f0-9]{32}$/.test(id))
 const expiry=()=>{check(Number.isInteger(b.days)&&b.days>=0&&b.days<=36500);return b.days?now+b.days*86400000:0}
 const label=()=>str(b.label??'',80,0)
 const hwid=()=>b.hwid?hash(str(b.hwid,256)):null
 if(path==='/api/create'){
 const count=b.count??1,keys=[],end=expiry(),device=hwid(),note=label()
 check(Number.isInteger(count)&&count>=1&&count<=50)
 const args=[],values=[]
 for(let i=0;i<count;i++){
 const k='NOA-'+randomBytes(18).toString('base64url')
 keys.push(k)
 values.push('('+[uid(),hash(k),k.slice(-8),note,'allow',device,end,now].map(v=>'$'+args.push(v)).join(',')+')')
 }
 await query('INSERT INTO licenses(id,digest,hint,label,state,device,expiry,created) VALUES '+values.join(','),...args)
 await audit('Tạo '+count+' key · '+note);return send({keys})
 }
 if(path==='/api/key'){
 const action=b.action
 let rows
 if(action==='delete')rows=await query('DELETE FROM licenses WHERE id=$1 RETURNING hint',id)
 else if(['allow','deny'].includes(action))rows=await query('UPDATE licenses SET state=$2 WHERE id=$1 RETURNING hint',id,action)
 else if(action==='expiry')rows=await query('UPDATE licenses SET expiry=$2 WHERE id=$1 RETURNING hint',id,expiry())
 else if(action==='device')rows=await query('UPDATE licenses SET device=$2 WHERE id=$1 RETURNING hint',id,hwid())
 check(rows?.length,'Không tìm thấy key',404)
 await audit(({delete:'Xóa',allow:'Whitelist',deny:'Blacklist',expiry:'Đổi hạn',device:'Đổi HWID'})[action]+' · '+rows[0].hint)
 }else if(path==='/api/block'){
 const device=b.digest?str(b.digest,64):hwid()
 check(device&&/^[0-9a-f]{64}$/.test(device))
 if(b.remove===true)await query('DELETE FROM blocks WHERE device=$1',device)
 else await query('INSERT INTO blocks VALUES($1,$2) ON CONFLICT(device) DO UPDATE SET label=excluded.label',device,label())
 await audit((b.remove===true?'Bỏ chặn ':'Chặn ')+device.slice(0,12))
 }else if(path==='/api/file'){
 if(b.action==='read'){
 const [f]=await query('SELECT * FROM files WHERE id=$1',id);check(f,'File đã bị xóa',404);return send(f)
 }
 if(b.action==='delete'){
 await query('DELETE FROM files WHERE id=$1',id);await audit('Xóa file · '+id.slice(0,8))
 }else{
 const name=str(b.name)
 check(['private','public'].includes(b.scope)&&typeof b.body==='string'&&!b.body.includes('\0')&&Buffer.byteLength(b.body)<=1048576,'Chỉ hỗ trợ văn bản UTF-8 tối đa 1 MiB')
 if(b.id)check((await query('UPDATE files SET name=$2,body=$3,scope=$4,updated=$5 WHERE id=$1 AND updated=$6 RETURNING id',id,name,b.body,b.scope,now,Number(b.updated))).length,'File đã thay đổi, hãy mở lại',409)
 else await query('INSERT INTO files VALUES($1,$2,$3,$4,$5)',id,name,b.body,b.scope,now)
 await audit('Lưu file · '+name+' · '+b.scope)
 }
 }else check(false,'Không tìm thấy',404)
 send({ok:true,id})
 }catch(e){res.statusCode=e.status||500;if(!e.status)console.error(e.code||e.name);send({error:e.status?e.message:'Lỗi máy chủ'})}
}).listen(Number(PORT),local?'127.0.0.1':'0.0.0.0')
