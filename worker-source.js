const release='noa-dark-v3'
const page=assets['/'].replace('/style.css','/'+release+'/style.css').replace('/app.js','/'+release+'/app.js')
assets['/']=assets['/admin']=page
for(const file of ['/style.css','/app.js'])assets['/'+release+file]=assets[file]
export default {
 async fetch(req,env){
  const url=new URL(req.url),path=url.pathname
  const headers={'X-Content-Type-Options':'nosniff','Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"}
  headers['X-Noa-Version']=release
  if(path==='/version')return new Response(release,{headers:{...headers,'Content-Type':'text/plain; charset=utf-8'}})
  if(path==='/admin/')return Response.redirect(url.origin+'/admin',302)
  if(Object.hasOwn(assets,path)){
   headers['Content-Type']=(path.endsWith('.js')?'text/javascript':path.endsWith('.css')?'text/css':'text/html')+'; charset=utf-8'
   return new Response(assets[path],{headers})
  }
  if(!/^\/(api\/[a-z]+|raw\/[a-f0-9]{32})$/.test(path))return new Response('404',{status:404})
  if(req.method==='POST'&&req.headers.has('Origin')&&req.headers.get('Origin')!==url.origin)return new Response('Forbidden',{status:403})
  if(!/^https:\/\/[a-z0-9-]+\.onrender\.com\/?$/.test(env.API_ORIGIN)||!env.EDGE_SECRET||env.EDGE_SECRET.length<32)
   return Response.json({error:'Kiểm tra API_ORIGIN và EDGE_SECRET trên Worker'},{status:503})
  const fail=(error,status)=>Response.json({error},{status,headers:{'Cache-Control':'no-store'}})
  const probe=path==='/api/status'
  if(probe&&req.method!=='GET')return fail('Chỉ hỗ trợ GET',405)
  try{
   const r=await fetch(new URL(probe?"/api/dashboard":path,env.API_ORIGIN),{method:req.method,body:req.body,redirect:'manual',headers:{
    'x-edge-secret':env.EDGE_SECRET,'x-client-ip':req.headers.get('cf-connecting-ip')||'unknown',
    'content-type':req.headers.get('content-type')||'',cookie:probe?'':req.headers.get('cookie')||''
   }})
   if(r.status>=300&&r.status<400)throw Error()
   const json=r.headers.get('content-type')?.includes('application/json')
   if(r.headers.get('x-render-routing')==='no-deploy')return fail('Render chưa có bản triển khai hoạt động (502). Kiểm tra Deploy Logs và API_ORIGIN.',502)
   if(!json&&path.startsWith('/api/'))return fail('Render trả HTTP '+r.status+' thay vì JSON. Kiểm tra dịch vụ và API_ORIGIN.',r.ok?502:r.status)
   if((path==='/api/dashboard'||probe)&&r.status===403)return fail('Render từ chối kết nối. Kiểm tra EDGE_SECRET ở cả hai nơi.',403)
   if(probe){
    if(r.status===401&&(await r.json()).error==='Cần đăng nhập')return Response.json({ok:true},{headers:{'Cache-Control':'no-store'}})
    return fail('Không kiểm tra được API (HTTP '+r.status+').',502)
   }
   return r
  }catch{return Response.json({error:'Không kết nối được Render'},{status:502})}
 }
}
