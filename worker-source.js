export default {
 async fetch(req,env){
  const url=new URL(req.url),path=url.pathname
  const headers={'X-Content-Type-Options':'nosniff','Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"}
  if(path==='/admin/')return Response.redirect(url.origin+'/admin',302)
  if(Object.hasOwn(assets,path)){
   headers['Content-Type']=(path.endsWith('.js')?'text/javascript':path.endsWith('.css')?'text/css':'text/html')+'; charset=utf-8'
   return new Response(assets[path],{headers})
  }
  if(!/^\/(api\/[a-z]+|raw\/[a-f0-9]{32})$/.test(path))return new Response('404',{status:404})
  if(req.method==='POST'&&req.headers.has('Origin')&&req.headers.get('Origin')!==url.origin)return new Response('Forbidden',{status:403})
  if(!/^https:\/\/[a-z0-9-]+\.onrender\.com\/?$/.test(env.API_ORIGIN)||!env.EDGE_SECRET||env.EDGE_SECRET.length<32)
   return Response.json({error:'Kiểm tra API_ORIGIN và EDGE_SECRET trên Worker'},{status:503})
  try{
   const r=await fetch(new URL(path,env.API_ORIGIN),{method:req.method,body:req.body,redirect:'manual',headers:{
    'x-edge-secret':env.EDGE_SECRET,'x-client-ip':req.headers.get('cf-connecting-ip')||'unknown',
    'content-type':req.headers.get('content-type')||'',cookie:req.headers.get('cookie')||''
   }})
   if(r.status>=300&&r.status<400)throw Error()
   return r
  }catch{return Response.json({error:'Không kết nối được Render'},{status:502})}
 }
}
