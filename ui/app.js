const $=s=>document.querySelector(s), main=$('main'),modal=$('dialog'),box=$('#box')
const esc=v=>String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const date=v=>Number(v)?new Date(Number(v)).toLocaleString('vi-VN'):'Vĩnh viễn'
const btn=(title,action,id='',cls='')=>`<button type="button" class="${cls}" data-do="${action}" data-id="${id}">${title}</button>`
const field=(title,name,attrs='required')=>`<label>${title}<input name="${name}" ${attrs}></label>`
const days=field('Thời hạn từ bây giờ (ngày, 0 là vĩnh viễn)','days','required type="number" min="0" max="36500" value="30"')
const device=field('HWID · bỏ trống để gắn ở lần xác thực tiếp theo','hwid','maxlength="256"')
let state,tab='keys',timer
function notice(s){
 if(modal.open){$('#box output').textContent=s;return}
 const t=$('#toast');t.textContent=s;t.hidden=false;clearTimeout(timer);timer=setTimeout(()=>t.hidden=true,3500)
}
async function api(route,data){
 const r=await fetch('/api/'+route,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{})
 const j=await r.json().catch(()=>({error:'Máy chủ chưa sẵn sàng'}))
 if(r.status===401&&state)location.reload()
 if(!r.ok||j.error)throw Error(j.error||'Có lỗi xảy ra')
 return j
}
function submit(form,fn){
 form.onsubmit=async e=>{
 e.preventDefault();const button=form.querySelector('.primary');button.disabled=true
 const out=form.querySelector('output');out.className='';out.textContent='Đang xử lý…'
 try{await fn(Object.fromEntries(new FormData(form)))}catch(err){out.textContent=err.message}finally{button.disabled=false}
 }
}
function portal(admin){
 main.replaceChildren($('#portal').content.cloneNode(true))
 $('.rings').innerHTML=Array.from({length:28},(_,i)=>`<ellipse cx="170" cy="150" rx="${89+i*4}" ry="${77+i*2}" transform="rotate(${i*4-60} 170 150)"/>`).join('')
 $('#entry h1').textContent=admin?'Đăng nhập':'Kiểm tra key'
 $('#entry p').textContent=admin?'Dùng mật khẩu quản trị để tiếp tục.':'Kiểm tra quyền truy cập mà không gắn thiết bị mới.'
 $('#inputs').innerHTML=admin?field('Mật khẩu quản trị','password','type="password" autocomplete="current-password" required'):field('Key truy cập','key','placeholder="NOA-…" required autocomplete="off"')+field('Mã thiết bị (HWID)','hwid','placeholder="Nhập HWID từ ứng dụng" required')
 $('#entry button').textContent=admin?'Đăng nhập →':'Kiểm tra →'
 if(admin){$('#account').href='/';$('#account').textContent='Kiểm tra key'}
 submit($('#entry'),async data=>{
 if(admin){await api('login',data);await refresh();return}
 const r=await api('check',data);$('output').className='good';$('output').textContent='Key hợp lệ · '+(r.expiry?'Hết hạn lúc ':'')+date(r.expiry)
 })
}
const sections={keys:['Key truy cập','Tạo key'],files:['File raw','Tải file lên'],blocks:['Chặn HWID','Chặn HWID'],events:['Nhật ký','']}
async function refresh(){
 state=await api('dashboard')
 $('#account').textContent='Đăng xuất';$('#account').onclick=async e=>{e.preventDefault();try{await api('logout',{});location.reload()}catch(e){notice(e.message)}}
 draw()
}
function status(k){
 return k.state==='deny'?'Blacklist':state.blocks.some(b=>b.device===k.device)?'HWID bị chặn':Number(k.expiry)&&Number(k.expiry)<=Date.now()?'Hết hạn':'Whitelist'
}
function draw(){
 $('nav').innerHTML=Object.entries(sections).map(([id,[t]])=>btn(t,'tab',id,tab===id?'active':'')).join('')
 const [title,action]=sections[tab]
 const counts=['Tổng key','Whitelist','Blacklist','Hết hạn'].map((s,i)=>`<div>${s}<strong>${state.keys.filter(k=>!i||status(k)===s).length}</strong></div>`).join('')
 main.innerHTML=`<div class="top"><h1>${title}</h1>${action?btn('+ '+action,'new','','primary'):btn('Làm mới','refresh')}</div>
 ${tab==='keys'?'<section class="stats">'+counts+'</section>':''}
 <div class="tools"><input id="search" type="search" aria-label="Tìm kiếm" placeholder="${tab==='keys'?'Tìm ghi chú, 8 ký tự cuối key, mã băm HWID…':'Tìm kiếm…'}">
 ${tab==='keys'?'<select id="filter" aria-label="Trạng thái"><option>Tất cả</option><option>Whitelist</option><option>Blacklist</option><option>Hết hạn</option><option>HWID bị chặn</option></select>':''}
 </div><section class="panel"></section>`
 $('#search').oninput=rows;if($('#filter'))$('#filter').onchange=rows;rows()
}
function rows(){
 const q=$('#search').value.toLowerCase(),s=$('#filter')?.value
 $('.panel').innerHTML=state[tab].filter(r=>JSON.stringify(r).toLowerCase().includes(q)&&(!s||s==='Tất cả'||s===status(r))).map(r=>{
 let title='',sub='',tag='',actions='',bad=false
 if(tab==='keys'){
 title='•••• '+esc(r.hint)+' &nbsp; '+esc(r.label)
 sub=(r.device?'HWID #'+r.device.slice(0,12):'Chưa gắn HWID')+' · '+r.hits+' lượt · '+date(r.expiry)
 tag=status(r);bad=tag!=='Whitelist'
 actions=btn('Quản lý','manage',r.id)+btn(r.state==='deny'?'Whitelist':'Blacklist','toggle',r.id)
 }else if(tab==='files'){
 title=esc(r.name);sub='Cập nhật '+date(r.updated);tag=r.scope==='private'?'Cần key':'Công khai'
 actions=btn('Sao chép URL','link',r.id)+btn('Sửa','edit',r.id)+btn('Xóa','remove',r.id,'red')
 }else if(tab==='blocks'){
 title=esc(r.label)||'Thiết bị bị chặn';sub=r.device;actions=btn('Bỏ chặn','unblock',r.device)
 }else{title=esc(r.action);sub=date(r.created)}
 return `<div class="row"><div class="info"><b>${title}</b><small>${sub}</small></div>${tag?'<span class="badge '+(bad?'red':'')+'">'+tag+'</span>':''}<div class="actions">${actions}</div></div>`
 }).join('')||'<div class="empty">Chưa có dữ liệu phù hợp.</div>'
}
function openForm(title,body,save,fn){
 box.innerHTML=`<form><h2>${esc(title)}</h2>${body}<output></output><div class="actions">${btn('Đóng','close')}${save?'<button class="primary">'+save+'</button>':''}</div></form>`
 if(fn)submit($('#box form'),fn)
 if(!modal.open)modal.showModal()
}
async function change(path,data){
 await api(path,data);modal.close();await refresh();notice('Đã cập nhật')
}
function editor(f={}){
 openForm(f.id?'Sửa file raw':'Tải file raw lên',`<label>Chọn file văn bản UTF-8 · tối đa 1 MiB<input type="file" id="upload"></label>
 ${field('Tên file','name','required maxlength="120" value="'+esc(f.name)+'"')}
 <label>Quyền đọc<select name="scope"><option value="private">Cần key và HWID · POST</option><option value="public">Công khai · ai có link đều đọc được</option></select></label>
 <label>Nội dung<textarea id="editor" spellcheck="false" rows="11" name="body" placeholder="Dán nội dung vào đây…"></textarea></label>`,'Lưu file',b=>change('file',{...b,id:f.id,updated:f.updated}))
 $('#editor').value=f.body||'';$('[name=scope]').value=f.scope||'private'
 $('#upload').onchange=async e=>{
 const file=e.target.files[0];if(!file)return
 if(file.size>1048576)return notice('Quá 1 MiB')
 try{const text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())
 if(text.includes('\0'))throw Error()
 $('#editor').value=text;$('[name=name]').value=file.name;notice('Đã đọc file')
 }catch{notice('Cần file văn bản UTF-8')}
 }
}
document.addEventListener('click',async e=>{
 const a=e.target.dataset.do,id=e.target.dataset.id
 if(!a)return
 const k=state.keys.find(x=>x.id===id)
 try{
 if(a==='tab'){tab=id;await refresh()}
 if(a==='refresh')await refresh()
 if(a==='close')modal.close()
 if(a==='new'&&tab==='keys')openForm('Tạo key',field('Ghi chú','label','maxlength="80"')+field('Số lượng','count','type="number" required min="1" max="50" value="1"')+days+device,'Tạo key',async b=>{
 const {keys}=await api('create',{...b,count:+b.count,days:+b.days})
 openForm('Đã tạo '+keys.length+' key','<p>Sao chép ngay. Key đầy đủ chỉ hiện một lần.</p><textarea readonly>'+keys.join('\n')+'</textarea>'+btn('Sao chép tất cả','copy'))
 await refresh()
 })
 if(a==='copy'){await navigator.clipboard.writeText($('#box textarea').value);notice('Đã sao chép')}
 if(a==='toggle')await change('key',{id,action:k.state==='deny'?'allow':'deny'})
 if(a==='manage')openForm('Key •••• '+k.hint,`<p>${esc(k.label)}<br>Tạo lúc ${date(k.created)}<br>Lần cuối · ${k.lastuse?date(k.lastuse):'Chưa dùng'}<br>Hạn · ${date(k.expiry)}<br>HWID (SHA-256) · ${k.device||'Chưa gắn'}</p><div class="actions">${btn('Đổi hạn','expiry',id)+btn('Đặt HWID','device',id)+(k.device?btn('Reset HWID','reset',id)+btn('Chặn HWID','ban',id):'')+btn('Xóa key','remove',id,'red')}</div>`)
 if(a==='expiry')openForm('Đặt lại thời hạn',days,'Lưu',b=>change('key',{id,action:a,days:+b.days}))
 if(a==='device')openForm('Whitelist thiết bị',field('HWID mới','hwid'),'Lưu',b=>change('key',{id,action:a,...b}))
 if(a==='reset'&&confirm('Cho phép gắn thiết bị khác ở lần xác thực tới?'))await change('key',{id,action:'device'})
 if(a==='ban'&&confirm('Chặn thiết bị này trên tất cả key?'))await change('block',{digest:k.device,label:k.label})
 if(a==='new'&&tab==='blocks')openForm('Chặn trên mọi key',field('HWID','hwid')+field('Ghi chú','label','maxlength="80"'),'Chặn',b=>change('block',b))
 if(a==='unblock')await change('block',{digest:id,remove:true})
 if(a==='new'&&tab==='files')editor()
 if(a==='edit')editor(await api('file',{action:'read',id}))
 if(a==='link'){await navigator.clipboard.writeText(location.origin+'/raw/'+id);notice('Đã sao chép URL')}
 if(a==='remove'&&confirm('Xóa vĩnh viễn?'))await change(k?'key':'file',{id,action:'delete'})
 }catch(err){notice(err.message)}
})
if(location.pathname==='/admin')refresh().catch(e=>{portal(true);if(e.message!=='Cần đăng nhập')notice(e.message)})
else portal(false)
