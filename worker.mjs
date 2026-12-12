// 海垠包装 · Cloudflare Worker. Admin secret exists only as a runtime binding.
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'}
const json=(obj,status=200)=>Response.json(obj,{status,headers})
const fail=(status,error)=>json({error},status)
const dayOf=ms=>new Date(ms+28800000).toISOString().slice(0,10)
const validID=v=>typeof v==='string'&&/^[0-9a-f-]{36}$/i.test(v)
const text=(v,max=200)=>typeof v==='string'?v.trim().slice(0,max):''
const tables=[
'CREATE TABLE IF NOT EXISTS drafts(id TEXT PRIMARY KEY,rev INTEGER,body TEXT)',
'CREATE TABLE IF NOT EXISTS pictures(hash TEXT PRIMARY KEY,src TEXT)',

'CREATE TABLE IF NOT EXISTS content(id INTEGER PRIMARY KEY,rev INTEGER NOT NULL,body TEXT)',
"CREATE TABLE IF NOT EXISTS leads(id TEXT PRIMARY KEY,created INTEGER,body TEXT,status INTEGER DEFAULT 0,note TEXT DEFAULT '')",
'CREATE TABLE IF NOT EXISTS views(day TEXT,uid TEXT,path TEXT,source TEXT,device TEXT,n INTEGER,PRIMARY KEY(day,uid,path,source,device))',
'CREATE TABLE IF NOT EXISTS throttle(k TEXT PRIMARY KEY,n INTEGER,expires INTEGER)',
'CREATE INDEX IF NOT EXISTS leads_time ON leads(created)']
let ready
const digest=async v=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(v)))
async function authorized(req,env){
 if(!env.ADMIN_KEY||env.ADMIN_KEY.length<32)return false
 const [a,b]=await Promise.all([digest(req.headers.get('Authorization')||''),digest('Bearer '+env.ADMIN_KEY)])
 let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i]
 return diff===0
}
function validContent(c){
 const str=(s,n=600)=>typeof s==='string'&&s.length<=n
 const pic=s=>!s||/^\/photo\/[a-f0-9]{64}$/.test(s)||str(s,360000)&&/^data:image\/webp;base64,[a-zA-Z0-9+/]+=*$/.test(s)
 const list=(a,n,count)=>Array.isArray(a)&&a.length===count&&a.every(x=>str(x,n)&&x.trim())
 return c&&list(c.hero,4,4)&&['sub','title','desc','name','about','idea','email','wechat','phone','address'].every(k=>str(c[k]))&&c.title.trim()&&c.sub.trim()&&
 Array.isArray(c.products)&&c.products.length>=6&&c.products.length<=40&&c.products.some(p=>!p.hidden)&&new Set(c.products.map(p=>p.id)).size===c.products.length&&c.products.every(p=>p&&/^[a-z0-9-]{1,50}$/.test(p.id)&&['shipping','retail','protection'].includes(p.category)&&list(p.name,80,2)&&['detail','use','material'].every(k=>list(p[k],600,2))&&pic(p.cover)&&(!p.model||['sofa','large-lighting','mailer','shipper','product','insert'].includes(p.model)))&&
 Array.isArray(c.services)&&c.services.length===6&&c.services.every(s=>list(s,600,8)&&/^\/[a-z0-9/-]+$/.test(s[7]))&&
 Array.isArray(c.slides)&&c.slides.length>=2&&c.slides.length<=20&&c.slides.every(s=>Array.isArray(s)&&list(s.slice(0,6),160,6)&&/^\/[a-z0-9/-]+$/.test(s[5])&&pic(s[6]))
}
const safeJSON=o=>JSON.stringify(o).replace(/</g,'\\u003c')
const esc=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
async function serve(req,env){
 const url=new URL(req.url),p=url.pathname,now=Date.now(),day=dayOf(now)
 const asset=path=>env.ASSETS.fetch(new Request(new URL(path,url)))
 if(['/admin','/admin/','/admin.html'].includes(p)){
 const res=await asset('/admin.html')
 return new Response((await res.text()).replace("/*WORKER_ONLY*/false","true"),{status:res.status,headers:{...headers,'Content-Type':'text/html;charset=UTF-8','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'"}})
 }
 if(!['/','/index.html'].includes(p)&&!p.startsWith('/photo/')&&!p.startsWith('/api/'))return env.ASSETS.fetch(req)
 const db=env.DB
 if(!db)return fail(503,'数据库未绑定')
 const q=(sql,...a)=>a.length?db.prepare(sql).bind(...a):db.prepare(sql)
 await (ready??=db.batch(tables.map(t=>q(t))).then(()=>true).catch(e=>{ready=null;throw e}))
 if(/^\/photo\/[a-f0-9]{64}$/.test(p)){
 const photo=await q('SELECT src FROM pictures WHERE hash=?',p.slice(7)).first()
 if(!photo)return fail(404,'无图片')
 return new Response(Uint8Array.from(atob(photo.src.split(',')[1]),c=>c.charCodeAt(0)),{headers:{'Content-Type':'image/webp','Cache-Control':'public,max-age=31536000,immutable','X-Content-Type-Options':'nosniff'}})
 }
 const current=()=>q('SELECT * FROM content WHERE id=1').first()
 if(p==='/'||p==='/index.html'){
 const [file,row]=await Promise.all([asset('/index.html'),current()])
 const c=JSON.parse(row?.body||'{}')
 let html=(await file.text()).replace('/*HY_CONFIG*/null',()=>safeJSON({content:c}))
 if(c.title)html=html.replace(/<title>.*?<\/title>/s,()=>'<title>'+esc(c.title)+'</title>').replace(/<meta name="description" content="[^"]*">/,()=>'<meta name="description" content="'+esc(c.desc)+'">')
 return new Response(req.method==='HEAD'?null:html,{headers:{...headers,'Content-Type':'text/html;charset=utf-8'}})
 }
 if(req.method!=='POST'||req.headers.get('origin')!==url.origin||!req.headers.get('content-type')?.startsWith('application/json'))return fail(403,'仅限本站')
 const admin=p.startsWith('/api/admin/')
 async function limit(kind,cap,period){
 const bucket=Math.floor(now/period)
 const key=(await digest([env.ADMIN_KEY||'',req.headers.get('CF-Connecting-IP'),kind,bucket].join('|'))).join('.')
 const hit=await q('INSERT INTO throttle VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1 RETURNING n',key,now+period).first()
 return hit.n>cap
 }
 if(admin&&!(await authorized(req,env))){
 if(await limit('login',12,600000))return fail(429,'尝试次数过多，请稍后再试')
 return fail(401,'管理密钥错误或尚未配置（至少 32 位）')
 }
 if(!admin&&!['/api/view','/api/inquiries'].includes(p))return fail(404,'未知接口')
 const max=p==='/api/admin/publish'?2200000:p==='/api/admin/draft'?380000:12000
 if(Number(req.headers.get('content-length'))>max)return fail(413,'图片总量过大，请减少图片或压缩后重试')
 let b
 try{
 let raw='',bytes=0,dec=new TextDecoder()
 for await(const chunk of req.body){bytes+=chunk.byteLength;if(bytes>max)return fail(413,'数据过大');raw+=dec.decode(chunk,{stream:true})}
 b=JSON.parse(raw+dec.decode());if(!b||typeof b!=='object')throw Error()
 }catch{return fail(400,'无效数据')}
 if(p==='/api/view'){
 if(!validID(b.uid)||typeof b.path!=='string'||!/^\/[a-z0-9/-]{0,120}$/i.test(b.path)||!['微信','外部链接','直接访问'].includes(b.source)||!['手机','电脑 / 平板'].includes(b.device))return fail(400,'无效浏览记录')
 if(await limit('view',300,60000))return fail(429,'过于频繁')
 await q('INSERT INTO views VALUES(?,?,?,?,?,1) ON CONFLICT(day,uid,path,source,device) DO UPDATE SET n=n+1',day,b.uid,b.path,b.source,b.device).run()
 return json({ok:true})
 }
 if(p==='/api/inquiries'){
 if(!validID(b.id)||b.consent!=='on'||b.website||!text(b.customer)||!text(b.contact)||!text(b.label)||!text(b.country)||!['length','width','height','quantity'].every(k=>Number(b[k])>0&&Number(b[k])<=1e9)||!Number.isInteger(Number(b.quantity)))return fail(400,'请核对询价字段')
 if(await limit('lead',10,600000))return fail(429,'提交频率过高')
 const clean=Object.fromEntries(['customer','contact','company','deadline','channel','label','country','print','notes','product','length','width','height','quantity'].map(k=>[k,text(String(b[k]??''),k==='notes'?2000:150)]))
 await q('INSERT OR IGNORE INTO leads(id,created,body) VALUES(?,?,?)',b.id,now,JSON.stringify(clean)).run()
 return json({ok:true})
 }
 if(p==='/api/admin/template')return asset('/index.html')
 if(p==='/api/admin/poll'){
 const rows=await q('SELECT id,created FROM leads ORDER BY created DESC,id LIMIT 1').first()
 return json({latest:rows?.id||'',day})
 }
 if(p==='/api/admin/drafts'){
 return json((await q('SELECT * FROM drafts ORDER BY rev DESC').all()).results.map(r=>({item:JSON.parse(r.body),rev:r.rev})))
 }
 if(p==='/api/admin/draft'){
 const id=b.item?.id
 if(!/^[a-z0-9-]{1,50}$/.test(id||'')||!Array.isArray(b.item.name)||!text(b.item.name[1]))return fail(400,'先填写产品名')
 if(b.item.cover&&!/^data:image\/webp;base64,[A-Za-z0-9+/]+=*$|^\/photo\/[a-f0-9]{64}$/.test(b.item.cover))return fail(400,'图片格式错误')
 const r=b.rev?await q('UPDATE drafts SET rev=?,body=? WHERE id=? AND rev=?',now,JSON.stringify(b.item),id,b.rev).run():await q('INSERT OR IGNORE INTO drafts VALUES(?,?,?)',id,now,JSON.stringify(b.item)).run()
 return r.meta.changes?json({rev:now}):fail(409,'草稿已更改，请刷新后重试')
 }
 if(p==='/api/admin/discard'){
 const r=await q('DELETE FROM drafts WHERE id=? AND rev=?',b.id,b.rev).run()
 return r.meta.changes?json({ok:true}):fail(409,'草稿已更改，请刷新')
 }
 if(p==='/api/admin/data'){
 await db.batch([q('DELETE FROM throttle WHERE expires<?',now),q('DELETE FROM views WHERE day<?',dayOf(now-89*86400000))])
 const [row,trend,pages,sources,devices,leads]=await Promise.all([current(),...['day,count(distinct uid) uv','day,path','day,source','day,device'].map((v,i)=>q('SELECT '+v+',sum(n) pv FROM views WHERE day>=? GROUP BY '+(i?v:'day'),dayOf(now-29*86400000)).all()),q('SELECT created,status,id FROM leads ORDER BY created DESC').all()])
 return json({day,rev:row?.rev||0,content:JSON.parse(row?.body||'null'),trend:trend.results,pages:pages.results,sources:sources.results,devices:devices.results,index:leads.results})
 }
 if(p==='/api/admin/leads'){
 const page=Math.max(0,Math.trunc(Number(b.page)||0))
 const rows=await q('SELECT * FROM leads ORDER BY created DESC,id LIMIT 100 OFFSET ?',page*100).all()
 return json(rows.results.map(({body,...v})=>({...JSON.parse(body),...v})))
 }
 if(p==='/api/admin/update'){
 if(!validID(b.id)||![0,1,2,3,4].includes(b.status))return fail(400,'无效状态')
 const row=await q('SELECT note FROM leads WHERE id=?',b.id).first()
 if(!row)return fail(404,'未找到')
 let old={}
 try{old=JSON.parse(row.note);if(!old?.hy)old={}}catch{}
 if((old.rev||0)!==b.rev)return fail(409,'其他窗口已更新，请关闭详情并刷新')
 const next={hy:1,rev:now,due:b.status>=3?'':text(b.due,10),price:text(b.price,20),owner:text(b.owner,36),log:[{at:now,note:text(b.note,900),status:b.status,price:text(b.price,20),owner:text(b.owner,36),due:b.status>=3?'':text(b.due,10)},...(old.log||(row.note?[{note:row.note}]:[]))].slice(0,60)}
 const r=await q('UPDATE leads SET status=?,note=? WHERE id=? AND note=?',b.status,JSON.stringify(next),b.id,row.note).run()
 return r.meta.changes?json(next):fail(409,'请刷新重试')

 }
 if(p==='/api/admin/publish'){
 if(!validContent(b.content))return fail(400,'请检查文字、图片和案例链接，至少保留两项案例、一款上架产品')
 const row=await current()
 if((row?.rev||0)!==b.rev)return fail(409,'已有新版，请刷新后再编辑')
 for(const item of b.content.products){
 if(!item.cover?.startsWith('data:'))continue
 const hash=Array.from(await digest(item.cover),n=>n.toString(16).padStart(2,'0')).join('')
 await q('INSERT OR IGNORE INTO pictures VALUES(?,?)',hash,item.cover).run()
 item.cover='/photo/'+hash
 }
 const next=b.rev+1,body=JSON.stringify(b.content)
 if(new TextEncoder().encode(body).length>1650000)return fail(413,'轮播图容量超限')
 const r=row?await q('UPDATE content SET rev=?,body=? WHERE id=1 AND rev=?',next,body,b.rev).run():await q('INSERT OR IGNORE INTO content VALUES(1,1,?)',body).run()
 return r.meta.changes?json({rev:next,products:b.content.products}):fail(409,'版本冲突，请刷新后再编辑')
 }
 return fail(404,'未找到')
}
export default {async fetch(req,env){try{return await serve(req,env)}catch(e){console.error('Haiyin request failed',e.name);return fail(500,'服务暂不可用，请检查 D1 绑定')}}}
