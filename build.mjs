import {mkdirSync,copyFileSync,readdirSync,writeFileSync} from 'node:fs'
const id=process.env.HAIYIN_DB_ID
if(!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(id||''))throw Error('请在 Build variables 配置 HAIYIN_DB_ID')
mkdirSync('dist',{recursive:true})
for(const f of readdirSync('.'))if(['index.html','admin.html'].includes(f)||/^[a-z0-9_-]+\.txt$/i.test(f))copyFileSync(f,'dist/'+f)
writeFileSync('wrangler.json', JSON.stringify({name:"haiyinpackaging",main:"worker.mjs",workers_dev:true,compatibility_date:"2025-09-09",assets:{directory:"./dist",binding:"ASSETS",run_worker_first:true,html_handling:"none"},d1_databases:[{binding:"DB",database_name:"haiyin-cms",database_id:id}]}))
