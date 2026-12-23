import {readFileSync,writeFileSync} from 'node:fs'
const read=p=>readFileSync(p,'utf8')
const assets={'/':read('ui/index.html'),'/app.js':read('ui/app.js'),'/style.css':read('ui/style.css')}
writeFileSync('worker.js','const assets='+JSON.stringify(assets)+'\nassets["/admin"]=assets["/"]\n'+read('worker-source.js'))
