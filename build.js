// Render reads ui/ directly. Never embed the interface into the proxy.
import {accessSync} from 'node:fs'
for(const filename of ['ui/index.html','ui/style.css','ui/app.js','server.js'])accessSync(filename)
