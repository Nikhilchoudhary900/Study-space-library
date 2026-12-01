import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
const html=readFileSync('index.html','utf8');
const worker=readFileSync('worker.mjs','utf8');
mkdirSync('dist/server',{recursive:true});
writeFileSync('dist/server/index.mjs',worker.replace("import {html} from './html.mjs';",'const html = '+JSON.stringify(html)+';'));
