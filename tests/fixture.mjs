import http from 'node:http';import net from 'node:net';import {Readable,Writable} from 'node:stream';import {once} from 'node:events';import {writeFileSync} from 'node:fs';import {webcrypto} from 'node:crypto';
import {createRouter} from './server/router.js';import {SessionEngine} from './server/session.js';import {parseEnvelope,parseFrame,parseResult,dnsEnvelope,OP} from './server/wire.js';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const engines=new Map(),stats={lostWrite:0,lostPoll:0,rawWrites:0};
const echo=net.createServer({allowHalfOpen:true},s=>{s.on('end',()=>s.end());s.pipe(s,{end:false});});echo.listen(0,'127.0.0.1');await once(echo,'listening');
const env={VPN_TOKEN:'fixture-only-'+'a'.repeat(40),TCP_SESSIONS:{idFromName:n=>n,get:id=>({fetch:async req=>{
 let engine=engines.get(id);if(!engine){engine=new SessionEngine(()=>{const s=net.createConnection({host:'127.0.0.1',port:echo.address().port,allowHalfOpen:true});const opened=once(s,'connect').then(()=>({}));const closed=new Promise(resolve=>s.once('close',resolve));s.on('error',()=>{});return{opened,closed,readable:Readable.toWeb(s),writable:Writable.toWeb(s),close:async()=>s.destroy()};},{pollMs:200});engines.set(id,engine);}
 const e=parseEnvelope(new Uint8Array(await req.arrayBuffer()));const f=parseFrame(e.payload);if(f.op===OP.WRITE)stats.rawWrites++;
 return new Response(dnsEnvelope(await engine.handle(f),e.id,true),{headers:{'Content-Type':'application/dns-message'}});
}})}};
const route=createRouter(async(url,opt)=>{const a=opt.body.slice();a[2]|=128;return new Response(a,{headers:{'Content-Type':'application/dns-message'}});});
const server=http.createServer(async(req,res)=>{try{
 if(req.url==='/stats'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify(stats));return;}
 let bufs=[],total=0;for await(const b of req){total+=b.length;if(total>60000)throw Error('body');bufs.push(b);}const body=Buffer.concat(bufs);
 let frame;try{frame=parseFrame(parseEnvelope(body).payload);}catch{}
 const request=new Request('https://fixture.invalid'+req.url,{method:req.method,headers:req.headers,body:['GET','HEAD'].includes(req.method)?undefined:body});
 const response=await route(request,env);const bytes=new Uint8Array(await response.arrayBuffer());
 if(response.status===200&&frame?.op===OP.WRITE&&!stats.lostWrite){stats.lostWrite++;res.destroy();return;}
 if(response.status===200&&frame?.op===OP.POLL&&!stats.lostPoll&&parseResult(parseEnvelope(bytes,true).payload).data.length){stats.lostPoll++;res.destroy();return;}
 res.writeHead(response.status,Object.fromEntries(response.headers));res.end(bytes);
 }catch{res.writeHead(500);res.end('fixture failed');}});
server.listen(0,'127.0.0.1');await once(server,'listening');writeFileSync(process.argv[2],String(server.address().port));console.log('Fixture ready');
async function close(){for(const e of engines.values())await e.close();server.closeAllConnections();server.close();echo.close();process.exit(0);}process.on('SIGTERM',close);process.on('SIGINT',close);
