import {spawn} from 'node:child_process';import {mkdtemp,readFile,rm,readdir} from 'node:fs/promises';import {tmpdir} from 'node:os';import path from 'node:path';import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),work=await mkdtemp(path.join(tmpdir(),'worker-vpn-test-'));let fixture;
const bin=name=>process.env.JAVA_HOME?path.join(process.env.JAVA_HOME,'bin',name):name;
function run(cmd,args,options={}){return new Promise((resolve,reject)=>{const p=spawn(cmd,args,{stdio:'inherit',...options});const timer=setTimeout(()=>{p.kill('SIGKILL');reject(Error('Test process timeout'));},150000);p.once('error',e=>{clearTimeout(timer);reject(e);});p.once('exit',code=>{clearTimeout(timer);code===0?resolve():reject(Error('Test process exit '+code));});});}
try{
 const src=path.join(root,'app/src/main/java/id/worker/dohvpn');
 const java=['Profile','Wire','DnsPolicy','WorkerClient','SocksBridge'].map(f=>path.join(src,f+'.java'));
 await run(bin('javac'),['-encoding','UTF-8','-d',work,...['Network','VpnService'].map(f=>path.join(root,'tests/stubs/android/net',f+'.java')),...java,path.join(root,'tests/id/worker/dohvpn/BridgeTest.java')]);
 let arg='live';
 if(process.argv[2]!=='live'){
  const ports=path.join(work,'port');fixture=spawn(process.execPath,[path.join(root,'tests/fixture.mjs'),ports],{stdio:['ignore','pipe','inherit']});
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Fixture startup timeout')),10000);fixture.stdout.on('data',data=>{if(String(data).includes('Fixture ready')){clearTimeout(timer);resolve();}});fixture.once('exit',code=>{clearTimeout(timer);reject(Error('Fixture exited '+code));});fixture.once('error',reject);});
  const port=(await readFile(ports,'utf8')).trim();arg='http://127.0.0.1:'+port+'/vpn/dns-query';
 }
 await run(bin('java'),['-Djava.net.preferIPv4Stack=true','-cp',work,'id.worker.dohvpn.BridgeTest',arg]);
}catch(e){console.error(e.message);process.exitCode=1;}finally{if(fixture){fixture.kill('SIGTERM');}await rm(work,{recursive:true,force:true});}
