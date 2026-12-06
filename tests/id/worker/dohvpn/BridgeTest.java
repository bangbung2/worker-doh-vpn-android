package id.worker.dohvpn;
import java.io.*;import java.net.*;import java.nio.charset.StandardCharsets;import java.util.*;import java.util.concurrent.*;import javax.net.ssl.*;
public final class BridgeTest {
 static void check(boolean b,String message){if(!b)throw new AssertionError(message);}
 static byte[] query(int type){return new byte[]{0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,(byte)type,0,1};}
 static Socket socks(SocksBridge bridge,int cmd,String host,int port)throws Exception{
  Socket s=new Socket("127.0.0.1",bridge.port());s.setSoTimeout(90000);s.setTcpNoDelay(true);InputStream in=s.getInputStream();OutputStream out=s.getOutputStream();out.write(new byte[]{5,1,2});out.flush();check(Arrays.equals(Wire.read(in,2),new byte[]{5,2}),"SOCKS auth selection");byte[] pass="test-local-password".getBytes(StandardCharsets.US_ASCII);out.write(new byte[]{1,4,114,97,105,108,(byte)pass.length});out.write(pass);out.flush();check(Arrays.equals(Wire.read(in,2),new byte[]{1,0}),"SOCKS password");
  byte[] addr=InetAddress.getByName(host).getAddress();out.write(new byte[]{5,(byte)cmd,0,(byte)(addr.length==4?1:4)});out.write(addr);Wire.u16(out,port);out.flush();return s;
 }
 static int reply(InputStream in)throws Exception{check(Wire.u8(in)==5,"SOCKS version");int code=Wire.u8(in);check(Wire.u8(in)==0,"SOCKS reserved");Wire.Target t=Wire.target(in);check(code==0,"SOCKS CONNECT refused "+code);return t.port;}
 static void profileTests()throws Exception{
  String t="test-token-"+String.join("",Collections.nCopies(40,"a"));check(Profile.create("https://test.example/",t).url.getPath().equals("/vpn/dns-query"),"endpoint canonicalization");
  for(String url:new String[]{"http://test.example/","https://u:p@test.example/","https://test.example/?token=x","https://test.example/#frag","https://test.example/other"}){boolean denied=false;try{Profile.create(url,t);}catch(Exception e){denied=true;}check(denied,"profile must reject "+url);}
  byte[] a=DnsPolicy.emptyAaaa(query(28));check(a!=null&&(a[2]&128)!=0&&a[7]==0,"AAAA suppressed");check(DnsPolicy.emptyAaaa(query(1))==null,"A not suppressed");
  byte[] f=Wire.frame(Wire.WRITE,0xffffff00L,17,new byte[]{1,2});check(Wire.u32(f,2)==0xffffff00L&&Wire.u32(f,6)==17,"unsigned offsets");
  System.out.println("PASS Java: endpoint validation, DNS policy and unsigned wire offsets");
 }
 static void local(String endpoint)throws Exception{
  Profile p=Profile.create("https://fixture.invalid","fixture-only-"+String.join("",Collections.nCopies(40,"a")));
  WorkerClient client=new WorkerClient(p,url->new URL(endpoint).openConnection());client.ping();
  try(SocksBridge bridge=new SocksBridge(client,"test-local-password")){bridge.start();
   byte[] answer=client.dns(query(1));check(answer[0]==0x12&&(answer[2]&128)!=0,"DNS framed response");
   try(Socket s=socks(bridge,1,"8.8.8.8",443)){reply(s.getInputStream());byte[] payload=new byte[524288];for(int i=0;i<payload.length;i++)payload[i]=(byte)(i%251);
    ExecutorService tx=Executors.newSingleThreadExecutor();Future<?> sent=tx.submit(()->{try{s.getOutputStream().write(payload);s.getOutputStream().flush();s.shutdownOutput();}catch(IOException e){throw new RuntimeException(e);}});
    ByteArrayOutputStream received=new ByteArrayOutputStream();byte[] b=new byte[8192];int n;while((n=s.getInputStream().read(b))!=-1){received.write(b,0,n);check(received.size()<=payload.length,"duplicate data");}
    sent.get(30,TimeUnit.SECONDS);tx.shutdownNow();check(Arrays.equals(payload,received.toByteArray()),"512 KiB echo byte integrity");
   }
   System.out.println("PASS Java: actual SOCKS + Java HTTP client, 512 KiB echo, upload EOF and remote half-close");
   try(Socket control=socks(bridge,3,"0.0.0.0",0);DatagramSocket udp=new DatagramSocket(new InetSocketAddress("127.0.0.1",0))){int port=reply(control.getInputStream());udp.setSoTimeout(5000);byte[] request=Wire.socksPacket(new Wire.Target("1.1.1.1",53),query(1));udp.send(new DatagramPacket(request,request.length,InetAddress.getByName("127.0.0.1"),port));DatagramPacket resp=new DatagramPacket(new byte[65535],65535);udp.receive(resp);ByteArrayInputStream in=new ByteArrayInputStream(resp.getData(),0,resp.getLength());check(Wire.u16(in)==0&&Wire.u8(in)==0,"UDP SOCKS header");Wire.Target target=Wire.target(in);byte[] a=Wire.read(in,in.available());check(target.port==53&&a[0]==0x12&&(a[2]&128)!=0,"UDP DNS reply");
    byte[] nonDNS=Wire.socksPacket(new Wire.Target("8.8.8.8",443),new byte[]{1,2,3});udp.send(new DatagramPacket(nonDNS,nonDNS.length,InetAddress.getByName("127.0.0.1"),port));udp.setSoTimeout(500);boolean dropped=false;try{udp.receive(resp);}catch(SocketTimeoutException expected){dropped=true;}check(dropped,"unsupported UDP must not be forwarded");
   }
   System.out.println("PASS Java: UDP DNS relay; general UDP deliberately dropped");
   try(Socket s=socks(bridge,1,"::1",443)){InputStream in=s.getInputStream();check(Wire.u8(in)==5&&Wire.u8(in)==8,"IPv6 explicitly refused");}
   System.out.println("PASS Java: IPv6 refused inside VPN path");
  }
  try(InputStream in=new URL(endpoint.replace("/vpn/dns-query","/stats")).openStream()){String stats=new String(readAll(in),StandardCharsets.UTF_8);check(stats.contains("\"lostWrite\":1")&&stats.contains("\"lostPoll\":1"),"fixture injected lost responses");}
  System.out.println("PASS Java: upload + poll responses lost and retried without duplicate/missing bytes");
 }
 static byte[] readAll(InputStream in)throws IOException{ByteArrayOutputStream b=new ByteArrayOutputStream();byte[] buf=new byte[8192];int n;while((n=in.read(buf))!=-1){b.write(buf,0,n);if(b.size()>1048576)throw new IOException("test size limit");}return b.toByteArray();}
 static void live()throws Exception{
  String endpoint=System.getenv("WORKER_BASE"),token=System.getenv("VPN_TOKEN");check(endpoint!=null&&token!=null,"live endpoint/token missing");Profile p=Profile.create(endpoint,token);WorkerClient client=new WorkerClient(p,URL::openConnection);client.ping();check((client.dns(query(1))[2]&128)!=0,"public DNS");
  try(SocksBridge bridge=new SocksBridge(client,"test-local-password")){bridge.start();String host="www.google.com";InetAddress ip=null;for(InetAddress candidate:InetAddress.getAllByName(host))if(candidate instanceof Inet4Address){ip=candidate;break;}check(ip!=null,"IPv4 test destination");
   try(Socket s=socks(bridge,1,ip.getHostAddress(),443)){reply(s.getInputStream());SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(s,host,443,true);tls.setSoTimeout(90000);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);tls.startHandshake();OutputStream out=tls.getOutputStream();out.write(("GET /robots.txt HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();byte[] result=readAll(tls.getInputStream());String first=new String(result,StandardCharsets.UTF_8).split("\r\n")[0];check(first.startsWith("HTTP/1.1 200"),"inner HTTPS HTTP status");System.out.println("PASS LIVE Java: public Worker DNS, SOCKS TCP and certificate-verified HTTPS: "+first+", "+result.length+" bytes");tls.close();}
  }
  System.out.println("Not a physical Android/JNI/TUN test. Credentials not printed.");
 }
 public static void main(String[] args)throws Exception{profileTests();if(args.length>0&&args[0].equals("live"))live();else local(args[0]);}
}
