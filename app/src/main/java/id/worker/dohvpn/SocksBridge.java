package id.worker.dohvpn;
import android.net.Network;
import android.net.VpnService;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

final class SocksBridge implements Closeable {
 private final ServerSocket listener;private final String password;private final WorkerClient worker;
 private final Set<Closeable> resources=ConcurrentHashMap.newKeySet();
 private final ExecutorService pool=new ThreadPoolExecutor(0,128,30,TimeUnit.SECONDS,new SynchronousQueue<>());
 private final Semaphore dnsSlots=new Semaphore(16),tcpSlots=new Semaphore(32);
 private volatile boolean closed;private volatile String last="Tidak ada";
 private final AtomicLong tcp=new AtomicLong(),rx=new AtomicLong(),tx=new AtomicLong(),dnsOK=new AtomicLong(),dnsFail=new AtomicLong(),udpDrop=new AtomicLong(),ipv6Drop=new AtomicLong();
 SocksBridge(VpnService s,Network n,Profile p,String pass)throws IOException{this(new WorkerClient(n,p),pass);}
 SocksBridge(WorkerClient w,String pass)throws IOException{worker=w;password=pass;listener=new ServerSocket();listener.bind(new InetSocketAddress("127.0.0.1",0),32);}
 String diagnostics(){return "Worker-only · TCP IPv4 + DNS · UDP umum tidak didukung\nTCP dicoba: "+tcp.get()+" · TX: "+tx.get()+" B · RX: "+rx.get()+" B\nDNS: "+dnsOK.get()+" berhasil / "+dnsFail.get()+" gagal\nUDP dibuang: "+udpDrop.get()+" · IPv6 ditolak: "+ipv6Drop.get()+"\nMasalah terakhir: "+last;}
 private void failure(String stage,Exception e){if(!closed)last=stage+" — "+(e instanceof SocketTimeoutException?"timeout":e instanceof javax.net.ssl.SSLException?"HTTPS/TLS":e instanceof RejectedExecutionException?"batas koneksi":e instanceof EOFException?"aliran ditutup":"koneksi/protokol Worker");}
 int port(){return listener.getLocalPort();}
 void checkTransport()throws IOException{worker.ping();}
 void start(){new Thread(()->{while(!closed)try{Socket client=listener.accept();resources.add(client);client.setSoTimeout(15000);client.setTcpNoDelay(true);if(closed){client.close();break;}try{pool.execute(()->handle(client));}catch(RejectedExecutionException e){resources.remove(client);client.close();}}catch(IOException e){if(!closed)close();}},"worker-socks").start();}
 private static boolean same(String a,String b){return MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII),b.getBytes(StandardCharsets.US_ASCII));}
 private static void answer(OutputStream out,int code)throws IOException{out.write(new byte[]{5,(byte)code,0,1,127,0,0,1,0,0});out.flush();}
 private void handle(Socket client){try{
  InputStream in=client.getInputStream();OutputStream out=client.getOutputStream();if(Wire.u8(in)!=5)return;byte[] methods=Wire.read(in,Wire.u8(in));boolean auth=false;for(byte m:methods)if(m==2)auth=true;
  out.write(new byte[]{5,(byte)(auth?2:255)});out.flush();if(!auth||Wire.u8(in)!=1)return;
  String user=new String(Wire.read(in,Wire.u8(in)),StandardCharsets.US_ASCII),pass=new String(Wire.read(in,Wire.u8(in)),StandardCharsets.US_ASCII);boolean ok=same(user,"rail")&&same(pass,password);out.write(new byte[]{1,(byte)(ok?0:1)});out.flush();if(!ok)return;
  if(Wire.u8(in)!=5)return;int cmd=Wire.u8(in);if(Wire.u8(in)!=0)return;Wire.Target t=Wire.target(in);
  if(cmd==3){udp(client,in,out);return;}if(cmd!=1){answer(out,7);return;}
  if(t.host.contains(":")){ipv6Drop.incrementAndGet();answer(out,8);return;}
  if(!t.host.matches("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")){answer(out,8);return;}
  if(!tcpSlots.tryAcquire()){answer(out,1);return;}
  try{if(t.port==53)tcpDns(client,in,out);else tcp(client,in,out,t);}finally{tcpSlots.release();}
 }catch(Exception e){failure("SOCKS/TCP",e);}finally{resources.remove(client);try{client.close();}catch(IOException ignored){}}}
 private void tcp(Socket client,InputStream in,OutputStream out,Wire.Target target)throws Exception{
  tcp.incrementAndGet();String sid=worker.session();final long[] sent={0};final AtomicLong ack=new AtomicLong();Future<?> upload=null;
  try{
   try{worker.call(Wire.OPEN,sid,0,0,Wire.destination(target));}catch(IOException e){answer(out,5);throw e;}
   answer(out,0);client.setSoTimeout(310000);
   upload=pool.submit(()->{try{
    byte[] b=new byte[16384];int n;while((n=in.read(b))!=-1){if(n==0)continue;long expected=sent[0]+n;Wire.Reply r=worker.call(Wire.WRITE,sid,sent[0],ack.get(),Arrays.copyOf(b,n));if(r.tx!=expected)throw new IOException("Offset upload salah");sent[0]=expected;tx.addAndGet(n);}
    worker.call(Wire.FIN,sid,sent[0],ack.get(),new byte[0]);
   }catch(Exception e){failure("TCP TX",e);try{client.close();}catch(IOException ignored){}}});
   while(!closed&&!client.isClosed()){
    long pos=ack.get();Wire.Reply r=worker.call(Wire.POLL,sid,0,pos,new byte[0]);if(r.start!=pos)throw new IOException("Offset download salah");
    if(r.data.length>0){out.write(r.data);out.flush();ack.addAndGet(r.data.length);rx.addAndGet(r.data.length);}
    if(r.status==1){client.shutdownOutput();break;}
   }
   if(upload!=null&&!client.isClosed())upload.get(310,TimeUnit.SECONDS);
  }finally{try{client.close();}catch(IOException ignored){}if(upload!=null)upload.cancel(true);worker.end(sid,sent[0],ack.get());}
 }
 private void tcpDns(Socket client,InputStream in,OutputStream out)throws IOException{
  answer(out,0);client.setSoTimeout(60000);for(;;){int first=in.read();if(first<0)return;int size=(first<<8)|Wire.u8(in);if(size<12||size>59000)throw new IOException("DNS size");byte[] query=Wire.read(in,size);byte[] a=resolve(query);Wire.u16(out,a.length);out.write(a);out.flush();}
 }
 private byte[] resolve(byte[] query)throws IOException{if(query.length<12||query.length>59000)throw new IOException("DNS size");try{byte[] answer=worker.dns(query);dnsOK.incrementAndGet();return answer;}catch(IOException e){dnsFail.incrementAndGet();throw e;}}
 private void udp(Socket control,InputStream input,OutputStream output)throws Exception{
  DatagramSocket relay=new DatagramSocket(new InetSocketAddress("127.0.0.1",0));resources.add(relay);relay.setSoTimeout(60000);Future<?> lifetime=null;
  try{
   int port=relay.getLocalPort();output.write(new byte[]{5,0,0,1,127,0,0,1,(byte)(port>>>8),(byte)port});output.flush();control.setSoTimeout(0);
   lifetime=pool.submit(()->{try{while(input.read()!=-1){}}catch(IOException ignored){}finally{relay.close();}});
   byte[] buf=new byte[65535];int peer=-1;
   while(!closed&&!relay.isClosed()){
    DatagramPacket packet=new DatagramPacket(buf,buf.length);relay.receive(packet);if(!packet.getAddress().isLoopbackAddress())continue;if(peer<0)peer=packet.getPort();if(peer!=packet.getPort())continue;
    ByteArrayInputStream in=new ByteArrayInputStream(packet.getData(),packet.getOffset(),packet.getLength());if(Wire.u16(in)!=0||Wire.u8(in)!=0)continue;Wire.Target t=Wire.target(in);byte[] query=Wire.read(in,in.available());
    if(t.port!=53||t.host.contains(":")){udpDrop.incrementAndGet();continue;}
    if(!dnsSlots.tryAcquire()){dnsFail.incrementAndGet();continue;}final int destination=peer;
    try{pool.execute(()->{try{byte[] a=resolve(query),response=Wire.socksPacket(t,a);if(response.length<=65507&&!closed&&!relay.isClosed())relay.send(new DatagramPacket(response,response.length,InetAddress.getByName("127.0.0.1"),destination));}catch(Exception e){failure("DNS",e);}finally{dnsSlots.release();}});}catch(RejectedExecutionException e){dnsSlots.release();failure("DNS worker",e);}
   }
  }finally{relay.close();resources.remove(relay);control.close();if(lifetime!=null)lifetime.cancel(true);}
 }
 public void close(){if(closed)return;closed=true;worker.close();try{listener.close();}catch(IOException ignored){}for(Closeable c:resources)try{c.close();}catch(IOException ignored){}resources.clear();pool.shutdownNow();}
}
