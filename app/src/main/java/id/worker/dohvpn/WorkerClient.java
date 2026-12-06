package id.worker.dohvpn;
import android.net.Network;
import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

final class WorkerClient implements Closeable {
 interface Opener {URLConnection open(URL url)throws IOException;}
 private final Profile profile;private final Opener opener;
 private final Set<HttpURLConnection> active=ConcurrentHashMap.newKeySet();private volatile boolean closed;
 private final SecureRandom random=new SecureRandom();
 WorkerClient(Network n,Profile p){this(p,n::openConnection);}
 WorkerClient(Profile p,Opener o){profile=p;opener=o;}
 String session(){byte[] b=new byte[16];random.nextBytes(b);return Wire.hex(b);}
 Wire.Reply call(int op,String sid,long seq,long ack,byte[] data)throws IOException{
  int id=random.nextInt(65536);byte[] request=Wire.envelope(Wire.frame(op,seq,ack,data),id);IOException last=null;
  for(int attempt=0;attempt<3&&!closed;attempt++){
   HttpURLConnection c=null;boolean complete=false;
   try{
    c=(HttpURLConnection)opener.open(profile.url);active.add(c);if(closed)throw new IOException("Dibatalkan");
    c.setInstanceFollowRedirects(false);c.setConnectTimeout(12000);c.setReadTimeout(25000);c.setUseCaches(false);c.setRequestMethod("POST");c.setDoOutput(true);c.setFixedLengthStreamingMode(request.length);
    c.setRequestProperty("Authorization","Bearer "+profile.token);c.setRequestProperty("Content-Type","application/dns-message");c.setRequestProperty("Accept","application/dns-message");c.setRequestProperty("Accept-Encoding","identity");if(sid!=null)c.setRequestProperty("X-Worker-Session",sid);
    try(OutputStream out=c.getOutputStream()){out.write(request);}
    int status=c.getResponseCode();
    if(status!=200){if(status==401)throw new Permanent("Token Worker salah atau belum dipasang");if(status==503)throw new Permanent("Worker belum siap: periksa konfigurasi dan Durable Object");if(status<500)throw new Permanent("Worker menolak permintaan HTTP "+status);throw new IOException("Worker HTTP "+status);}
    String type=c.getContentType();if(type==null||!type.toLowerCase(Locale.ROOT).startsWith("application/dns-message"))throw new Permanent("URL bukan backend Worker VPN yang sesuai");
    ByteArrayOutputStream body=new ByteArrayOutputStream();try(InputStream in=c.getInputStream()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(body.size()+n>60000)throw new Permanent("Balasan Worker terlalu besar");body.write(b,0,n);}}
    Wire.Reply r=Wire.reply(body.toByteArray(),id);try{r.check();}catch(IOException rejected){throw new Permanent(rejected.getMessage());}complete=true;return r;
   }catch(Permanent e){throw e;}catch(IOException e){last=e;if(closed)break;}
   finally{if(c!=null){active.remove(c);if(!complete||closed)c.disconnect();}}
  }
  throw last==null?new IOException("Dibatalkan"):last;
 }
 void ping()throws IOException{Wire.Reply r=call(Wire.PING,null,0,0,new byte[0]);if(r.status!=0)throw new IOException("Probe Worker gagal");}
 byte[] dns(byte[] query)throws IOException{byte[] local=DnsPolicy.emptyAaaa(query);if(local!=null)return local;byte[] a=call(Wire.DNS,null,0,0,query).data;if(a.length<12||a[0]!=query[0]||a[1]!=query[1]||(a[2]&128)==0)throw new IOException("DNS balasan tidak valid");return a;}
 void end(String sid,long tx,long rx){try{call(Wire.CLOSE,sid,tx,rx,new byte[0]);}catch(IOException ignored){}}
 public void close(){closed=true;for(HttpURLConnection c:active)c.disconnect();active.clear();}
 private static class Permanent extends IOException {Permanent(String m){super(m);}}
}
