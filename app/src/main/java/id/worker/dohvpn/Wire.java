package id.worker.dohvpn;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
final class Wire {
 static final int OPEN=1,WRITE=2,POLL=3,FIN=4,CLOSE=5,DNS=6,PING=7;
 static final byte[] QUESTION={3,118,112,110,6,119,111,114,107,101,114,7,105,110,118,97,108,105,100,0,0,16,0,1};
 static int u8(InputStream in)throws IOException{int n=in.read();if(n<0)throw new EOFException();return n;}
 static int u16(InputStream in)throws IOException{return u8(in)*256+u8(in);}
 static void u16(OutputStream out,int n)throws IOException{out.write(n>>>8);out.write(n);}
 static byte[] read(InputStream in,int n)throws IOException{if(n<0||n>60000)throw new IOException("Ukuran data tidak valid");byte[] b=new byte[n];int p=0,k;while(p<n){k=in.read(b,p,n-p);if(k<0)throw new EOFException();if(k>0)p+=k;}return b;}
 static long u32(byte[] b,int p){return ((b[p]&255L)<<24)|((b[p+1]&255L)<<16)|((b[p+2]&255L)<<8)|(b[p+3]&255L);}
 static void put32(byte[] b,int p,long n)throws IOException{if(n<0||n>0xffffffffL)throw new IOException("Batas sesi 4 GiB");for(int i=3;i>=0;i--){b[p+i]=(byte)n;n>>>=8;}}
 static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte v:b)s.append(String.format(java.util.Locale.ROOT,"%02x",v&255));return s.toString();}
 static byte[] frame(int op,long seq,long ack,byte[] data)throws IOException{byte[] b=new byte[10+data.length];b[0]=1;b[1]=(byte)op;put32(b,2,seq);put32(b,6,ack);System.arraycopy(data,0,b,10,data.length);return b;}
 static byte[] envelope(byte[] payload,int id)throws IOException{
  if(payload.length>59936)throw new IOException("Payload terlalu besar");ByteArrayOutputStream b=new ByteArrayOutputStream();
  u16(b,id);u16(b,256);u16(b,1);u16(b,0);u16(b,0);u16(b,1);b.write(QUESTION);b.write(0);u16(b,41);u16(b,1232);b.write(new byte[4]);u16(b,payload.length+4);u16(b,65001);u16(b,payload.length);b.write(payload);return b.toByteArray();
 }
 static Reply reply(byte[] body,int id)throws IOException{
  ByteArrayInputStream in=new ByteArrayInputStream(body);
  if(u16(in)!=id)throw new IOException("DNS ID berbeda");int flags=u16(in);
  if((flags&0xf80f)!=0x8000||u16(in)!=1||u16(in)!=0||u16(in)!=0||u16(in)!=1||!Arrays.equals(read(in,QUESTION.length),QUESTION))throw new IOException("Envelope tidak valid");
  if(u8(in)!=0||u16(in)!=41||u16(in)<512||u16(in)!=0||u16(in)!=0)throw new IOException("OPT tidak valid");
  int len=u16(in);if(u16(in)!=65001||u16(in)!=len-4||len-4!=in.available())throw new IOException("Panjang OPT tidak valid");
  byte[] p=read(in,in.available());if(p.length<11||p[0]!=1||p[10]!=0)throw new IOException("Versi balasan tidak dikenal");return new Reply(p[1]&255,u32(p,2),u32(p,6),Arrays.copyOfRange(p,11,p.length));
 }
 static class Reply {final int status;final long tx,start;final byte[] data;Reply(int s,long t,long r,byte[] d){status=s;tx=t;start=r;data=d;}void check()throws IOException{if(status>1)throw new IOException(status==3?"Sesi Worker hilang; sambungkan ulang":status==2?"Tujuan ditolak Worker":status==5?"Worker gagal membuka/menjaga TCP":"Protokol atau batas sesi Worker");}}
 static class Target {final String host;final int port;Target(String h,int p){host=h;port=p;}}
 static Target target(InputStream in)throws IOException{int type=u8(in);String host;
  if(type==1){byte[] a=read(in,4);host=(a[0]&255)+"."+(a[1]&255)+"."+(a[2]&255)+"."+(a[3]&255);}
  else if(type==3)host=new String(read(in,u8(in)),StandardCharsets.US_ASCII);
  else if(type==4)host=InetAddress.getByAddress(read(in,16)).getHostAddress();else throw new IOException("Alamat SOCKS");
  return new Target(host,u16(in));
 }
 static byte[] destination(Target t)throws IOException{if(!t.host.matches("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")||t.port<1||t.port>65535)throw new IOException("Hanya TCP IPv4 didukung");String[] parts=t.host.split("\\.");byte[] b=new byte[6];for(int i=0;i<4;i++){int n=Integer.parseInt(parts[i]);if(n>255)throw new IOException("IPv4 tidak valid");b[i]=(byte)n;}b[4]=(byte)(t.port>>>8);b[5]=(byte)t.port;return b;}
 static byte[] socksPacket(Target t,byte[] payload)throws IOException{ByteArrayOutputStream out=new ByteArrayOutputStream();out.write(new byte[]{0,0,0,1});byte[] dest=destination(t);out.write(dest);out.write(payload);return out.toByteArray();}
}
