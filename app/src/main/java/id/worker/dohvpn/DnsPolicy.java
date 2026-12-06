package id.worker.dohvpn;
import java.util.Arrays;

/** Explicit IPv4-only compatibility policy; not a DNSSEC-validating resolver. */
final class DnsPolicy {
 private DnsPolicy(){}
 static byte[] emptyAaaa(byte[] query){
  if(query.length<17)return null;
  int flags=u16(query,2);
  if((flags&0xf800)!=0||u16(query,4)!=1||u16(query,6)!=0||u16(query,8)!=0)return null;
  int p=12,labels=0;
  while(true){
   if(p>=query.length||++labels>128)return null;
   int size=query[p++]&255;
   if(size==0)break;
   // Do not copy compressed questions whose pointers could reference omitted data.
   if(size>63||p+size>query.length)return null;
   p+=size;
  }
  if(p+4>query.length||u16(query,p)!=28||u16(query,p+2)!=1)return null;
  byte[] answer=Arrays.copyOf(query,p+4);
  put16(answer,2,0x8080|(flags&0x0110)); // QR, RA, preserve RD/CD; clear AD/TC/RCODE.
  put16(answer,4,1);put16(answer,6,0);put16(answer,8,0);put16(answer,10,0);
  return answer; // NOERROR / no IPv6 data, not NXDOMAIN: A lookups remain valid.
 }
 private static int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
 private static void put16(byte[] b,int p,int n){b[p]=(byte)(n>>>8);b[p+1]=(byte)n;}
}
