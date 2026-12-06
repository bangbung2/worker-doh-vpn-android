package id.worker.dohvpn;
import java.net.*;
final class Profile {
 final URL url;final String token;
 private Profile(URL u,String t){url=u;token=t;}
 static Profile parse(String raw)throws Exception{
  int split=raw.indexOf('\n');if(split<0)throw new IllegalArgumentException("Masukkan URL Worker dan token");
  return create(raw.substring(0,split).trim(),raw.substring(split+1).trim());
 }
 static Profile create(String endpoint,String token)throws Exception{
  URL u=new URL(endpoint);URI uri=u.toURI();String path=u.getPath();
  if(!u.getProtocol().equals("https")||u.getHost().isEmpty()||uri.getRawUserInfo()!=null||u.getQuery()!=null||u.getRef()!=null||u.getPort()!=-1&&u.getPort()!=443)throw new IllegalArgumentException("Gunakan URL HTTPS Worker tanpa query");
  if(!(path.isEmpty()||path.equals("/")||path.equals("/vpn/dns-query")))throw new IllegalArgumentException("URL harus domain Worker atau /vpn/dns-query");
  if(token.length()<32||token.length()>1024)throw new IllegalArgumentException("Token minimal 32 karakter");
  for(int i=0;i<token.length();i++)if(token.charAt(i)<33||token.charAt(i)>126)throw new IllegalArgumentException("Token harus karakter ASCII tanpa spasi");
  return new Profile(new URL("https",u.getHost(),"/vpn/dns-query"),token);
 }
 String serialize(){return url.toString()+"\n"+token;}
}
