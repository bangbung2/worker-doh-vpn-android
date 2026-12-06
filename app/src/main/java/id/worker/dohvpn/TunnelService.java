package id.worker.dohvpn;
import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import hev.htproxy.TProxyService;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.*;

public final class TunnelService extends VpnService {
 public static volatile String status="Terputus",diagnostics="Belum ada trafik";public static volatile boolean busy=false,active=false;
 private final ExecutorService worker=Executors.newSingleThreadExecutor();
 private final Handler handler=new Handler(Looper.getMainLooper());
 private volatile boolean stopRequested;private volatile ParcelFileDescriptor tun;
 private volatile SocksBridge bridge;private TProxyService nativeCore;private volatile boolean starting;
 private ConnectivityManager connectivity;private ConnectivityManager.NetworkCallback callback;
 @Override public void onCreate(){super.onCreate();connectivity=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);}
 @Override public int onStartCommand(Intent intent,int flags,int id){
  if(intent==null||"stop".equals(intent.getAction())){requestStop("Terputus");return START_NOT_STICKY;}
  if(starting||busy||active)return START_NOT_STICKY;
  starting=true;busy=true;stopRequested=false;status="Memeriksa server…";diagnostics="Memeriksa Worker dan autentikasi…";
  try{foreground();}catch(RuntimeException error){starting=false;busy=false;status="Gagal memulai layanan VPN. Izinkan VPN melalui Pengaturan Android.";stopSelf();return START_NOT_STICKY;}
  worker.execute(()->{
   try{
    Profile profile=Profile.parse(Vault.load(this));Network network=connectivity.getActiveNetwork();
    NetworkCapabilities caps=network==null?null:connectivity.getNetworkCapabilities(network);
    if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IOException("Matikan VPN lain dan aktifkan Wi-Fi/data seluler");
    byte[] random=new byte[16];new SecureRandom().nextBytes(random);String password=Wire.hex(random);
    bridge=new SocksBridge(this,network,profile,password);bridge.checkTransport();if(stopRequested)throw new IOException("Dibatalkan");bridge.start();
    File config=new File(getFilesDir(),"tunnel.yml");
    String yaml="tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fd00:7261:696c::1'\nsocks5:\n  address: 127.0.0.1\n  port: "+bridge.port()+"\n  username: 'rail'\n  password: '"+password+"'\n  udp: 'udp'\nmisc:\n  tcp-buffer-size: 16384\n  max-session-count: 32\n  connect-timeout: 15000\n  tcp-read-write-timeout: 300000\n  udp-read-write-timeout: 60000\n  log-level: error\n";
    try(FileOutputStream out=new FileOutputStream(config)){out.write(yaml.getBytes(StandardCharsets.UTF_8));}
    Builder builder=new Builder().setSession("Worker DoH VPN · "+"TCP + DNS").setMtu(1500)
     .addAddress("198.18.0.1",30).addAddress("fd00:7261:696c::1",126)
     .addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer("1.1.1.1").setUnderlyingNetworks(new Network[]{network});
    builder.setBlocking(false);if(Build.VERSION.SDK_INT>=29)builder.setMetered(true);
    if(stopRequested)throw new IOException("Dibatalkan");
    tun=builder.establish();if(tun==null)throw new IOException("Izin VPN belum diberikan");
    if(stopRequested)throw new IOException("Dibatalkan");nativeCore=new TProxyService();
    if(!nativeCore.TProxyStartService(config.getAbsolutePath(),tun.getFd()))throw new IOException("Core VPN gagal dimulai");
    Thread.sleep(150);if(!nativeCore.TProxyIsRunning())throw new IOException("Core VPN berhenti saat startup");
    if(stopRequested)throw new IOException("Dibatalkan");
    callback=new ConnectivityManager.NetworkCallback(){@Override public void onLost(Network lost){if(lost.equals(network))requestStop("Jaringan berubah. Sambungkan ulang.");}};
    connectivity.registerNetworkCallback(new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),callback);
    active=true;busy=false;status=("VPN aktif · eksperimental · ")+"TCP + DNS"+" · "+profile.url.getHost();
    handler.post(this::monitor);
   }catch(Throwable error){status=stopRequested?"Terputus":"Gagal: "+safe(error);cleanup();handler.post(()->{stopForeground(true);stopSelf();});}
   finally{starting=false;}
  });
  return START_NOT_STICKY;
 }
 private static String safe(Throwable error){if(error instanceof javax.net.ssl.SSLException)return "Handshake TLS gagal. Periksa URL Worker dan sertifikat HTTPS";if(error instanceof java.net.UnknownHostException)return "Domain server tidak ditemukan";String msg=error.getMessage();if(msg==null)return "Core atau koneksi gagal";return msg.length()>150?"Koneksi gagal":msg;}
 private void foreground(){
  NotificationManager manager=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
  manager.createNotificationChannel(new NotificationChannel("vpn","Koneksi VPN",NotificationManager.IMPORTANCE_LOW));
  PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,TunnelService.class).setAction("stop"),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  Notification notice=new Notification.Builder(this,"vpn").setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Worker DoH VPN").setContentText("Layanan VPN sedang berjalan").setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null,"Putuskan",stop).build()).build();
  if(Build.VERSION.SDK_INT>=34)startForeground(1,notice,ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);else startForeground(1,notice);
 }
 private void monitor(){if(!active)return;SocksBridge current=bridge;if(current!=null)diagnostics=current.diagnostics();if(nativeCore==null||!nativeCore.TProxyIsRunning()){requestStop("Core VPN berhenti");return;}handler.postDelayed(this::monitor,2000);}
 private void closeTun(){ParcelFileDescriptor fd=tun;tun=null;if(fd!=null)try{fd.close();}catch(IOException ignored){}}
 private synchronized void requestStop(String reason){
  stopRequested=true;active=false;busy=true;status="Memutuskan…";
  closeTun(); // release Android VPN immediately, before network/native shutdown
  SocksBridge cancel=bridge;if(cancel!=null)cancel.close(); // cancel startup probe and pending HTTP immediately
  handler.removeCallbacksAndMessages(null);
  worker.execute(()->{cleanup();status=reason;handler.post(()->{stopForeground(true);stopSelf();});});
 }
 private void cleanup(){
  closeTun();SocksBridge b=bridge;bridge=null;if(b!=null){diagnostics=b.diagnostics();b.close();}
  if(nativeCore!=null){nativeCore.TProxyStopService();nativeCore=null;}
  if(callback!=null){try{connectivity.unregisterNetworkCallback(callback);}catch(Exception ignored){}callback=null;}
  new File(getFilesDir(),"tunnel.yml").delete();active=false;busy=false;
 }
 @Override public void onRevoke(){requestStop("Izin VPN dicabut");super.onRevoke();}
 @Override public void onDestroy(){stopRequested=true;active=false;closeTun();handler.removeCallbacksAndMessages(null);worker.execute(this::cleanup);worker.shutdown();super.onDestroy();}
}
