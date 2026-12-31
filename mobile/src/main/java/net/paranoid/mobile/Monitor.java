package net.paranoid.mobile;
import android.app.*;
import android.app.usage.*;
import android.content.*;
import android.content.pm.*;
import android.hardware.*;
import android.hardware.input.InputManager;
import android.net.*;
import android.os.*;
import android.provider.Settings;
import android.view.InputDevice;
import java.net.*;
import java.util.*;

public class Monitor extends VpnService implements SensorEventListener {
 static {System.loadLibrary("relay");}
 native void zoneIndex(int index);
 native int begin(int fd);
 native String next();
 native void end();
 static volatile boolean running,vpn;
 static volatile int sensorsActive;
 static volatile long heartbeat,sample;
 private final Handler main=new Handler(Looper.getMainLooper());
 private String previous="";
 private boolean checked;
 static String health(Context c){
  var missing=new ArrayList<String>();
  long now=SystemClock.elapsedRealtime();
  if(!running||heartbeat==0||now-heartbeat>20000)missing.add("timeline");
  if(!BluetoothLog.listening)missing.add("Bluetooth access");
  if(!vpn)missing.add("local VPN");
  if(!usage(c))missing.add("usage access");
  if(!Notices.bound)missing.add("notification access");
  NotificationManager nm=c.getSystemService(NotificationManager.class);
  NotificationChannel channel=nm.getNotificationChannel("observe");
  if(!nm.areNotificationsEnabled()||channel==null||channel.getImportance()==0)missing.add("status notifications");
  if(sensorsActive==0||sample==0||now-sample>30000)missing.add("sensor data");
  if(!error.isEmpty())missing.add("recorder error");
  if(c.getFilesDir().getUsableSpace()<536870912L)missing.add("storage");
  String core=missing.isEmpty()?"Monitoring ready":"Check "+String.join(", ",missing);
  if(missing.isEmpty()&&Cx.ready&&c.getSharedPreferences("control",0).getBoolean("boot",true))return "All local systems ready · "+sensorsActive+" sensors registered";
  return core+" · "+sensorsActive+" sensors registered"+(Cx.ready?"":" · CxOS setup pending");
 }
 private void startup(){
  if(!running)return;
  if(!vpn&&j.settings.getBoolean("wantVpn",false)&&VpnService.prepare(this)==null){
   ConnectivityManager cm=getSystemService(ConnectivityManager.class);
   NetworkCapabilities cap=cm.getNetworkCapabilities(cm.getActiveNetwork());
   if(cap!=null&&!cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))connect();
  }
  bluetooth.start(this);
  String current=health(this);
  if(!current.equals(previous)){
   previous=current;show();
   if(!checked||current.startsWith("All local systems ready")){
    checked=true;
    String stamp=java.text.DateFormat.getDateTimeInstance().format(new Date())+" · "+current;
    j.settings.edit().putString("startup",stamp).apply();
    j.add("startup","checks",current+" · "+j.settings.getString("trigger","manual"));j.settings.edit().remove("trigger").apply();
    getSystemService(NotificationManager.class).notify(11,new Notification.Builder(this,"observe").setSmallIcon(R.drawable.shield)
      .setContentTitle("Paranoid startup").setContentText(current)
      .setContentIntent(PendingIntent.getActivity(this,0,new Intent(this,Home.class),PendingIntent.FLAG_IMMUTABLE)).setAutoCancel(true).build());
   }
  }
  main.postDelayed(this::startup,15000);
 }
 static volatile String error="";
 private final BluetoothLog bluetooth=new BluetoothLog();
 private Thread reader;
 private ParcelFileDescriptor tun;
 private Journal j;
 private Handler worker;
 private HandlerThread thread;
 private SensorManager sensors;
 private long cursor, check;
 private final Map<Integer,Stats> stats=new TreeMap<>();
 private final Map<String,String> states=new HashMap<>();
 private final Map<String,String> owners=new HashMap<>();
 private final String session=Long.toHexString(System.currentTimeMillis());
 static boolean usage(Context c){
  return c.getSystemService(AppOpsManager.class).unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,android.os.Process.myUid(),c.getPackageName())==AppOpsManager.MODE_ALLOWED;
 }
 public void onCreate(){
  super.onCreate();
  j=Journal.get(this);
  NotificationManager nm=getSystemService(NotificationManager.class);
  nm.createNotificationChannel(new NotificationChannel("observe","Monitoring",NotificationManager.IMPORTANCE_LOW));
  thread=new HandlerThread("timeline");thread.start();worker=new Handler(thread.getLooper());
  sensors=getSystemService(SensorManager.class);
 }
 void show(){
  PendingIntent home=PendingIntent.getActivity(this,0,new Intent(this,Home.class),PendingIntent.FLAG_IMMUTABLE);
  PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,Monitor.class).setAction("stop"),PendingIntent.FLAG_IMMUTABLE);
  startForeground(10,new Notification.Builder(this,"observe").setSmallIcon(R.drawable.shield)
    .setContentTitle("Paranoid Mobile · Recording locally").setContentText(previous.isEmpty()?"Checking local systems…":previous)
    .setContentIntent(home).addAction(new Notification.Action.Builder(null,"Stop",stop).build())
    .setOnlyAlertOnce(true).setOngoing(true).build());
 }
 public int onStartCommand(Intent intent,int flags,int startId){
  String op=intent==null?"restore":intent.getAction();
  if("stop".equals(op)||("restore".equals(op)&&!j.settings.getBoolean("active",false))){
   j.settings.edit().putBoolean("active",false).putBoolean("wantVpn",false).commit();
   getSystemService(NotificationManager.class).cancel(11);stopSelf();return START_NOT_STICKY;
  }
  j.settings.edit().putBoolean("active",true).apply();
  if("disconnect".equals(op)||"vpn".equals(op))j.settings.edit().putBoolean("wantVpn","vpn".equals(op)).apply();
  show();bluetooth.start(this);
  if(!running){
   running=true;error="";heartbeat=sample=0;sensorsActive=0;
   new Thread(()->Cx.probe(getApplicationContext())).start();
   main.postDelayed(this::startup,6000);
   j.add("start",getPackageName(),"session="+session);
   cursor=j.settings.getLong("cursor",System.currentTimeMillis()-86400000);
   worker.post(()->{j.restoreRoutes();registerSensors();tick();});
  }
  if(intent!=null&&"disconnect".equals(intent.getAction()))disconnect(); if(!vpn&&j.settings.getBoolean("wantVpn",false)&&VpnService.prepare(this)==null)connect();
  return START_STICKY;
 }
 private void connect(){
  try{
   ConnectivityManager cm=getSystemService(ConnectivityManager.class);
   Network n=cm.getActiveNetwork();
   NetworkCapabilities cap=cm.getNetworkCapabilities(n);
   if(cap==null||cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new Exception("An active, non-VPN connection is required");
   Builder b=new Builder().setSession("Paranoid · local flows").setMtu(1500)
     .addAddress("10.89.0.2",32).addAddress("fd58:8991::2",128)
     .addRoute("0.0.0.0",0).addRoute("::",0).addDisallowedApplication(getPackageName()).setMetered(!cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
   // Let Android inherit DNS on Wi-Fi/cell changes. Link-local peers need a physical scope ID.
   if(Build.VERSION.SDK_INT>=33)for(String prefix:new String[]{"fe80::/10","ff00::/8","169.254.0.0/16","224.0.0.0/4"})
    b.excludeRoute(new IpPrefix(InetAddress.getByName(prefix.split("/")[0]),Integer.parseInt(prefix.split("/")[1])));
   updateScope(cm);
   tun=b.establish();
   if(tun==null)throw new Exception("VPN permission required");
   if(begin(tun.getFd())!=0)throw new Exception("Local forwarding failed");
   vpn=true;error="";show();j.add("vpn","android","local session="+session);
   reader=new Thread(()->{
     try{while(vpn){String event=next();if(event!=null)flow(cm,event);}}
     catch(Exception e){error=e.toString();new Handler(getMainLooper()).post(this::disconnect);}
   },"flow-log");reader.start();
  }catch(Exception ex){error=ex.toString();disconnect();j.add("error","vpn",error);}
 }
 void flow(ConnectivityManager cm,String line){
  String[] v=line.split(" ");
  if("lost".equals(v[0])){j.add("loss","network",line);return;}
  String key=v[2];
  if(v[1].equals("open")){
   int uid=-1;
   try{
    uid=cm.getConnectionOwnerUid(v[3].equals("tcp")?6:17,new InetSocketAddress(v[4],Integer.parseInt(v[5])),new InetSocketAddress(v[6],Integer.parseInt(v[7])));
   }catch(Exception ignored){}
   String[] names=uid<0?null:getPackageManager().getPackagesForUid(uid);
   owners.put(key,uid+" "+(names==null?"unknown":String.join(",",names)));
  }
  String[] who=owners.getOrDefault(key,"-1 unknown").split(" ",2);
  j.record(Long.parseLong(v[0]),v[1],who[1],"uid="+who[0]+" flow="+session+"-"+key+" proto="+v[3]+" src=["+v[4]+"]:"+v[5]+" dst=["+v[6]+"]:"+v[7]+" up="+v[8]+" down="+v[9],"");
  if(v[1].equals("close")||v[1].equals("failed"))owners.remove(key);
 }
 void updateScope(ConnectivityManager cm){
  int zone=0;
  try{
   LinkProperties link=cm.getLinkProperties(cm.getActiveNetwork());
   if(link!=null && link.getInterfaceName()!=null){
    NetworkInterface iface=NetworkInterface.getByName(link.getInterfaceName());
    if(iface!=null)zone=iface.getIndex();
   }
  }catch(Exception ignored){}
  zoneIndex(zone);
 }
 void disconnect(){
  vpn=false;
  if(tun!=null){
    end();
    try{tun.close();}catch(Exception ignored){}
    tun=null;j.add("vpn","android","ended");
  }
  if(running)show();
 }
 public void onRevoke(){j.settings.edit().putBoolean("wantVpn",false).apply();new Handler(getMainLooper()).post(this::disconnect);}
 private void tick(){
  if(!running)return;
  try{
   long now=System.currentTimeMillis();
   if(usage(this)){
    UsageEvents events=getSystemService(UsageStatsManager.class).queryEvents(cursor,now);
    if(events!=null){
     UsageEvents.Event e=new UsageEvents.Event();
     var db=j.getWritableDatabase();
     boolean batch=now-cursor>30000;
     synchronized(j){if(batch)db.beginTransaction();
     try{
      while(events.hasNextEvent()){
       events.getNextEvent(e);
       String k=switch(e.getEventType()){
        case 1->"resume";case 2->"pause";case 7->"interaction";case 8->"shortcut";case 12->"notification";case 15->"screen_on";case 16->"screen_off";case 17->"locked";case 18->"unlocked";case 19->"service_start";case 20->"service_stop";case 23->"stopped";case 26->"shutdown";case 27->"boot";default->"usage_"+e.getEventType();
       };
       j.record(e.getTimeStamp(),k,e.getPackageName(),Objects.toString(e.getClassName(),""),"");
      }
      if(batch)db.setTransactionSuccessful();
     }finally{if(batch)db.endTransaction();}}
     cursor=now;j.settings.edit().putLong("cursor",now).apply();
    }
   }
   if(now-check>=5000){
    snapshot();heartbeat=SystemClock.elapsedRealtime();check=now;
   }
   if(new java.io.File(getFilesDir().getParent()).getUsableSpace()<536870912L){
    j.settings.edit().putBoolean("active",false).apply();error="Recording paused · low storage";j.add("error","storage",error);stopSelf();return;
   }
  }catch(Exception ex){error=ex.toString();android.util.Log.e("Paranoid","journal",ex);}
  if(running)worker.postDelayed(this::tick,1500);
 }
 private void state(String k,String value,boolean important){
  String old=states.put(k,value);
  if(!value.equals(old))j.record(System.currentTimeMillis(),"state",k,value,important&&old!=null?"Setting changed · "+k:"");
 }
 private void snapshot(){
  for(String k:new String[]{"enabled_accessibility_services","enabled_notification_listeners","default_input_method"})
    try{state(k,Objects.toString(Settings.Secure.getString(getContentResolver(),k),"unavailable"),true);}catch(SecurityException restricted){state(k,"restricted by Android",false);}
  state("usage_access",String.valueOf(usage(this)),true);
  state("listener",String.valueOf(Notices.bound),true);
  state("display","interactive="+getSystemService(PowerManager.class).isInteractive()+" locked="+getSystemService(KeyguardManager.class).isKeyguardLocked()+" mode="+getSystemService(UiModeManager.class).getCurrentModeType(),false);
  state("power","charging="+getSystemService(BatteryManager.class).isCharging()+" powerSave="+getSystemService(PowerManager.class).isPowerSaveMode(),false);
  StringBuilder dev=new StringBuilder();
  for(int i:InputDevice.getDeviceIds()){
   InputDevice d=InputDevice.getDevice(i);
   if(d!=null&&d.isExternal())dev.append(d.getVendorId()).append('/').append(d.getProductId()).append(" sources=").append(d.getSources()).append(' ');
  }
  state("external_input",dev.toString(),true);
  ConnectivityManager cm=getSystemService(ConnectivityManager.class);
  NetworkCapabilities nc=cm.getNetworkCapabilities(cm.getActiveNetwork());
  if(vpn)updateScope(cm);
  state("network",nc==null?"offline":"wifi="+nc.hasTransport(1)+" cell="+nc.hasTransport(0)+" VPN="+nc.hasTransport(4),false);
  JSONObjectBuilder data=new JSONObjectBuilder();
  for(var entry:stats.entrySet())entry.getValue().flush(data,entry.getKey());
  j.add("sensors","device",data.finish());
  j.add("device_bytes","android","sinceBootRx="+TrafficStats.getTotalRxBytes()+" sinceBootTx="+TrafficStats.getTotalTxBytes()+" elapsedMs="+SystemClock.elapsedRealtime());
 }
 static class JSONObjectBuilder{
  StringJoiner entries=new StringJoiner(",","{","}");
  String finish(){return entries.toString();}
 }
 static class Stats{
  int n;double min=Double.MAX_VALUE,max=-Double.MAX_VALUE,sum,sq;long time;float[] last;
  void add(SensorEvent e){
   // Some vendor accelerometers deliver far more than the requested 10 Hz.
   if(time!=0 && e.timestamp-time<80000000L && e.sensor.getReportingMode()==Sensor.REPORTING_MODE_CONTINUOUS)return;
   last=e.values.clone();time=e.timestamp;
   double x=last[0];if(last.length>=3)x=Math.sqrt(x*x+last[1]*last[1]+last[2]*last[2]);
   n++;sum+=x;sq+=x*x;min=Math.min(min,x);max=Math.max(max,x);
  }
  void flush(JSONObjectBuilder b,int id){
   if(last==null)return;
   double mean=n==0?0:sum/n;
   b.entries.add("\""+id+"\":["+n+","+time+","+(n==0?0:min)+","+mean+","+(n==0?0:max)+","+Math.sqrt(Math.max(0,sq/Math.max(1,n)-mean*mean))+","+Arrays.toString(last)+"]");
   n=0;sum=sq=0;min=Double.MAX_VALUE;max=-Double.MAX_VALUE;
  }
 }
 void registerSensors(){
  for(int id:new int[]{1,2,4,5,6,8,9,10,11,15,20}){
   Sensor s=sensors.getDefaultSensor(id);
   boolean on=s!=null&&sensors.registerListener(this,s,100000,1000000,worker);
   if(on)sensorsActive++;
   j.add("sensor_available","device","type="+id+" enabled="+on+(s==null?"":" "+s.getName()));
  }
 }
 public void onSensorChanged(SensorEvent e){sample=SystemClock.elapsedRealtime();stats.computeIfAbsent(e.sensor.getType(),x->new Stats()).add(e);}
 public void onAccuracyChanged(Sensor s,int a){}
 public void onDestroy(){
  main.removeCallbacksAndMessages(null);running=false;bluetooth.stop(this);disconnect();sensors.unregisterListener(this);
  worker.removeCallbacksAndMessages(null);thread.quitSafely();
  j.add("stop",getPackageName(),"session="+session);super.onDestroy();
 }
}
