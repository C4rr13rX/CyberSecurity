package net.paranoid.mobile;
import android.app.*;
import android.content.*;
import android.database.*;
import android.graphics.*;
import android.net.*;
import android.os.*;
import android.provider.Settings;
import android.view.*;
import android.widget.*;
import java.util.*;
import java.text.SimpleDateFormat;

public class Home extends Activity {
 Journal j;
 TextView state,feed,readiness;
 LinearLayout pane;
 Button record,wire;
 Switch usb;
 Handler h=new Handler(Looper.getMainLooper());
 boolean flags=true;
 final int teal=0xff58e6ca, muted=0xffa4b8ce;
 int dp(int v){return (int)(v*getResources().getDisplayMetrics().density);}
 TextView line(String s,int size,int color){
  TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);
  t.setPadding(0,dp(6),0,dp(6));pane.addView(t);return t;
 }
 Button button(String text,View.OnClickListener action){
  Button b=new Button(this);b.setAllCaps(false);b.setText(text);b.setTextColor(teal);
  b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff193344));
  b.setOnClickListener(action);pane.addView(b);return b;
 }
 void run(String action){startForegroundService(new Intent(this,Monitor.class).setAction(action));}
 protected void onCreate(Bundle b){
  super.onCreate(b);j=Journal.get(this);
  ScrollView scroll=new ScrollView(this);scroll.setBackgroundColor(0xff091622);
  pane=new LinearLayout(this);pane.setOrientation(LinearLayout.VERTICAL);
  scroll.addView(pane);setContentView(scroll);
  scroll.setOnApplyWindowInsetsListener((v,i)->{pane.setPadding(dp(22),i.getSystemWindowInsetTop()+dp(18),dp(22),i.getSystemWindowInsetBottom()+dp(24));return i;});
  line("PARANOID    /    MOBILE",13,teal).setLetterSpacing(.16f);
  line("Device timeline",29,Color.WHITE).setTypeface(Typeface.DEFAULT_BOLD);
  state=line("",15,muted);
  record=button("Start monitoring",v->{if(Monitor.running)run("stop");else run("start");});
  wire=button("Enable local VPN",v->{
   if(Monitor.vpn){Monitor.error="";run("disconnect");return;}
   ConnectivityManager cm=getSystemService(ConnectivityManager.class);
   NetworkCapabilities c=cm.getNetworkCapabilities(cm.getActiveNetwork());
   if(c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){Toast.makeText(this,"Disconnect the current VPN first.",Toast.LENGTH_LONG).show();return;}
   Intent consent=VpnService.prepare(this);
   if(consent!=null)startActivityForResult(consent,12);else run("vpn");
  });
  button("Agent workspace",v->startActivity(new Intent(this,Agents.class)));
  Switch boot=new Switch(this);boot.setText("Resume after restart or update");boot.setTextColor(Color.WHITE);boot.setMinHeight(dp(48));
  boot.setChecked(j.settings.getBoolean("boot",true));pane.addView(boot);
  boot.setOnCheckedChangeListener((v,on)->j.settings.edit().putBoolean("boot",on).apply());
  line("Startup checks",21,Color.WHITE);
  readiness=line("",14,muted);
  line("Local VPN forwards TCP and UDP directly. It uses Android’s only VPN slot. Events include apps, IPs, ports, byte counts, notification metadata and sensor summaries. No message text or payloads. Link-local and multicast coverage varies.",13,muted);
  button("Bluetooth connection access",v->{
   if(!BluetoothLog.permitted(this))requestPermissions(new String[]{"android.permission.BLUETOOTH_CONNECT"},16);
   else toast("Bluetooth access enabled · passive events only");
  });
  button("Usage access",v->startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS,Uri.parse("package:"+getPackageName()))));
  button("Notification access",v->startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)));
  usb=new Switch(this);usb.setText("USB export to authorized ADB shell");usb.setTextColor(Color.WHITE);usb.setMinHeight(dp(52));
  usb.setChecked(j.settings.getBoolean("usb",false));pane.addView(usb);
  usb.setOnCheckedChangeListener((v,on)->j.settings.edit().putBoolean("usb",on).apply());
  button("Mark an incident now",v->j.record(System.currentTimeMillis(),"marker","operator","Manual timestamp","Marked for review"));
  button("Export timeline · JSONL",v->startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE,"Paranoid-"+System.currentTimeMillis()+".jsonl"),13));
  line("Review signals",22,Color.WHITE);
  line("Timing is context only. A signal does not establish cause. Review when safely parked.",13,muted);
  button("Switch recent events / review signals",v->{flags=!flags;refresh();});
  feed=line("",14,Color.WHITE);feed.setTextIsSelectable(true);
  if(Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=0)requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},15);
 }
 protected void onActivityResult(int request,int result,Intent data){
  super.onActivityResult(request,result,data);
  if(result!=RESULT_OK)return;
  if(request==12)run("vpn");
  if(request==13)new Thread(()->{
   try(var os=new java.io.BufferedOutputStream(getContentResolver().openOutputStream(data.getData(),"wt"))){
    long after=0;
    while(true){
     try(Cursor c=j.rows(after,2000,false)){
      if(c.getCount()==0)break;
      while(c.moveToNext()){after=c.getLong(0);os.write((Journal.json(c)+"\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));}
     }
    }
    toast("Timeline saved");
   }catch(Exception e){toast(e.toString());}
  }).start();
 }
 void toast(String text){h.post(()->Toast.makeText(this,text,Toast.LENGTH_LONG).show());}
 protected void onResume(){super.onResume();Startup.restore(this,"app opened");refresh();}
 protected void onPause(){h.removeCallbacksAndMessages(null);super.onPause();}
 void refresh(){
  h.removeCallbacksAndMessages(null);
  state.setText((Monitor.running?"Recording":"Stopped")+"   ·   VPN "+(Monitor.vpn?"on":"off")+"\nUsage "+(Monitor.usage(this)?"on":"off")+"   ·   Notifications "+(Notices.bound?"on":"off")+(Monitor.error.isEmpty()?"":"\n"+Monitor.error));
  readiness.setText((Monitor.running?Monitor.health(this):"Monitoring stopped")+"\nBluetooth · "+(BluetoothLog.listening?"listening":"off")+"\nCxOS · "+Cx.state+"\nLast startup · "+j.settings.getString("startup","Waiting for first start"));
  record.setText(Monitor.running?"Stop monitoring":"Start monitoring");
  wire.setText(Monitor.vpn?"Disable local VPN":"Enable local VPN");
  StringBuilder s=new StringBuilder();
  SimpleDateFormat fmt=new SimpleDateFormat("MMM d  HH:mm:ss",Locale.US);
  try(Cursor c=j.rows(-1,25,flags)){
   while(c.moveToNext()){
    String info=c.getString(4);
    s.append(fmt.format(new Date(c.getLong(1)))).append("   ·   ").append(c.getString(2)).append('\n').append(c.getString(3)).append('\n');
    if(!c.getString(5).isEmpty())s.append(c.getString(5)).append('\n');
    s.append(info.substring(0,Math.min(180,info.length()))).append("\n\n");
   }
  }
  feed.setText(s.length()==0?"No matching events yet":s.toString());
  h.postDelayed(this::refresh,4000);
 }
}
