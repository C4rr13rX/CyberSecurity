package net.paranoid.mobile;
import android.app.*;
import android.content.*;
public final class Startup extends BroadcastReceiver {
 public void onReceive(Context c,Intent event){
  if(!Intent.ACTION_BOOT_COMPLETED.equals(event.getAction())&&!Intent.ACTION_MY_PACKAGE_REPLACED.equals(event.getAction()))return;
  restore(c,event.getAction());
 }
 static void restore(Context c,String source){
  if(Monitor.running)return;
  SharedPreferences prefs=c.getSharedPreferences("control",0);
  if(!prefs.getBoolean("active",false)||!prefs.getBoolean("boot",true))return;
  prefs.edit().putString("trigger",source).apply();
  try{c.startForegroundService(new Intent(c,Monitor.class).setAction("restore"));}
  catch(RuntimeException e){
   prefs.edit().putString("startup","Android blocked restart · tap Start monitoring").apply();
   NotificationManager nm=c.getSystemService(NotificationManager.class);
   nm.createNotificationChannel(new NotificationChannel("observe","Monitoring",NotificationManager.IMPORTANCE_LOW));
   nm.notify(11,new Notification.Builder(c,"observe").setSmallIcon(R.drawable.shield)
    .setContentTitle("Paranoid needs attention").setContentText("Open to restart monitoring")
    .setContentIntent(PendingIntent.getActivity(c,0,new Intent(c,Home.class),PendingIntent.FLAG_IMMUTABLE)).setAutoCancel(true).build());
  }
 }
}
