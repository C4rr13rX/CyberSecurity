package net.paranoid.mobile;
import android.app.Notification;
import android.service.notification.*;
public class Notices extends NotificationListenerService {
 static volatile boolean bound;
 public void onListenerConnected(){bound=true;Startup.restore(this,"notification listener restored");}
 public void onListenerDisconnected(){bound=false;}
 public void onNotificationPosted(StatusBarNotification n){note(n,-1);}
 public void onNotificationRemoved(StatusBarNotification n,RankingMap r,int reason){note(n,reason);}
 void note(StatusBarNotification n,int reason){
  if(!Monitor.running||n.getPackageName().equals(getPackageName()))return;
  Notification a=n.getNotification();
  String info="uid="+n.getUid()+" id="+n.getId()+" postedAt="+n.getPostTime()+" category="+a.category+" reason="+reason;
  if(a.contentIntent!=null)info+=" intentCreator="+a.contentIntent.getCreatorPackage();
  if(a.fullScreenIntent!=null)info+=" fullScreenCreator="+a.fullScreenIntent.getCreatorPackage();
  Journal.get(this).record(System.currentTimeMillis(),reason<0?"posted":reason==REASON_CLICK?"click":"removed",n.getPackageName(),info,
   reason<0&&a.fullScreenIntent!=null?"Full-screen intent present":"");
 }
}
