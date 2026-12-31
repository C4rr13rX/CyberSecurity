package net.paranoid.mobile;
import android.bluetooth.*;
import android.content.*;
import android.os.Build;
import java.util.*;

// Passive link and profile metadata only. No scanning, pairing, or connections.
final class BluetoothLog extends BroadcastReceiver {
 static volatile boolean listening;
 static boolean permitted(Context c){return Build.VERSION.SDK_INT<31||c.checkSelfPermission("android.permission.BLUETOOTH_CONNECT")==0;}
 final Map<String,Long> recent=new HashMap<>();
 void start(Context c){
  if(listening||!permitted(c))return;
  IntentFilter f=new IntentFilter();
  for(String action:List.of(BluetoothAdapter.ACTION_STATE_CHANGED,BluetoothDevice.ACTION_ACL_CONNECTED,
    BluetoothDevice.ACTION_ACL_DISCONNECTED,BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED,
    BluetoothDevice.ACTION_BOND_STATE_CHANGED,BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED,
    BluetoothA2dp.ACTION_CONNECTION_STATE_CHANGED))f.addAction(action);
  try{
   if(Build.VERSION.SDK_INT>=33)c.registerReceiver(this,f,Context.RECEIVER_EXPORTED);
   else c.registerReceiver(this,f);
   listening=true;
  }catch(SecurityException ignored){}
 }
 void stop(Context c){if(listening)c.unregisterReceiver(this);listening=false;}
 @Override public void onReceive(Context c,Intent i){
  if(!Monitor.running||!permitted(c))return;
  try{
   BluetoothDevice dev=i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
   String name=dev==null?"adapter":Objects.toString(dev.getName(),"unnamed").replaceAll("\\p{C}"," ").trim();
   if(name.length()>60)name=name.substring(0,60);
   String addr=dev==null?"":dev.getAddress();
   String peer=name+(addr.length()>5?" · "+addr.substring(addr.length()-5):"");
   String action=i.getAction(),flag="",info=action;
   long t=System.currentTimeMillis();
   if(action.equals(BluetoothDevice.ACTION_ACL_CONNECTED)){
    Long last=recent.put(addr,t);
    if(last!=null&&t>last&&t-last<60000)flag="Bluetooth reconnected within 60s";
   }else if(action.equals(BluetoothDevice.ACTION_BOND_STATE_CHANGED)){
    info+=" state="+i.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE,-1);flag="Bluetooth pairing state changed";
   }else if(action.equals(BluetoothAdapter.ACTION_STATE_CHANGED))info+=" state="+i.getIntExtra(BluetoothAdapter.EXTRA_STATE,-1);
   else if(!action.equals(BluetoothDevice.ACTION_ACL_DISCONNECTED)){
    boolean adapter=action.equals(BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED);
    int from=i.getIntExtra(adapter?BluetoothAdapter.EXTRA_PREVIOUS_CONNECTION_STATE:BluetoothProfile.EXTRA_PREVIOUS_STATE,-1);
    int to=i.getIntExtra(adapter?BluetoothAdapter.EXTRA_CONNECTION_STATE:BluetoothProfile.EXTRA_STATE,-1);
    info+=" state="+from+"->"+to;
    if(from==BluetoothProfile.STATE_CONNECTING&&to==BluetoothProfile.STATE_DISCONNECTED)flag="Bluetooth connection did not complete";
   }
   Journal.get(c).record(t,"bluetooth",peer,info,flag);
  }catch(RuntimeException ignored){}
 }
}
