package net.paranoid.mobile;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.net.Uri;
import android.os.*;
import java.io.*;
import java.util.*;

final class Cx {
 static final Map<String,String> packages=Map.of("Codex","dev.cxos.agents.codex","Claude","dev.cxos.agents.claude","agy","dev.cxos.agents.agy","Copilot","dev.cxos.agents.copilot");
 static volatile String state="Checking local provider";
 static volatile boolean ready;
 static volatile boolean available;
 static String selected(Context c){return c.getSharedPreferences("cxos",0).getString("agent","Codex");}
 static String verified(Context c,String name){
  String pkg=packages.get(name);
  PackageManager pm=c.getPackageManager();
  ProviderInfo info=pm.resolveContentProvider(pkg,0);
  if(info==null||!pkg.equals(info.packageName)||pm.checkSignatures(c.getPackageName(),pkg)!=PackageManager.SIGNATURE_MATCH)return null;
  return pkg;
 }
 static Bundle call(Context c,String name,String op,String id,Bundle params){
  String pkg=verified(c,name);
  if(pkg==null)throw new IllegalStateException("Install a signed CxOS "+name+" provider on this phone.");
  Bundle reply=c.getContentResolver().call(Uri.parse("content://"+pkg),op,id,params);
  if(reply==null||!id.equals(reply.getString("id")))throw new IllegalStateException("Invalid CxOS response");
  return reply;
 }
 static synchronized void probe(Context c){
  String name=selected(c);
  try{
   Bundle b=call(c,name,"status",UUID.randomUUID().toString(),new Bundle());
   String text=b.getString("output","");
   if(text.equals("Agent busy"))return;
   available=b.getBoolean("ok");ready=available&&b.getBoolean("signed");state=text;
  }catch(Exception e){ready=available=false;state=name+" · "+(verified(c,name)==null?"signed provider missing":"provider unavailable");}
 }
 // Copy to a private staging area, verify package and signing identity before
 // submitting those exact bytes to Android. Only PackageInstaller can install.
 static void install(Activity c,Uri uri,String name)throws Exception{
  File file=File.createTempFile("agent",".apk",c.getCacheDir());
  try{
   try(InputStream in=c.getContentResolver().openInputStream(uri);OutputStream out=new FileOutputStream(file)){
    byte[] buf=new byte[65536];int n;
    while((n=in.read(buf))!=-1){
     if(file.length()+n>450L*1024*1024||file.getUsableSpace()<550000000L)throw new IOException("Check storage or APK size");
     out.write(buf,0,n);
    }
   }
   PackageManager pm=c.getPackageManager();
   PackageInfo info=pm.getPackageArchiveInfo(file.getPath(),PackageManager.GET_SIGNING_CERTIFICATES);
   String pkg=packages.get(name);
   if(info==null||!pkg.equals(info.packageName)||info.signingInfo==null||
      !Arrays.equals(info.signingInfo.getApkContentsSigners(),pm.getPackageInfo(c.getPackageName(),PackageManager.GET_SIGNING_CERTIFICATES).signingInfo.getApkContentsSigners()))
    throw new SecurityException("Wrong agent or signing key");
   String authority=c.getPackageName()+".installer";
   String token=UUID.randomUUID().toString();
   Installer.staged=file;Installer.token=token;
   Uri content=Uri.parse("content://"+authority+"/"+token+".apk");
   c.runOnUiThread(()->{
    try{c.startActivityForResult(new Intent(Intent.ACTION_VIEW).setDataAndType(content,"application/vnd.android.package-archive")
     .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),52);}
    catch(Exception e){android.widget.Toast.makeText(c,"Android installer unavailable",1).show();Installer.clear();}
   });
  }catch(Exception e){file.delete();throw e;}
 }
}
