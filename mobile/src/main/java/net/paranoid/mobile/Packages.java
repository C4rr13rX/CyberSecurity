package net.paranoid.mobile;
import android.app.*;
import android.webkit.*;
import android.net.Uri;
import android.text.TextUtils;
import java.io.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

// CxOS offline package view. No JavaScript interface, file URLs, or network.
final class Packages {
 static void show(Agents c){
  if(!c.id.isEmpty()){android.widget.Toast.makeText(c,"Wait for the current request",0).show();return;}
  try(var input=new BufferedReader(new InputStreamReader(c.getAssets().open("agents.html"),StandardCharsets.UTF_8))){
   String template=input.lines().collect(java.util.stream.Collectors.joining("\n"));
   StringBuilder cards=new StringBuilder();
   for(String who:c.names){
    String pkg=Cx.verified(c,who);
    String version=pkg==null?"No signed provider":"v"+c.getPackageManager().getPackageInfo(pkg,0).versionName;
    cards.append("<article><strong>"+who+"<small>"+TextUtils.htmlEncode(version)+"</small></strong>")
     .append("<a href='cxos://package/"+who+"'>"+(pkg==null?"Install":"Update")+"</a></article>");
   }
   WebView web=new WebView(c);
   web.getSettings().setJavaScriptEnabled(false);web.getSettings().setAllowContentAccess(false);
   web.getSettings().setAllowFileAccess(false);web.getSettings().setBlockNetworkLoads(true);
   var dialog=new AlertDialog.Builder(c).setView(web).setNegativeButton("Close",null).create();
   web.setWebViewClient(new WebViewClient(){
    public boolean shouldOverrideUrlLoading(WebView w,WebResourceRequest request){
     Uri uri=request.getUrl();String who=uri.getLastPathSegment();
     if(request.isForMainFrame()&&request.hasGesture()&&who!=null&&Cx.packages.containsKey(who)&&uri.toString().equals("cxos://package/"+who)){
      dialog.dismiss();c.agent.setSelection(Arrays.asList(c.names).indexOf(who));c.install(who);
     }
     return true;
    }
   });
   web.loadDataWithBaseURL("https://cxos.invalid/",template.replace("<!--packages-->",cards),"text/html","utf-8",null);
   dialog.setOnDismissListener(d->c.handler.post(web::destroy));dialog.show();
  }catch(Exception e){c.install(c.name());}
 }
}
