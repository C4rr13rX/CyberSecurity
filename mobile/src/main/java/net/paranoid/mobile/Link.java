package net.paranoid.mobile;
import android.content.*;
import android.database.*;
import android.net.Uri;
import android.os.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

// USB diagnostics for the explicitly authorized ADB shell. No network listener.
public class Link extends ContentProvider {
 public boolean onCreate(){return true;}
 public ParcelFileDescriptor openFile(Uri uri,String mode) throws FileNotFoundException {
  Journal j=Journal.get(getContext());
  if(Binder.getCallingUid()!=2000 || !j.settings.getBoolean("usb",false))
   throw new SecurityException("USB export is off");
  if(!"r".equals(mode))throw new FileNotFoundException();
  long after=Long.parseLong(uri.getLastPathSegment());
  if(after<0)throw new FileNotFoundException();
  return openPipeHelper(uri,"application/x-ndjson",null,after,(fd,u,type,opts,a)->{
   try(Cursor rows=j.rows(a,2000,false);OutputStream os=new BufferedOutputStream(new ParcelFileDescriptor.AutoCloseOutputStream(fd))){
    while(rows.moveToNext())os.write((Journal.json(rows)+"\n").getBytes(StandardCharsets.UTF_8));
   } catch(Exception ignored){}
  });
 }
 public Cursor query(Uri u,String[] p,String s,String[] a,String o){return null;}
 public String getType(Uri u){return "application/x-ndjson";}
 public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
 public int delete(Uri u,String s,String[] a){throw new UnsupportedOperationException();}
 public int update(Uri u,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
}
