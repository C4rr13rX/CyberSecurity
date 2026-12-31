package dev.cxos.agents;

import java.io.*;
import java.net.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Semaphore;

// Static musl cannot use Android's network resolver. Pass encrypted TLS through,
// with a per-process capability and a narrow allowlist. Never terminate TLS.
final class Tunnel implements AutoCloseable {
 private final ServerSocket server;
 private final Semaphore slots=new Semaphore(12);
 private final String secret=UUID.randomUUID().toString();
 private final String key="proxy-authorization: Basic "+android.util.Base64.encodeToString(
     ("cxos:"+secret).getBytes(StandardCharsets.US_ASCII),android.util.Base64.NO_WRAP);
 String address(){return "http://cxos:"+secret+"@127.0.0.1:"+server.getLocalPort();}
 Tunnel()throws IOException{
  server=new ServerSocket(0,8,InetAddress.getByName("127.0.0.1"));
  new Thread(()->{
   while(!server.isClosed())try{
    Socket peer=server.accept();
    if(!slots.tryAcquire()){peer.close();continue;}
    new Thread(()->{try{serve(peer);}catch(IOException ignored){}finally{slots.release();}}).start();
   }catch(IOException e){break;}
  },"cxos-dns").start();
 }
 void serve(Socket local)throws IOException{
  try(local;Socket remote=new Socket()){
   local.setSoTimeout(4000);
   InputStream input=local.getInputStream();
   StringBuilder sb=new StringBuilder();
   while(sb.length()<4096){
    int b=input.read();if(b<0)return;
    sb.append((char)b);
    if(b==10&&sb.toString().endsWith("\r\n\r\n"))break;
   }
   String[] lines=sb.toString().split("\r\n");
   if(lines.length<2||!lines[0].matches("CONNECT [a-z0-9.-]+:443 HTTP/1\\.[01]"))return;
   String host=lines[0].split("[ :]")[1];
   if(!Set.of("auth.openai.com","api.openai.com","chatgpt.com","chat.openai.com","api.anthropic.com","console.anthropic.com","claude.ai","platform.claude.com","api.claude.ai").contains(host))return;
   boolean authorized=false;
   for(String line:lines)if(line.regionMatches(true,0,key,0,21)&&line.substring(21).equals(key.substring(21)))authorized=true;
   if(!authorized)return;
   remote.connect(new InetSocketAddress(host,443),12000);
   remote.setSoTimeout(180000);local.setSoTimeout(180000);
   local.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
   new Thread(()->copy(local,remote)).start();copy(remote,local);
  }
 }
 static void copy(Socket src,Socket dst){
  try{
   var in=src.getInputStream();var out=dst.getOutputStream();
   byte[] buf=new byte[16384];int n;
   while((n=in.read(buf))!=-1)out.write(buf,0,n);
   dst.shutdownOutput();
  }catch(IOException ignored){}
 }
 public void close()throws IOException{server.close();}
}
