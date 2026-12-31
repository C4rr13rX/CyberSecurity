package net.paranoid.mobile;
import android.content.*;
import android.database.*;
import android.database.sqlite.*;
import org.json.*;
import java.util.*;

final class Journal extends SQLiteOpenHelper {
 static Journal instance;
 static synchronized Journal get(Context c){
  if(instance==null) instance=new Journal(c.getApplicationContext());
  return instance;
 }
 final SharedPreferences settings;
 Journal(Context c){
  super(c,"timeline.db",null,1);
  settings=c.getSharedPreferences("control",0);
  setWriteAheadLoggingEnabled(true);
 }
 public void onCreate(SQLiteDatabase db){
  db.execSQL("CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, kind TEXT, app TEXT, info TEXT, flag TEXT)");
  db.execSQL("CREATE INDEX byTime ON events(at)");
 }
 public void onUpgrade(SQLiteDatabase db,int a,int b){}
 static final Set<String> nav=Set.of("com.google.android.apps.maps","com.waze","com.lyft.android.driver","com.roadie.drive.android.app","com.google.android.projection.gearhead");
 final ArrayDeque<Long> posts=new ArrayDeque<>(),switches=new ArrayDeque<>();
 volatile String front="";
 private long lastSwitch, lastPost;
 final Map<String,Map<String,Integer>> incoming=new HashMap<>();
 final ArrayDeque<Long> opens=new ArrayDeque<>();
 String prevClass="",prevPkg="";
 long prevAt;
 synchronized void restoreRoutes(){
  if(!incoming.isEmpty())return;
  try(Cursor c=getReadableDatabase().rawQuery("SELECT at,app,info FROM (SELECT at,app,info FROM events WHERE kind='resume' ORDER BY id DESC LIMIT 50000) ORDER BY at",null)){
   while(c.moveToNext())route(c.getLong(0),c.getString(1),c.getString(2).split(" ",2)[0]);
  }
 }
 private String route(long at,String pkg,String target){
  String reason="";
  if(!target.isEmpty() && !prevClass.isEmpty() && !target.equals(prevClass)){
   Map<String,Integer> sources=incoming.computeIfAbsent(pkg+"/"+target,key->new HashMap<>());
   long gap=at-prevAt;
   if(gap>=0 && gap<=30000){
    int same=0,all=0;
    for(var source:sources.entrySet()){
     all+=source.getValue();
     if(source.getKey().startsWith(pkg+"/"))same+=source.getValue();
    }
    if(!pkg.equals(prevPkg)&&same>=6&&same>=all*.9&&!sources.containsKey(prevPkg+"/"+prevClass))
     reason="Unusual entry · "+same+" of "+all+" prior transitions came from inside this app";
    if(sources.size()<256)sources.merge(prevPkg+"/"+prevClass,1,Integer::sum);
    if(gap<300 && gap>0 && !prevPkg.equals(pkg))reason="Fast app change · "+gap+" ms";
   }
   while(!opens.isEmpty()&&at-opens.peekFirst()>3000)opens.removeFirst();
   opens.add(at);
   if(opens.size()==5)reason="5 screen transitions in 3s";
  }
  prevAt=at;prevClass=target;prevPkg=pkg;
  return reason;
 }
 private final ArrayDeque<Long> mapReturns=new ArrayDeque<>();
 private String lastApp="";
 static boolean burst(ArrayDeque<Long> q,long now,int n){
  while(!q.isEmpty() && now-q.peekFirst()>10000)q.removeFirst();
  q.add(now);return q.size()==n;
 }
 void add(String k,String app,String text){record(System.currentTimeMillis(),k,app,text,"");}
 synchronized void record(long at,String k,String app,String info,String flag){
  if(app==null)app="";
  if(k.equals("resume")){
   String previous=prevClass;
   String reason=route(at,app,info);
   if(!reason.isEmpty())flag=reason;
   info+=" | previousClass="+previous;
  }
  if(k.equals("resume")&&!app.equals(front)){
   boolean rapid=burst(switches,at,5);
   if(rapid)flag="5 foreground changes in 10s";
   else if(flag.isEmpty()&&nav.contains(front)&&!nav.contains(app))flag="Left navigation or driver app";
   if((app.equals("com.google.android.apps.maps")||app.equals("com.waze"))&&!front.isEmpty()){
    while(!mapReturns.isEmpty()&&at-mapReturns.peekFirst()>30000)mapReturns.removeFirst();
    mapReturns.add(at);
    if(mapReturns.size()>=2)flag="Repeated map returns · "+mapReturns.size()+" in 30s";
   }
   info+=" | previous="+front;
   front=app;lastSwitch=at;
  }
  if(k.equals("posted")){
    if(burst(posts,at,8))flag="8 notification posts or updates in 10s";
    lastPost=at;lastApp=app;
  }
  if(k.equals("open")||k.equals("resume")){
    info+=" | latestResume="+front+"@"+lastSwitch;
    if(at>=lastPost&&at-lastPost<10000)info+=" | nearPost="+lastApp+"@"+lastPost;
  }
  SQLiteDatabase db=getWritableDatabase();
  db.execSQL("INSERT INTO events(at,kind,app,info,flag) VALUES(?,?,?,?,?)",new Object[]{at,k,app,info,flag});
 }
 Cursor rows(long after,int limit,boolean alerts){
  String filter=alerts?" AND flag<>''":"";
  return getReadableDatabase().rawQuery("SELECT * FROM events WHERE id>?"+filter+" ORDER BY id "+(after<0?"DESC":"ASC")+" LIMIT "+limit,new String[]{Long.toString(after)});
 }
 static String json(Cursor row) throws JSONException{
  JSONObject o=new JSONObject();
  for(int i=0;i<6;i++)o.put(row.getColumnName(i),i<2?(Object)row.getLong(i):row.getString(i));
  return o.toString();
 }
}
