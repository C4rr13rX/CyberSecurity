"""Read-only shell evidence and chronological route analysis. No intent contents."""
import subprocess,re,time,json,collections,statistics,math,datetime,html,hashlib,os
from pathlib import Path
def stamp(t):return datetime.datetime.fromtimestamp(t/1000).strftime('%b %d %H:%M:%S.%f')[:-3]
def schema(db):
 db.executescript('''
 create table if not exists wm(at integer,component text,primary key(at,component));
 create table if not exists bt_links(at integer,peer text,direction text,ended integer,service text,primary key(at,peer));
 create table if not exists procs(at integer,event text,pid integer,uid integer,name text,why text,component text,primary key(at,event,pid));
 create table if not exists ps(at integer,pid integer,ppid integer,uid integer,name text,parent text,primary key(at,pid));
 create table if not exists review(at integer,kind text,subject text,detail text,primary key(at,kind,subject));
 create table if not exists capabilities(at integer,kind text,info text,primary key(at,kind));
 create table if not exists signal(t integer primary key,profile text);
 create table if not exists evidence(first integer primary key,last integer,sha256 text);
 create index if not exists byKind on events(kind,at);
 ''')
def process_lines(raw):
 for line in raw.splitlines():
  m=re.search(r'^\s*(\d+\.\d+).*?\b(am_proc_start|am_proc_died): \[([^\]]+)\]',line)
  if not m:continue
  f=m[3].split(',')
  if len(f)<3 or not f[1].isdigit():continue
  started=m[2]=='am_proc_start'
  if started and (len(f)<5 or not f[2].isdigit()):continue
  name=f[3 if started else 2]
  if not re.fullmatch(r'[\w.$:-]+',name):continue
  component=re.search(r'([\w.$]+/[\w.$]+)',f[5]) if started and len(f)>5 else None
  yield (int(float(m[1])*1000),m[2],int(f[1]),int(f[2]) if started else None,name,f[4][:64] if started else '',component[1] if component else '')
def bluetooth_links(raw,zone):
 # Optional Samsung stack history. Never retain device keys, addresses or dump text.
 dt=r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}'
 acl=re.compile(r'shim::acl peer:([0-9a-fx:]+) .*?is_locally_initiated:(true|false) creation_time:('+dt+r') teardown_time:('+dt+r')',re.I)
 profiles=collections.defaultdict(list)
 for t,addr,svc in re.findall(r'(\d\d:\d\d:\d\d\.\d{3})\s+([0-9a-fx:]+)\s+STATE_CONNECTED\s+ROLE_CONNECTION\s+\d+\s+RFCOMM\s+([\w.-]{1,50})',raw,re.I):
  profiles[addr.lower()].append((t,svc))
 for addr,local,start,end in acl.findall(raw):
  a,b=(datetime.datetime.fromisoformat(s).replace(tzinfo=zone) for s in (start,end))
  if b<a:continue
  # Time-only RFCOMM records are ambiguous across dates. Keep as possible matches.
  svc=sorted({v for t,v in profiles[addr.lower()] if start[11:]<=t<=end[11:] and a.date()==b.date()})
  yield round(a.timestamp()*1000),addr[-5:].upper(),'phone' if local=='true' else 'peer',round(b.timestamp()*1000),','.join(svc)
def capture(db,adb):
 schema(db)
 now=int(float(adb('shell','date','+%s'))*1000)
 if now-getattr(capture,'bt_at',0)>90000:
  capture.bt_at=now
  try:
   zone=datetime.datetime.strptime(adb('shell','date','+%z'),'%z').tzinfo
   rows=list(bluetooth_links(adb('shell','dumpsys','bluetooth_manager'),zone))
   with db:db.executemany('insert or ignore into bt_links values(?,?,?,?,?)',rows)
  except (OSError,ValueError,subprocess.SubprocessError):pass
 raw=adb('shell','logcat','-b','events','-d','-v','epoch','-s','am_proc_start','am_proc_died','wm_set_resumed_activity')
 prev=db.execute('select coalesce(max(at),0) from procs').fetchone()[0]
 with db:
  for ts,component in re.findall(r'(?m)^\s*(\d+\.\d+).*?\bwm_set_resumed_activity: \[\d+,([\w.$]+/[\w.$]+),',raw):
   db.execute("insert or ignore into wm values(?,?)",(round(float(ts)*1000),component))
  for entry in process_lines(raw):
   cur=db.execute('insert or ignore into procs values(?,?,?,?,?,?,?)',entry)
   t,ev,pid,uid,name,why,component=entry
   if cur.rowcount and ev=='am_proc_start' and ':' in name:
    main=name.split(':')[0]
    known=db.execute("select count(*) from events where kind='resume' and app=? and at between ? and ?",(main,t-60000,t)).fetchone()[0]
    if not known:flag(db,t,'Secondary process',name,f'No recorded foreground resume in 60s · uid {uid} · Android reason {why} · {component}. Services and providers may start independently.')
 last=db.execute('select coalesce(max(at),0) from ps').fetchone()[0]
 if now-last>=60000:
  lines=adb('shell','ps','-A','-o','PID,PPID,UID,NAME').splitlines()
  ps={int(p[0]):(int(p[1]),int(p[2]),p[3]) for l in lines if len(p:=l.split())==4 and all(v.isdigit() for v in p[:3])}
  with db:
   for pid,(parent,uid,name) in ps.items():
    if uid<10000 or '.' not in name:continue
    p=ps.get(parent,(0,0,'unknown'))[2]
    old=db.execute('select ppid,uid,name from ps where pid=? order by at desc limit 1',(pid,)).fetchone()
    if not old or tuple(old)!=(parent,uid,name):db.execute('insert or ignore into ps values(?,?,?,?,?,?)',(now,pid,parent,uid,name,p))
   db.execute("insert or ignore into ps values(?,0,0,0,'snapshot','')",(now,))
 last=db.execute("select coalesce(max(at),0) from capabilities where kind='check'").fetchone()[0]
 if now-last>=300000:
  for op in ('SYSTEM_ALERT_WINDOW','USE_FULL_SCREEN_INTENT','PROJECT_MEDIA','REQUEST_INSTALL_PACKAGES','ACTIVATE_VPN'):
   result=adb('shell','cmd','appops','query-op',op,'allow')
   value=' '.join(sorted(result.splitlines()))
   prior=db.execute('select info from capabilities where kind=? order by at desc limit 1',(op,)).fetchone()
   if not prior or value!=prior[0]:
    with db:
     db.execute('insert or ignore into capabilities values(?,?,?)',(now,op,value))
     if prior:flag(db,now,'Access list changed',op,'Previously '+prior[0]+' · now '+value)
  with db:db.execute("insert or ignore into capabilities values(?,'check','')",(now,))
def flag(db,t,kind,subject,detail):
 db.execute('insert or ignore into review values(?,?,?,?)',(t,kind,subject,detail))
MAPS={'com.google.android.apps.maps','com.waze'}
def navigation(db):
 # Each episode starts when a different package resumes after a map.
 # Stop the search at 30s. A missing resume is not evidence of a blocked return.
 rows=list(db.execute("select at,app,id from events where kind='resume' order by at,id"))
 for i,(t,p,ident) in enumerate(rows):
  if not i or p in MAPS or rows[i-1][1] not in MAPS:continue
  if t-rows[i-1][0]>120000:continue
  path=[(t,p)]
  for k in range(i+1,len(rows)):
   when,app,_=rows[k]
   if when-t>30000:break
   if path[-1][1]!=app:path.append((when,app))
  returns=sum(app in MAPS for _,app in path)
  yield t,p,returns,' / '.join(f'+{at-t}ms {app}' for at,app in path[:20])
def routes(db):
 # Use earlier observed screen transitions, never the claim that the previous screen launched the next.
 hist=collections.defaultdict(collections.Counter)
 recent=collections.deque()
 prior=None
 for r in db.execute("select at,app,info from events where kind='resume' order by at,id"):
  t,p,desc=r;cls=desc.split(' |')[0]
  if prior and cls and (p,cls)!=prior[1:]:
   ms=t-prior[0]
   if 0<ms<300 and p!=prior[1]:flag(db,t,'Fast switch',p,prior[1]+f' → {cls} in {ms} ms')
   recent.append((t,p,cls))
   while recent and t-recent[0][0]>3000:recent.popleft()
   if len(recent)==5:flag(db,t,'Screen burst',p,' → '.join(x[2] for x in recent))
   if ms<30000:
    h=hist[p,cls];total=sum(h.values());internal=sum(v for (pkg,_),v in h.items() if pkg==p)
    key=prior[1:]
    if total>=6 and internal>=.9*total and prior[1]!=p and not h[key]:
     flag(db,t,'Unusual entry',p,cls+f' followed {prior[2]}. {internal}/{total} earlier entries followed this app’s own screens.')
    h[key]+=1
  prior=(t,p,cls)
 # A caller comes only from an Android START record, never from the usage sequence.
 callers=collections.defaultdict(collections.Counter)
 for t,cmp,uid,caller,policy in db.execute('select * from launches order by at'):
  h=callers[cmp];key=(uid,caller)
  if sum(h.values())>=5 and key not in h:
   flag(db,t,'New caller',cmp,f'uid {uid} {caller} · {policy} · {sum(h.values())} previous requests')
  h[key]+=1
def baseline(db):
 # Robust device baseline. Only compare minutes with live observations, and score before updating.
 start=db.execute("select min(at) from events where kind='sensors'").fetchone()[0]
 if not start:return
 last=db.execute('select max(t) from signal').fetchone()[0] or (start//60000)*60000
 end=db.execute('select max(at) from events').fetchone()[0]//60000*60000
 history=collections.defaultdict(list)
 for row in db.execute('select profile from signal order by t desc limit 1440'):
  for k,v in json.loads(row[0]).items():history[k].append(v)
 for t in range(last+60000,end,60000):
  samples=collections.defaultdict(list)
  counts=collections.Counter()
  for kind,app,info in db.execute('select kind,app,info from events where at>=? and at<?',(t,t+60000)):
   counts[kind]+=1
   if kind=='sensors':
    for sid,v in json.loads(info).items():
     if v[0]>0:samples[sid].append(v[5] if sid in ('1','2','4','9','10','11','15') else v[3])
  if counts['sensors']<6:continue
  vals={k:counts[k] for k in ['open','failed','posted','resume']}
  vals.update({'sensor '+k:statistics.median(v) for k,v in samples.items()})
  for k,x in vals.items():
   h=history[k]
   if len(h)>=30:
    med=statistics.median(h);mad=statistics.median(abs(a-med) for a in h)
    floor={'open':30,'failed':10,'posted':10,'resume':6,'sensor 1':1,'sensor 2':10,'sensor 4':.5,'sensor 5':100,'sensor 6':4,'sensor 8':3,'sensor 9':1,'sensor 10':1,'sensor 11':.1,'sensor 15':.1}.get(k,1)
    if abs(x-med)>max(8.9*mad,floor):
     flag(db,t,'Baseline deviation',k,f'{x:.3g} · prior median {med:.3g}, MAD {mad:.3g} across {len(h)} sampled minutes')
   h.append(x)
  db.execute('insert or ignore into signal values(?,?)',(t,json.dumps(vals)))
def preserve(db,folder):
 last,digest=db.execute("select coalesce(max(last),0),coalesce(sha256,'') from evidence").fetchone()
 while True:
  rows=list(db.execute("select * from events where id>? order by id limit 2000",(last,)))
  if not rows:break
  first,last=rows[0][0],rows[-1][0]
  payload=b''.join((json.dumps(dict(r),ensure_ascii=False,separators=(',',':'))+'\n').encode() for r in rows)
  digest=hashlib.sha256(digest.encode()+payload).hexdigest()
  archive=folder/'archive';archive.mkdir(exist_ok=True)
  name=archive/f'{first:012d}-{last:012d}-{digest}.jsonl'
  if not name.exists():
   with name.open('xb') as out:out.write(payload)
  if name.read_bytes()!=payload:raise ValueError('Archive verification failed')
  with db:db.execute('insert into evidence values(?,?,?)',(first,last,digest))
def report(db,path):
 schema(db)
 with db:
  routes(db);baseline(db)
  db.execute('create temp table if not exists map_history(at integer, subject text, returns integer, detail text)')
  db.execute('delete from map_history')
  for t,p,n,detail in navigation(db):
   db.execute('insert into map_history values(?,?,?,?)',(t,p,n,detail))
   if n>=2:flag(db,t,'Repeated map returns',p,detail)
 esc=html.escape
 def tbl(head,query):
  return '<table><thead><tr>'+''.join('<th>'+v+'</th>' for v in head.split('|'))+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+esc(str(v))+'</td>' for v in row)+'</tr>' for row in db.execute(query))+'</tbody></table>'
 db.create_function('stamp',1,stamp)
 n,when=db.execute('select count(*),max(at) from events').fetchone()
 if not n:return
 views=[('Review timeline','Device time|Signal|Subject|Evidence',"""select stamp(at),kind,subject,detail from (select * from review union all select at,'Phone',app,flag||' · '||info from events where flag!='' union all select t,'Activity','1 min',note from scores where note like 'High activity%') order by at desc limit 250"""),
 ('Map transitions','Time|Next package|30s returns|Subsequent resumes',"select stamp(at),subject,returns,detail from map_history order by at desc limit 100"),
 ('Android resumed activities','Time|Component',"select stamp(at),component from wm order by at desc limit 120"),
 ('Bluetooth events','Time|Device label|Event|Review',"select stamp(at),app,info,flag from events where kind='bluetooth' order by at desc limit 150"),
 ('Bluetooth link history · Android','Start|Peer suffix|Initiator|End|Possible service by clock time',"select stamp(at),peer,direction,stamp(ended),service from bt_links order by at desc limit 150"),
 ('Launch requests','Time|UID|Caller recorded by Android|Target|Background launch policy',"select stamp(at),uid,caller,component,policy from launches order by at desc limit 180"),
 ('Process starts','Time|Process|PID|UID|Reason|Component',"select stamp(at),name,pid,uid,why,component from procs where event='am_proc_start' order by at desc limit 180"),
 ('Notification events','Time|Kind|Source|Metadata',"select stamp(at),kind,app,info from events where kind in ('posted','removed','click','notification') order by at desc limit 120"),
 ('Connections','Time|Kind|Possible owners|Flow',"select stamp(at),kind,app,info from events where kind in ('open','failed','active','close') order by at desc limit 150"),
 ('Sensor and network baselines','Minute|Measurements',"select stamp(t),profile from signal order by t desc limit 45"),
 ('W1z4rDV1510n · experimental','Phase|Minutes|Correct|Always quiet|Rapid minutes|Rapid caught',"select phase,count(*),sum(pred=actual),sum(actual='quiet'),sum(actual='rapid'),sum(actual='rapid' and pred='rapid') from scores where phase!='gap' group by phase"),
 ('Permission history','Time|Access|Allowed by app ops query',"select stamp(at),kind,info from capabilities where kind!='check' order by at desc limit 50")]
 # Attach independent evidence by time and target. Keep distinct from actual causal attribution.
 def nearby(t,subject):
  package=subject.split(':')[0].split('/')[0]
  items=[]
  for row in db.execute('select at,uid,caller,component,policy from launches where at between ? and ? and component like ? order by abs(at-?) limit 2',(t-2500,t+300,package+'/%',t)):
   items.append(f'START {row[0]-t:+}ms · UID {row[1]} {row[2]} · {row[3]} · {row[4]}')
  for row in db.execute("select at,kind,app from events where at between ? and ? and kind in ('click','posted','notification','marker','bluetooth','screen_on','unlocked') order by abs(at-?) limit 3",(t-5000,t+1000,t)):
   items.append(f'{row[1]} {row[0]-t:+}ms · {row[2]}')
  row=db.execute("select count(*),count(distinct app),sum(app=?) from events where kind='open' and at between ? and ?",(package,t-3000,t+3000)).fetchone()
  if row[0]:items.append(f'±3s · {row[0]} flows, {row[2]} exact package matches')
  row=db.execute("select at,info from events where kind='sensors' and at between ? and ? order by abs(at-?) limit 1",(t-3000,t+7000,t)).fetchone()
  if row:
   data=json.loads(row[1])
   fields=[f'{label} {data[i][idx]:.3g}' for i,label,idx in [('1','accel SD',5),('4','gyro SD',5),('5','lux',3),('8','proximity',3)] if i in data and data[i][0]]
   if fields:items.append(f'Sensor window end {row[0]-t:+}ms · '+', '.join(fields))
  for r in db.execute("select at,peer,direction from bt_links where at<=? and ended>=? limit 3",(t+3000,t-5000)):
   items.append(f'Bluetooth {r[1]} {r[2]} initiated {r[0]-t:+}ms')
  return ' / '.join(items) or 'No nearby supporting records'
 db.create_function('nearby',2,nearby)
 views.insert(1,('Correlated evidence','Time|Signal|Target|Independent observations',"select stamp(at),kind,subject,nearby(at,subject) from (select at,kind,subject from review union all select at,flag,app from events where flag!='') order by at desc limit 180"))
 doc="""<!doctype html><html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Paranoid Mobile · Investigation</title><style>body{background:#091621;color:#e2edf6;margin:4%;font:15px/1.55 'Segoe UI',sans-serif}header{color:#53dfca;letter-spacing:.14em}h1{font-size:36px;margin:.3em 0}p{max-width:900px;color:#a5b8c9}summary{cursor:pointer;font-weight:600;font-size:20px;padding:14px 0;color:#6be5d3}details{border-top:1px solid #294155}table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}td,th{padding:10px;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid #223342}th{background:#183144;position:sticky;top:0}td:first-child{white-space:nowrap;color:#abcbdf}tr:hover{background:#152d3c}section{overflow:auto;max-height:460px}input{background:#102837;color:white;padding:12px;width:60%;border:1px solid #336077;margin:15px 0;border-radius:6px}</style><header>PARANOID &nbsp; / &nbsp; MOBILE</header>"""
 doc+=f'<h1>{n:,} journal events</h1><p>Through {stamp(when)} · PC local time · Refresh to load the latest saved report.</p>'
 doc+='<p>These are leads for review. A preceding screen, new caller, motion change or background process does not establish cause. Android Auto may use another display. UID 2000 is Android shell, including setup tests. Some system logs roll over. Blank caller means unavailable.</p><p>The model predicts next-minute activity. Rapid means at least five resumes. Its predictions are experimental. Tables show recent rows. The local database retains the longer history.</p><input placeholder="Filter displayed rows by app, time or reason" oninput="for(const r of document.querySelectorAll(\'tbody tr\'))r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())">'
 controlled=path.parent/'controlled.json'
 if controlled.exists():
  sample=json.loads(controlled.read_text())
  doc+='<p><strong>Controlled validation</strong> · '+stamp(sample['start'])+' to '+stamp(sample['end'])+' · Settings and Paranoid were opened repeatedly via ADB to test the burst detector. Exclude those events from incident attribution.</p>'
 for i,(label,heads,query) in enumerate(views):doc+='<details'+(' open' if i<2 else '')+'><summary>'+label+'</summary><section>'+tbl(heads,query)+'</section></details>'
 tmp=path.with_suffix('.tmp');tmp.write_text(doc+'</html>',encoding='utf8');tmp.replace(path)
