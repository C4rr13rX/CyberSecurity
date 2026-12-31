import forensics, handoff
"""Local-only Paranoid Mobile bridge. Will only pull from a paired USB serial with export enabled."""
from brain import Brain
from pathlib import Path
import collections,datetime,json,os,re,sqlite3,subprocess,time,sys,hashlib,msvcrt,statistics,math,traceback
ROOT=Path(os.environ['LOCALAPPDATA'])/'Paranoid'/'Phone'
ROOT.mkdir(exist_ok=True,parents=True)
def write(file,obj):
 temp=file.with_suffix('.tmp')
 temp.write_text(json.dumps(obj,ensure_ascii=True,indent=2))
 temp.replace(file)
def read(file):
 return json.loads(file.read_text()) if file.exists() else {}
def adb(*args):
 return subprocess.check_output([pair['adb'],'-d',*args],timeout=30,creationflags=subprocess.CREATE_NO_WINDOW,stderr=subprocess.STDOUT).decode(errors='replace').strip()
def clock(t):
 return datetime.datetime.fromtimestamp(t/1000).strftime('%b %d %H:%M:%S')
def collect(db):
 if adb('get-serialno')!=pair['serial']:raise ValueError('Paired USB device is not connected')
 after=db.execute('select coalesce(max(id),0) from events').fetchone()[0]
 for _ in range(30):
  text=adb('exec-out','content','read','--uri','content://net.paranoid.mobile.link/'+str(after))
  if not text:break
  if text[0]!='{':raise ValueError('USB export unavailable or disabled')
  rows=[json.loads(line) for line in text.splitlines()]
  if rows[0]['id']<=after:raise ValueError('Unexpected journal sequence')
  with db:
   db.executemany('insert into events values(:id,:at,:kind,:app,:info,:flag)',rows)
  after=rows[-1]['id']
  if len(rows)<2000:break
 # Keep activity starter UID and component only. Intent URIs and extras are discarded.
 raw=adb('shell','logcat','-b','system','-d','-v','epoch','-s','ActivityTaskManager')
 with db:
  for line in raw.splitlines():
   m=re.search(r'^\s*(\d+\.\d+).*START u\d+ .*?\bcmp=([\w.$/]+).*?from uid (\d+)(?: \(([\w.]+)\))?',line)
   if not m:continue
   caller=m[4] or ''
   if caller.startswith('BAL_'):caller=''
   db.execute('insert or ignore into launches values(?,?,?,?,?)',(int(float(m[1])*1000),m[2],m[3],caller,','.join(re.findall(r'BAL_\w+',line))))
def bucket(v):
 return 'na' if v==None else str(min(20,int(math.log2(1+abs(v)))))
def features(rows):
 apps=[r['app'] for r in rows if r['kind']=='resume']
 posts=[r for r in rows if r['kind'] in ('notification','posted')]
 flows=[r for r in rows if r['kind']=='open']
 data=[json.loads(r['info']) for r in rows if r['kind']=='sensors']
 def measure(t,idx,mult):
  vals=[d[str(t)][idx] for d in data if str(t) in d and d[str(t)][0]]
  return bucket(statistics.median(vals)*mult) if vals else 'na'
 motion=' '.join(measure(i,5,100) for i in (1,2,4,9,10,11,15))
 env=' '.join(measure(i,3,1) for i in (5,6,8))
 who=hashlib.sha256(apps[-1].encode()).hexdigest()[:6] if apps else 'idle'
 state=' '.join(sorted(set(r['kind'] for r in rows if r['kind'] in ('screen_on','screen_off','locked','unlocked','state','click','marker'))))
 return [who+' '+bucket(len(apps)),bucket(len(posts))+' '+bucket(len(set(r['app'] for r in posts))),bucket(len(flows))+' '+bucket(len(set(r['app'] for r in flows))),motion,env,state or 'steady']
def label(rows):
 n=sum(r['kind']=='resume' for r in rows)
 return 'rapid' if n>=5 else 'active' if n else 'quiet'
def score(db,b):
 # Predict the next observed minute before learning it. Preserve last 20% of archive for testing.
 step=60000
 first_live=db.execute("select min(at) from events where kind='start'").fetchone()[0]
 if not first_live:return
 earliest,latest=db.execute("select min(at),max(at) from events").fetchone()
 start=db.execute("select max(t) from scores").fetchone()[0] or earliest//step*step
 split=earliest+(first_live-earliest)*.8
 end=min(latest//step*step,start+step*180)
 if start>=end:return
 group=collections.defaultdict(list)
 for row in db.execute('select * from events where at>=? and at<? order by at,id',(start,end)):
  group[row['at']//step*step].append(row)
 for t in range(start+step,end,step):
  old,new=group[t-step],group[t]
  if not old and not new:continue
  f=features(old)
  target=label(new)
  phase='train' if t<split else 'holdout' if t<first_live else 'live'
  # Do not learn user marks, bursts or policy changes as trusted behavior.
  learn=phase!='holdout' and target!='rapid' and not any(r['flag'] for r in old+new)
  pred,conf=b.moment(f,target,learn)
  note=''
  if target=='rapid':note='High activity · five or more resumes in one minute'
  # Holdout underperformed the quiet control. Keep predictions out of actionable alerts.
  with db:db.execute('insert or ignore into scores values(?,?,?,?,?,?,?,?)',(t,phase,pred,conf,target,json.dumps(f),int(learn),note))
 # Track progress across empty ranges too.
 with db:db.execute('insert or ignore into scores values(?,?,?,?,?,?,?,?)',(end-step,'gap','',0,'','',0,''))
def status(db,state):
 n,ts=db.execute('select count(*),max(at) from events').fetchone()
 nscore,nlearn=db.execute("select count(*),sum(learned) from scores where phase!='gap'").fetchone()
 recent=[clock(r[0])+' · '+r[1]+' · '+r[2] for r in db.execute("""select at,app,flag from events where flag!='' union all select t,'Activity',note from scores where note like 'High activity%' union all select at,kind,subject from review order by 1 desc limit 8""")]
 write(ROOT/'status.json',dict(status=state,detail=f'{n:,} events · {nscore} scored minutes · {nlearn or 0} learned · last event {clock(ts) if ts else "none"}',recent=recent))
def main():
 global pair
 lock=(ROOT/'sync.lock').open('a+b')
 try:msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
 except OSError:return
 pair=read(ROOT/'pair.json')
 if not pair:return
 folder=ROOT/hashlib.sha256(pair['serial'].encode()).hexdigest()[:12]
 folder.mkdir(exist_ok=True)
 db=sqlite3.connect(folder/'timeline.sqlite')
 db.row_factory=sqlite3.Row
 db.executescript('''pragma journal_mode=WAL;
 create table if not exists events(id integer primary key, at integer,kind text,app text,info text,flag text);
 create index if not exists byTime on events(at);
 create table if not exists launches(at integer,component text,uid integer,caller text,policy text,primary key(at,component,uid));
 create table if not exists scores(t integer primary key,phase text,pred text,confidence real,actual text,features text,learned integer,note text);
 ''')
 forensics.schema(db)
 b=None;last=0;lastSave=0
 try:
  while (ROOT/'pair.json').exists() and not (ROOT/'pause').exists():
   delay=25
   try:
    if time.time()-last>=20:
     collect(db)
     forensics.preserve(db,folder)
     forensics.capture(db,adb)
     forensics.report(db,ROOT/'Investigation.html')
     handoff.generate(db,ROOT)
     last=time.time()
    if b is None or b.proc.poll()!=None:b=Brain(folder/'node')
    status(db,'USB connected · W1z4rDV1510n learning')
    score(db,b)
    if time.time()-lastSave>240:b.call('/brain/checkpoint',{});lastSave=time.time()
    status(db,'USB connected · W1z4rDV1510n running')
    lag=db.execute('select (select max(at) from events)-coalesce(max(t),0) from scores').fetchone()[0]
    if lag and lag>180000:delay=1
   except (subprocess.SubprocessError,ValueError) as e:
    last=0
    if b and isinstance(e,subprocess.SubprocessError):
     old=b;b=None;old.stop()
    status(db,'USB disconnected or export off' if isinstance(e,subprocess.SubprocessError) else str(e)[:150])
   except Exception as e:
    status(db,'Sync paused · '+str(e)[:150])
    traceback.print_exc()
   if '--once' in sys.argv:break
   for _ in range(delay):
    if (ROOT/'pause').exists():break
    time.sleep(1)
 finally:
  if b:b.stop()
  status(db,'Phone sync stopped')
if __name__=='__main__':main()
