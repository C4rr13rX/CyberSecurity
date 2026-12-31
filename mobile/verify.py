"""Read-only local evidence check and transport diagnostics. Does not invoke an agent."""
from pathlib import Path
import sqlite3,hashlib,json,os
folder=Path(os.environ['LOCALAPPDATA'])/'Paranoid/Phone'
pair=json.loads((folder/'pair.json').read_text())
dbdir=folder/hashlib.sha256(pair['serial'].encode()).hexdigest()[:12]
c=sqlite3.connect((dbdir/'timeline.sqlite').as_uri()+'?mode=ro',uri=True)
c.row_factory=sqlite3.Row
assert c.execute('pragma quick_check').fetchone()[0]=='ok'
c.execute('begin')
digest='';archived=0
for first,last,record in c.execute('select * from evidence order by first'):
 path=dbdir/'archive'/f'{first:012d}-{last:012d}-{record}.jsonl'
 raw=path.read_bytes()
 digest=hashlib.sha256(digest.encode()+raw).hexdigest()
 assert digest==record,path
 dbrows=[dict(x) for x in c.execute('select * from events where id between ? and ? order by id',(first,last))]
 assert dbrows==[json.loads(line) for line in raw.splitlines()],path
 archived+=len(dbrows)
print('verified archive',archived,'chain tip',digest)
assert archived<=c.execute('select count(*) from events').fetchone()[0]
test=json.loads((folder/'controlled.json').read_text()) if (folder/'controlled.json').exists() else {'start':0,'end':0}
span=(test['start'],test['end'])
for query,args in [
 ("select count(*) as resumes,sum(flag!='') as flagged,max(at)-min(at) as duration_ms from events where kind='resume' and at between ? and ?",span),
 ("select count(*) as shell_launches from launches where uid=2000 and at between ? and ?",span),
 ("select phase,count(*) n,sum(actual=pred) correct,sum(actual='quiet') control,sum(learned) learned from scores where phase!='gap' group by phase",()),
 ("select kind,count(*) n from events where id>=(select max(id) from events where kind='start') group by kind",()),
 ("select count(distinct substr(info,instr(info,'flow='),instr(info,' proto=')-instr(info,'flow='))) bidirectional,case when info like '%proto=tcp%' then 'tcp' else 'udp' end protocol from events where kind in ('active','close') and info not like '%down=0' and info not like '%up=0 %' and id>=(select max(id) from events where kind='start') group by 2",())]:
 print([dict(x) for x in c.execute(query,args)])
