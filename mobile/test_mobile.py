import unittest,sqlite3
import forensics,datetime

class Tests(unittest.TestCase):
 def test_minimization(self):
  a=list(forensics.process_lines('123.456 42 I am_proc_start: [0,23,10033,org.foo:s,bound-service,{org.foo/.Private},extra]'))
  self.assertEqual(a,[(123456,'am_proc_start',23,10033,'org.foo:s','bound-service','org.foo/.Private')])
 def test_routes(self):
  c=sqlite3.connect(':memory:')
  c.executescript('create table events(id integer primary key,at integer,kind text,app text,info text); create table launches(at integer,component text,uid integer,caller text,policy text);')
  forensics.schema(c)
  for i in range(16):c.execute("insert into events values(?,?,'resume',?,?)",(i,i*1500,'ext' if i==14 else 'app','inside' if i%2 else 'entry'))
  forensics.routes(c)
  self.assertEqual(c.execute("select count(*) from review where kind='Unusual entry'").fetchone()[0],1)
  self.assertEqual(c.execute('select count(*) from launches').fetchone()[0],0)
 def test_map_returns(self):
  db=sqlite3.connect(':memory:')
  db.execute("create table events(id integer primary key, at integer, app text, kind text)")
  for t,p in enumerate(['com.waze','other','com.waze','com.waze','second','com.waze']):
   db.execute("insert into events values(?,?,?,'resume')",(t,t*1000,p))
  self.assertEqual([r[2] for r in forensics.navigation(db)],[2,1])
 def test_bluetooth(self):
  raw="shim::acl peer:xx:xx:xx:xx:11:22 handle:0x0001 is_locally_initiated:false creation_time:2025-01-01 01:02:03.000 teardown_time:2025-01-01 01:02:06.000\\n01:02:05.123 xx:xx:xx:xx:11:22 STATE_CONNECTED ROLE_CONNECTION 8 RFCOMM Example"
  rows=list(forensics.bluetooth_links(raw,datetime.timezone.utc))
  self.assertEqual(len(rows),1)
  t,peer,direction,end,service=rows[0]
  self.assertEqual((end-t,peer,direction,service),(3000,'11:22','peer','Example'))
  self.assertEqual(list(forensics.bluetooth_links('unavailable',None)),[])
if __name__=='__main__':unittest.main()
