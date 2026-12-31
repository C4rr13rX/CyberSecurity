import os,socket,pathlib,subprocess,urllib.request,json,base64,time,contextlib
HERE=pathlib.Path(__file__).resolve().parent
BINARY=HERE.parent.parent/'W1z4rDV1510n/target/release/w1z4rd_brain_server.exe'
def b64(x):return base64.urlsafe_b64encode(x.encode()).decode().rstrip('=')
class Brain:
 def __init__(self,folder):
  folder.mkdir(exist_ok=True,parents=True)
  with socket.socket() as s:
   s.bind(('127.0.0.1',0))
   port=s.getsockname()[1]
  self.url='http://127.0.0.1:'+str(port)
  env={k:v for k,v in os.environ.items() if not k.startswith(('W1Z4RD','BRAIN_'))}
  env.update(W1Z4RD_NODE_BRAIN_DIR=str(folder),W1Z4RDV1510N_DATA_DIR=str(folder),W1Z4RD_BRAIN_BIND='127.0.0.1',W1Z4RD_BRAIN_PORT=str(port),W1Z4RD_BRAIN_IDENTITY=str(HERE/'phone.identity.toml'),W1Z4RD_TIER_MIN_SYS_AVAIL_MB='2048')
  with (folder/'node.log').open('ab') as log:
   self.proc=subprocess.Popen([str(BINARY)],cwd=folder,env=env,stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW)
  for i in range(150):
   if self.proc.poll()!=None:raise RuntimeError('Node exited. See node.log')
   try:self.call('/health');return
   except OSError:time.sleep(.2)
  self.proc.terminate();raise TimeoutError()
 def call(self,path,payload=None):
  req=urllib.request.Request(self.url+path,data=None if payload is None else json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
  with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=30) as r:return r.read().decode() if path=='/health' else json.load(r)
 def moment(self,features,result,learn=True):
  streams=[dict(pool_id=i,frame=b64(x)) for i,x in zip([9,10,12,13,14,15],features)]
  reply=self.call('/brain/predict/multi',dict(streams=streams,target_pool=11))
  answer=base64.urlsafe_b64decode((reply.get('answer') or '')+'===').decode(errors='replace')
  if learn:
   for _ in range(2):
    r=self.call('/brain/consolidate/multi',dict(streams=streams,outcome_pool=11,outcome_frame=b64(result)))
    if not r.get('consolidated'):raise ValueError(r)
  return answer,float(reply.get('integrated_confidence') or 0)
 def stop(self):
  try:self.call('/brain/checkpoint',{})
  finally:self.proc.terminate();self.proc.wait(timeout=15)
if __name__=='__main__':
 import tempfile
 b=Brain(pathlib.Path(tempfile.mkdtemp(prefix='paranoid-smoke-')))
 try:
  print(b.url,b.call('/health'))
  for i in range(4):print(b.moment(['app1','n1','f0','m1','a0','d1'],'stable'))
 finally:b.stop()
