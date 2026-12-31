"""Read-only, minimized Android triage. Discard message bodies, intent extras, account data and URLs."""
import subprocess,re,json,datetime,collections,os,pathlib
def read(*args):
    return subprocess.check_output(['adb','-d','shell',*args],timeout=40).decode(errors='replace').splitlines()
root=pathlib.Path(os.environ['LOCALAPPDATA'])/'Paranoid'/'Phone'/datetime.datetime.now().strftime('triage-%Y%m%d-%H%M%S')
root.mkdir(parents=True)
print(root)
def save(k,v):
    (root/(k+'.json')).write_text(json.dumps(v,indent=1),encoding='utf8')
def fields(line,keys):
    return {k:m[1] for k in keys if (m:=re.search(r'\b'+k+r'=([\w./$:-]+)',line))}
launch=[]
for line in read('logcat','-b','system','-d','-v','epoch','-s','ActivityTaskManager'):
    if 'START u' not in line: continue
    o=fields(line,['cmp','act','flg'])
    m=re.search(r'from uid (\d+)(?: \(([\w.$]+)\))?',line)
    if m:o.update(uid=m[1],caller=m[2] if m[2] and not m[2].startswith('BAL_') else '')
    o.update(time=line.split()[0],policy=re.findall(r'BAL_\w+',line),result=re.findall(r'result code=(-?\d+)',line))
    launch.append(o)
save('launch',launch)
print('launches',len(launch),collections.Counter(o.get('caller') for o in launch).most_common(20))
usage=[]
for line in read('dumpsys','usagestats'):
    m=re.search(r'time="([\d: -]+)" type=(\w+)',line)
    if m:
        usage.append(dict(time=m[1],kind=m[2],**fields(line,['package','class','taskRootPackage'])))
save('usage',usage)
print('usage',len(usage),usage[0] if usage else '',collections.Counter(o['kind'] for o in usage).most_common(16))
packages=read('pm','list','packages','-U','-i')
save('packages',packages)
ops={}
for op in ['SYSTEM_ALERT_WINDOW','USE_FULL_SCREEN_INTENT','GET_USAGE_STATS','REQUEST_INSTALL_PACKAGES','WRITE_SETTINGS','PROJECT_MEDIA','ACTIVATE_VPN','MANAGE_EXTERNAL_STORAGE']:
    ops[op]=read('cmd','appops','query-op',op,'allow')
save('special-access',ops)
save('settings',{setting:read('settings','get','secure',setting) for setting in ['enabled_accessibility_services','enabled_notification_listeners','always_on_vpn_app','default_input_method','assistant','voice_interaction_service','accessibility_enabled','enabled_notification_assistant']})
save('admins',[l.strip() for l in read('dumpsys','device_policy') if re.search(r'ComponentInfo\{|admin=|Device Owner:|Profile Owner:',l)])
save('input',[l.strip() for l in read('dumpsys','input') if re.match(r'^\s*Device \d+:|^\s*Sources:|^\s*IsExternal:',l)])
save('windows',[fields(l,['mOwnerUid','package','appop']) for l in read('dumpsys','window','windows') if 'mOwnerUid=' in l])
save('notifications',[l.strip() for l in read('dumpsys','notification','--stats') if re.fullmatch(r'[\s\w.:=-]+',l) and 'numPostedByApp=' in l])
