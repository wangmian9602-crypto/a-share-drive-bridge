"""GitHub Actions bridge: restricted SSH fetch -> verified Drive files -> receipt.

Requires GitHub Actions secrets for a dedicated forced-command SSH key and a
separate rclone Google Drive OAuth config. Never prints either secret.
"""
from __future__ import annotations
from pathlib import Path
import os,sys,json,subprocess,hashlib,tarfile,io,tempfile,configparser,re

SERVER=os.environ.get('BRIDGE_SERVER','124.220.28.2')
SSH_KEY=Path(os.environ['BRIDGE_SSH_KEY_PATH'])
KNOWN_HOSTS=Path(os.environ['BRIDGE_KNOWN_HOSTS_PATH'])
RCLONE_CONFIG=Path(os.environ['RCLONE_CONFIG_PATH'])
DRIVE_ROOT='1w5ezNUmgrBpX6XvDXlGyRx0Vm1dWcOmw'
BRIDGE_ROOT='1Bqe9Suo6VChCzbjTfz7x1mTmhjfbXHxA'  # rclone-created child inside DRIVE_ROOT
BASE_ALLOW={'research_brief.json','manifest.json','quality_report.json','README.txt'}
ADDENDUM_ALLOW=BASE_ALLOW|{'industry_daily.csv'}
def hash_bytes(b):return hashlib.sha256(b).hexdigest()
def run(args,stdin=None,timeout=90):
 p=subprocess.run(args,input=stdin,capture_output=True,timeout=timeout)
 if p.returncode:raise RuntimeError('COMMAND_FAILED_'+str(p.returncode)+'_'+args[0])
 return p.stdout
def ssh(command,stdin=None):
 return run(['ssh','-i',str(SSH_KEY),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
             '-o','UserKnownHostsFile='+str(KNOWN_HOSTS),'-o','ConnectTimeout=12',
             'ubuntu@'+SERVER,command],stdin,timeout=90)
def rclone(*args):
 return run(['rclone','--config',str(RCLONE_CONFIG),*args],timeout=120)
def check_config():
 assert SSH_KEY.is_file() and KNOWN_HOSTS.is_file() and RCLONE_CONFIG.is_file()
 assert SSH_KEY.stat().st_mode & 0o077==0
 cfg=configparser.RawConfigParser();cfg.read(RCLONE_CONFIG)
 assert cfg.has_section('gdrive') and cfg.get('gdrive','type')=='drive'
 assert cfg.get('gdrive','root_folder_id')==BRIDGE_ROOT
 # The token remains in the runner's writable private config for refresh.
 assert cfg.has_option('gdrive','token')
def listing(remote_path,dirs=False):
 flags=['--dirs-only'] if dirs else ['--files-only','--hash']
 return json.loads(rclone('lsjson',remote_path,*flags))
def process(item):
 pid=item['packet_id'];assert re.fullmatch(r'[0-9a-f]{24}',pid)
 archive=ssh('GET '+pid)
 assert len(archive)==item['archive_bytes'] and len(archive)<=2_000_000
 assert hash_bytes(archive)==item['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as t:
  names=t.getnames();members=set(names)-{'handoff_manifest.json'}
  assert len(names)==len(set(names)) and members in (BASE_ALLOW,ADDENDUM_ALLOW)
  descriptor=json.load(t.extractfile('handoff_manifest.json'))
  assert descriptor['packet_id']==pid and descriptor['drive_parent_id']==DRIVE_ROOT
  assert descriptor['package_version']==item['package_version']
  folder=descriptor['drive_study_folder']
  assert re.fullmatch(r'[A-Za-z0-9_\-]{10,150}',folder)
  specs={x['name']:x for x in descriptor['files']}
  assert set(specs)==members
  payload={}
  for name,spec in specs.items():
   body=t.extractfile(name).read();assert len(body)==spec['bytes']
   assert hash_bytes(body)==spec['sha256'] and hashlib.md5(body).hexdigest()==spec['md5']
   payload[name]=body
 existing_folders=[x for x in listing('gdrive:',dirs=True) if x['Name']==folder]
 if len(existing_folders)>1:raise RuntimeError('DUPLICATE_STUDY_FOLDERS')
 if not existing_folders:rclone('mkdir','gdrive:'+folder)
 folder_meta=[x for x in listing('gdrive:',dirs=True) if x['Name']==folder]
 assert len(folder_meta)==1 and folder_meta[0].get('ID')
 folder_id=folder_meta[0]['ID'];remote='gdrive:'+folder
 existing=listing(remote)
 if len({x['Name'] for x in existing})!=len(existing):raise RuntimeError('DUPLICATE_REMOTE_FILENAMES')
 with tempfile.TemporaryDirectory(prefix='a_share_bridge_') as directory:
  for name,body in payload.items():
   matches=[x for x in existing if x['Name']==name]
   if matches:
    x=matches[0]
    if x.get('Size')!=len(body) or hash_bytes(rclone('cat',remote+'/'+name))!=specs[name]['sha256']:
     raise RuntimeError('REMOTE_NAME_CONTENT_CONFLICT')
    continue
   local=Path(directory)/name;local.write_bytes(body)
   rclone('copyto',str(local),remote+'/'+name,'--immutable')
 verified=listing(remote);by_name={x['Name']:x for x in verified}
 assert len(by_name)==len(verified)
 files=[]
 for name,spec in specs.items():
  x=by_name[name]
  assert x.get('ID') and x.get('Size')==spec['bytes']
  assert hash_bytes(rclone('cat',remote+'/'+name))==spec['sha256']
  files.append({'name':name,'bytes':spec['bytes'],'sha256':spec['sha256'],
                'md5':spec['md5'],'drive_file_id':x['ID'],'parent_id':folder_id,
                'verification':'readback_bytes_sha256'})
 receipt={'packet_id':pid,'archive_sha256':item['archive_sha256'],
          'drive_parent_id':DRIVE_ROOT,'child_folder_id':folder_id,
          'bridge_root_id':BRIDGE_ROOT,
          'drive_study_folder':folder,'status':'SYNCED','all_files_verified':True,
          'files':files,'folder_url':'https://drive.google.com/drive/folders/'+folder_id}
 pointer=descriptor.get('latest_pointer')
 if pointer:
  assert re.fullmatch(r'20\d{6}',pointer['date'])
  assert re.fullmatch(r'20\d{6}T\d{6}',pointer['as_of'])
  assert pointer['kind'] in ('LATE_ADDENDUM','DAILY_BASE')
  pointer_dir='gdrive:D02_latest'
  rclone('mkdir',pointer_dir)
  pointer_folder=[x for x in listing('gdrive:',dirs=True) if x['Name']=='D02_latest']
  assert len(pointer_folder)==1 and pointer_folder[0].get('ID')
  pointer_name='LATEST_'+pointer['date']+'_'+pointer['as_of']+'_'+pid+'.json'
  pointer_body=json.dumps({'schema':'D02_LATEST_POINTER_V1','date':pointer['date'],
   'as_of':pointer['as_of'],'kind':pointer['kind'],'package_version':item['package_version'],
   'packet_id':pid,'folder_url':receipt['folder_url'],'folder_id':folder_id,
   'base_package_version':pointer.get('base_package_version'),
   'base_folder_url':pointer.get('base_folder_url'),
   'source_status':pointer.get('source_status'),
   'verified_files':files},ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
  remote_pointer=pointer_dir+'/'+pointer_name
  prior=[x for x in listing(pointer_dir) if x['Name']==pointer_name]
  if prior:
   assert len(prior)==1 and prior[0]['Size']==len(pointer_body)
   assert hash_bytes(rclone('cat',remote_pointer))==hash_bytes(pointer_body)
  else:
   with tempfile.TemporaryDirectory(prefix='d02_pointer_') as d:
    local=Path(d)/pointer_name;local.write_bytes(pointer_body)
    rclone('copyto',str(local),remote_pointer,'--immutable')
  pointer_meta=[x for x in listing(pointer_dir) if x['Name']==pointer_name]
  assert len(pointer_meta)==1 and pointer_meta[0]['Size']==len(pointer_body)
  assert hash_bytes(rclone('cat',remote_pointer))==hash_bytes(pointer_body)
  receipt['latest_pointer']={'name':pointer_name,'file_id':pointer_meta[0]['ID'],
   'folder_id':pointer_folder[0]['ID'],'sha256':hash_bytes(pointer_body),
   'bytes':len(pointer_body),'verification':'readback_bytes_sha256'}
 result=json.loads(ssh('ACK '+pid,json.dumps(receipt,sort_keys=True,separators=(',',':')).encode()))
 assert result['status'] in ('RECEIPT_STORED_FOR_RECONCILIATION','EXISTING_IDENTICAL_RECEIPT')
 return {'packet_id':pid,'status':'SYNCED_RECEIPT_STORED','file_n':len(files),'folder_url':receipt['folder_url']}
def main():
 check_config();pending=json.loads(ssh('LIST'))['packets'][:5];out=[]
 for item in pending:
  try:out.append(process(item))
  except Exception as e:
   out.append({'packet_id':item.get('packet_id'),'status':'FAILED_RETRY_PENDING','error_type':type(e).__name__,
               'error_code':str(e)[:100] if str(e).startswith(('COMMAND_FAILED_','REMOTE_','DUPLICATE_')) else 'WORKER_STEP_FAILED'})
 print(json.dumps({'processed':len(out),'results':out},ensure_ascii=False))
 if any(x['status']=='FAILED_RETRY_PENDING' for x in out):raise SystemExit(1)
if __name__=='__main__':main()

"""GitHub Actions bridge: restricted SSH fetch -> verified Drive files -> receipt.
Requires GitHub Actions secrets for a dedicated forced-command SSH key and a
separate rclone Google Drive OAuth config. Never prints either secret.
"""
from __future__ import annotations
from pathlib import Path
import os,sys,json,subprocess,hashlib,tarfile,io,tempfile,configparser,re

SERVER=os.environ.get('BRIDGE_SERVER','124.220.28.2')
SSH_KEY=Path(os.environ['BRIDGE_SSH_KEY_PATH'])
KNOWN_HOSTS=Path(os.environ['BRIDGE_KNOWN_HOSTS_PATH'])
RCLONE_CONFIG=Path(os.environ['RCLONE_CONFIG_PATH'])
DRIVE_ROOT='1w5ezNUmgrBpX6XvDXlGyRx0Vm1dWcOmw'
BRIDGE_ROOT='1Bqe9Suo6VChCzbjTfz7x1mTmhjfbXHxA'
ALLOW={'research_brief.json','manifest.json','quality_report.json','README.txt'}
def hash_bytes(b):return hashlib.sha256(b).hexdigest()
def run(args,stdin=None,timeout=90):
 p=subprocess.run(args,input=stdin,capture_output=True,timeout=timeout)
 if p.returncode:raise RuntimeError('COMMAND_FAILED_'+str(p.returncode)+'_'+args[0])
 return p.stdout
def ssh(command,stdin=None):
 return run(['ssh','-i',str(SSH_KEY),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
             '-o','UserKnownHostsFile='+str(KNOWN_HOSTS),'-o','ConnectTimeout=12',
             'ubuntu@'+SERVER,command],stdin,timeout=90)
def rclone(*args):
 return run(['rclone','--config',str(RCLONE_CONFIG),*args],timeout=120)
def check_config():
 assert SSH_KEY.is_file() and KNOWN_HOSTS.is_file() and RCLONE_CONFIG.is_file()
 assert SSH_KEY.stat().st_mode & 0o077==0
 cfg=configparser.RawConfigParser();cfg.read(RCLONE_CONFIG)
 assert cfg.has_section('gdrive') and cfg.get('gdrive','type')=='drive'
 assert cfg.get('gdrive','root_folder_id')==BRIDGE_ROOT
 assert cfg.has_option('gdrive','token')
def listing(remote_path,dirs=False):
 flags=['--dirs-only'] if dirs else ['--files-only','--hash']
 return json.loads(rclone('lsjson',remote_path,*flags))
def process(item):
 pid=item['packet_id'];assert re.fullmatch(r'[0-9a-f]{24}',pid)
 archive=ssh('GET '+pid)
 assert len(archive)==item['archive_bytes'] and len(archive)<=2_000_000
 assert hash_bytes(archive)==item['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as t:
  names=t.getnames();assert set(names)==ALLOW|{'handoff_manifest.json'} and len(names)==5
  descriptor=json.load(t.extractfile('handoff_manifest.json'))
  assert descriptor['packet_id']==pid and descriptor['drive_parent_id']==DRIVE_ROOT
  assert descriptor['package_version']==item['package_version']
  folder=descriptor['drive_study_folder']
  assert re.fullmatch(r'[A-Za-z0-9_\-]{10,150}',folder)
  specs={x['name']:x for x in descriptor['files']}
  assert set(specs)==ALLOW
  payload={}
  for name,spec in specs.items():
   body=t.extractfile(name).read();assert len(body)==spec['bytes']
   assert hash_bytes(body)==spec['sha256'] and hashlib.md5(body).hexdigest()==spec['md5']
   payload[name]=body
 existing_folders=[x for x in listing('gdrive:',dirs=True) if x['Name']==folder]
 if len(existing_folders)>1:raise RuntimeError('DUPLICATE_STUDY_FOLDERS')
 if not existing_folders:rclone('mkdir','gdrive:'+folder)
 folder_meta=[x for x in listing('gdrive:',dirs=True) if x['Name']==folder]
 assert len(folder_meta)==1 and folder_meta[0].get('ID')
 folder_id=folder_meta[0]['ID'];remote='gdrive:'+folder
 existing=listing(remote)
 if len({x['Name'] for x in existing})!=len(existing):raise RuntimeError('DUPLICATE_REMOTE_FILENAMES')
 with tempfile.TemporaryDirectory(prefix='a_share_bridge_') as directory:
  for name,body in payload.items():
   matches=[x for x in existing if x['Name']==name]
   if matches:
    x=matches[0]
    if x.get('Size')!=len(body) or hash_bytes(rclone('cat',remote+'/'+name))!=specs[name]['sha256']:
     raise RuntimeError('REMOTE_NAME_CONTENT_CONFLICT')
    continue
   local=Path(directory)/name;local.write_bytes(body)
   rclone('copyto',str(local),remote+'/'+name,'--immutable')
 verified=listing(remote);by_name={x['Name']:x for x in verified}
 assert len(by_name)==len(verified)
 files=[]
 for name,spec in specs.items():
  x=by_name[name]
  assert x.get('ID') and x.get('Size')==spec['bytes']
  assert hash_bytes(rclone('cat',remote+'/'+name))==spec['sha256']
  files.append({'name':name,'bytes':spec['bytes'],'sha256':spec['sha256'],
                'md5':spec['md5'],'drive_file_id':x['ID'],'parent_id':folder_id,
                'verification':'readback_bytes_sha256'})
 receipt={'packet_id':pid,'archive_sha256':item['archive_sha256'],
          'drive_parent_id':DRIVE_ROOT,'bridge_root_id':BRIDGE_ROOT,'child_folder_id':folder_id,
          'drive_study_folder':folder,'status':'SYNCED','all_files_verified':True,
          'files':files,'folder_url':'https://drive.google.com/drive/folders/'+folder_id}
 result=json.loads(ssh('ACK '+pid,json.dumps(receipt,sort_keys=True,separators=(',',':')).encode()))
 assert result['status'] in ('RECEIPT_STORED_FOR_RECONCILIATION','EXISTING_IDENTICAL_RECEIPT')
 return {'packet_id':pid,'status':'SYNCED_RECEIPT_STORED','file_n':len(files),'folder_url':receipt['folder_url']}
def main():
 check_config();pending=json.loads(ssh('LIST'))['packets'][:5];out=[]
 for item in pending:
  try:out.append(process(item))
  except Exception as e:
   out.append({'packet_id':item.get('packet_id'),'status':'FAILED_RETRY_PENDING','error_type':type(e).__name__,
               'error_code':str(e)[:100] if str(e).startswith(('COMMAND_FAILED_','REMOTE_','DUPLICATE_')) else 'WORKER_STEP_FAILED'})
 print(json.dumps({'processed':len(out),'results':out},ensure_ascii=False))
 if any(x['status']=='FAILED_RETRY_PENDING' for x in out):raise SystemExit(1)
if __name__=='__main__':main()
