"""GitHub Actions bridge: restricted SSH fetch -> verified Drive files -> receipt.

Requires GitHub Actions secrets for a dedicated forced-command SSH key and a
separate rclone Google Drive OAuth config. Never prints either secret.
"""
from __future__ import annotations
from pathlib import Path
import os,sys,json,subprocess,hashlib,tarfile,io,tempfile,configparser,re,time
from datetime import datetime,timezone,timedelta

SERVER=os.environ.get('BRIDGE_SERVER','124.220.28.2')
SSH_KEY=Path(os.environ['BRIDGE_SSH_KEY_PATH'])
KNOWN_HOSTS=Path(os.environ['BRIDGE_KNOWN_HOSTS_PATH'])
RCLONE_CONFIG=Path(os.environ['RCLONE_CONFIG_PATH'])
DRIVE_ROOT='1w5ezNUmgrBpX6XvDXlGyRx0Vm1dWcOmw'
BRIDGE_ROOT='1Bqe9Suo6VChCzbjTfz7x1mTmhjfbXHxA'  # rclone-created child inside DRIVE_ROOT
BASE_ALLOW={'research_brief.json','manifest.json','quality_report.json','README.txt'}
ADDENDUM_ALLOW=BASE_ALLOW|{'industry_daily.csv'}
GENERIC_ALLOW=BASE_ALLOW|{'late_data.csv'}
AVAIL_ALLOW=BASE_ALLOW|{'data_availability.csv'}
D04_ALLOW={'coverage_quality.json','source_manifest.json','stock_prediction_features.parquet',
 'stock_prediction_features_shsz.parquet','stock_daily.parquet','theme_index_daily.parquet',
 'wide_index_daily.parquet','industry_daily.parquet'}
D04_ALLOW_BASE=D04_ALLOW-{'industry_daily.parquet'}
# Compact derived exam artifacts, isolated from the general publication root.
EXAM_SCORE_ALLOW=BASE_ALLOW|{'per_stock.csv','account_paths.json','decision_difference.json','score_report.json','tool_code_sha256.json'}
EXAM_ISSUE_ALLOW=BASE_ALLOW|{'common_facts.json','financial_coverage.json'}
EXAM_SUPPLEMENT_ALLOW=BASE_ALLOW|{'common_supplement.json'}
EXAM_BATCH_ALLOW={
 'batch_facts':BASE_ALLOW|{'facts.zip'},
 'batch_score':BASE_ALLOW|{'scores.zip'},
 'batch_evidence':BASE_ALLOW|{'evidence.json'},
}
EXAM_ROOT='1F3GAU_d0cV1KKFEFcVz8ma3LNK8UXmOT'
ACTIVE_ROOT_OVERRIDE=None
MAX_ARCHIVE=8_000_000
def hash_bytes(b):return hashlib.sha256(b).hexdigest()
def run(args,stdin=None,timeout=90):
 p=subprocess.run(args,input=stdin,capture_output=True,timeout=timeout)
 if p.returncode:
  diagnosis='OTHER'
  if args[0]=='ssh':
   err=p.stderr.decode('utf-8',errors='replace')
   for marker,code in [('ARCHIVE_SIZE_MISMATCH','ARCHIVE_SIZE_MISMATCH'),
    ('ARCHIVE_SHA_MISMATCH','ARCHIVE_SHA_MISMATCH'),
    ('PACKET_NOT_FOUND','PACKET_NOT_FOUND'),
    ('Permission denied','SSH_AUTH_DENIED'),
    ('Host key verification failed','HOST_KEY_MISMATCH'),
    ('No such file or directory','REMOTE_PATH_MISSING'),
    ('OperationalError','QUEUE_DB_ERROR'),
    ('ValueError','REMOTE_VALUE_ERROR')]:
    if marker in err:diagnosis=code;break
  raise RuntimeError('COMMAND_FAILED_'+str(p.returncode)+'_'+args[0]+'_'+diagnosis)
 return p.stdout
def ssh(command,stdin=None):
 args=['ssh','-i',str(SSH_KEY),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
             '-o','UserKnownHostsFile='+str(KNOWN_HOSTS),'-o','ConnectTimeout=12',
             'ubuntu@'+SERVER,command]
 for attempt in range(4):
  try:return run(args,stdin,timeout=90)
  except RuntimeError as error:
   if not str(error).startswith('COMMAND_FAILED_255_ssh_') or attempt==3:raise
   time.sleep((3,6,12)[attempt])
def rclone(*args):
 return run(['rclone','--config',str(RCLONE_CONFIG),*(['--drive-root-folder-id',ACTIVE_ROOT_OVERRIDE] if ACTIVE_ROOT_OVERRIDE else []),*args],timeout=360 if ACTIVE_ROOT_OVERRIDE else 120)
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
def normalize_as_of(value):
 if re.fullmatch(r'20[0-9]{6}T[0-9]{6}',str(value)):
  datetime.strptime(value,'%Y%m%dT%H%M%S')
  return value
 parsed=datetime.fromisoformat(value)
 if parsed.tzinfo is None:raise ValueError('POINTER_TIMEZONE_REQUIRED')
 return parsed.astimezone(timezone(timedelta(hours=8))).strftime('%Y%m%dT%H%M%S')

def ordered_packets(packets):
 def trade_day(item):
  match=re.search(r'20[0-9]{6}',item['package_version'])
  return int(match.group()) if match else 0
 def panel_version(item):
  match=re.search(r'_v([0-9]{2})$',item['package_version'])
  return int(match.group(1)) if match else 0
 newest={}
 for item in packets:
  if item['package_version'].startswith('d04_'):
   day=trade_day(item);newest[day]=max(newest.get(day,0),panel_version(item))
 def key(item):
  version=item['package_version'];day=trade_day(item)
  family=(0 if version.startswith('d04_') and panel_version(item)==newest.get(day) else
          1 if version.endswith('_master_v02') else
          2 if version.startswith('d04_') else 3)
  return (-day,family,packets.index(item))
 return sorted(packets,key=key)

def choose_folder(folder,pid,specs):
 parent_name,child=folder.split('/') if '/' in folder else ('',folder)
 parent_remote='gdrive:'+parent_name if parent_name else 'gdrive:'
 if parent_name:rclone('mkdir',parent_remote)
 for attempt in range(2):
  relative=(parent_name+'/' if parent_name else '')+child
  folders=[x for x in listing(parent_remote,dirs=True) if x['Name']==child]
  if len(folders)>1:
   conflict=True;existing=[]
  elif not folders:
   rclone('mkdir','gdrive:'+relative)
   folders=[x for x in listing(parent_remote,dirs=True) if x['Name']==child]
   if len(folders)!=1 or not folders[0].get('ID'):raise RuntimeError('REMOTE_FOLDER_CREATE_UNVERIFIED')
   return relative,folders[0]['ID'],[],attempt>0
  else:
   existing=listing('gdrive:'+relative)
   conflict=len({x['Name'] for x in existing})!=len(existing)
   for x in existing:
    spec=specs.get(x['Name'])
    if spec and (x.get('Size')!=spec['bytes'] or hash_bytes(rclone('cat','gdrive:'+relative+'/'+x['Name']))!=spec['sha256']):
     conflict=True;break
   if not conflict:return relative,folders[0]['ID'],existing,attempt>0
  if attempt==0:
   child=child[:96]+'__pkt_'+pid
  else:raise RuntimeError('REMOTE_PACKET_REVISION_CONFLICT')
 raise RuntimeError('REMOTE_FOLDER_SELECTION_FAILED')

def process(item):
 global ACTIVE_ROOT_OVERRIDE
 ACTIVE_ROOT_OVERRIDE=None
 pid=item['packet_id'];assert re.fullmatch(r'[0-9a-f]{24}',pid)
 archive=ssh('GET '+pid)
 assert len(archive)==item['archive_bytes'] and len(archive)<=MAX_ARCHIVE
 assert hash_bytes(archive)==item['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as t:
  names=t.getnames();members=set(names)-{'handoff_manifest.json'}
  assert all(x.isfile() for x in t.getmembers())
  exam_packet=(members in (EXAM_SCORE_ALLOW,EXAM_ISSUE_ALLOW,EXAM_SUPPLEMENT_ALLOW)
               or members in EXAM_BATCH_ALLOW.values())
  assert len(names)==len(set(names)) and (exam_packet or members in (
   BASE_ALLOW,ADDENDUM_ALLOW,GENERIC_ALLOW,AVAIL_ALLOW,D04_ALLOW,D04_ALLOW_BASE))
  descriptor=json.load(t.extractfile('handoff_manifest.json'))
  if members in EXAM_BATCH_ALLOW.values():
   batch_phase=next(phase for phase,files in EXAM_BATCH_ALLOW.items() if files==members)
   assert re.fullmatch(r'exam_20\d{6}_[0-9a-f]{20}_BATCH-[A-Z0-9-]{4,45}_'+batch_phase,
                       descriptor['drive_study_folder'])
  if exam_packet:
   assert descriptor.get('schema')=='EXAM_AUTOMATION_SYNC_V0.1.1'
   assert re.fullmatch(r'exam_20\d{6}_[0-9a-f]{20}',descriptor['package_version'])
   assert descriptor.get('access_class')=='reviewer_only'
   assert descriptor['drive_parent_id']==EXAM_ROOT
   ACTIVE_ROOT_OVERRIDE=EXAM_ROOT
  if members in (D04_ALLOW,D04_ALLOW_BASE):
   assert descriptor.get('schema')=='D04_PREDICTION_PANEL_SYNC_V0.1'
   assert re.fullmatch(r'd04_20\d{6}_[0-9a-f]{16}_v\d{2}',descriptor['package_version'])
  assert descriptor['packet_id']==pid and descriptor['drive_parent_id']==(EXAM_ROOT if ACTIVE_ROOT_OVERRIDE else DRIVE_ROOT)
  assert descriptor['package_version']==item['package_version']
  folder=descriptor['drive_study_folder']
  assert re.fullmatch(r'[A-Za-z0-9_\-/]{10,150}',folder)
  if '/' in folder:
   parent_name,child_name=folder.split('/')
   assert parent_name=='D02_availability'
   assert re.fullmatch(r'[A-Za-z0-9_\-]{10,120}',child_name)
   rclone('mkdir','gdrive:'+parent_name)
   parent_remote='gdrive:'+parent_name
   child=child_name
  else:
   parent_remote='gdrive:'
   child=folder
  specs={x['name']:x for x in descriptor['files']}
  assert set(specs)==members
  assert all(0<=x['bytes']<=3_000_000 for x in specs.values())
  assert sum(x['bytes'] for x in specs.values())<=6_000_000
  payload={}
  for name,spec in specs.items():
   body=t.extractfile(name).read();assert len(body)==spec['bytes']
   assert hash_bytes(body)==spec['sha256'] and hashlib.md5(body).hexdigest()==spec['md5']
   payload[name]=body
 original_folder=folder
 folder,folder_id,existing,delivery_revision=choose_folder(folder,pid,specs)
 remote='gdrive:'+folder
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
 if members in (D04_ALLOW,D04_ALLOW_BASE):
  source=json.loads(payload['source_manifest.json'])
  assert source['version']==item['package_version']
  published={'schema':'D04_DRIVE_ACTUAL_PUBLICATION_MANIFEST_V0.1',
   'version':item['package_version'],'trade_date':source['date'],
   'information_cutoff':source['information_cutoff'],
   'server_source_manifest_sha256':hash_bytes(payload['source_manifest.json']),
   'drive_folder_id':folder_id,'drive_folder_url':'https://drive.google.com/drive/folders/'+folder_id,
   'published_files':files}
  manifest_name='drive_published_manifest.json'
  manifest_body=json.dumps(published,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
  manifest_remote=remote+'/'+manifest_name
  prior=[x for x in listing(remote) if x['Name']==manifest_name]
  if prior:
   assert len(prior)==1 and prior[0]['Size']==len(manifest_body)
   assert hash_bytes(rclone('cat',manifest_remote))==hash_bytes(manifest_body)
  else:
   with tempfile.TemporaryDirectory(prefix='d04_manifest_') as d:
    local=Path(d)/manifest_name;local.write_bytes(manifest_body)
    rclone('copyto',str(local),manifest_remote,'--immutable')
  manifest_meta=[x for x in listing(remote) if x['Name']==manifest_name]
  assert len(manifest_meta)==1 and manifest_meta[0]['Size']==len(manifest_body)
  assert hash_bytes(rclone('cat',manifest_remote))==hash_bytes(manifest_body)
  generated_manifest={'name':manifest_name,'bytes':len(manifest_body),
                      'sha256':hash_bytes(manifest_body),'drive_file_id':manifest_meta[0]['ID'],
                      'parent_id':folder_id,'verification':'readback_bytes_sha256'}
 receipt={'packet_id':pid,'archive_sha256':item['archive_sha256'],
          'drive_parent_id':descriptor['drive_parent_id'],'child_folder_id':folder_id,
          'bridge_root_id':BRIDGE_ROOT,
          'drive_study_folder':folder,'status':'SYNCED','all_files_verified':True,
          'files':files,'folder_url':'https://drive.google.com/drive/folders/'+folder_id}
 if delivery_revision:receipt['delivery_revision']={'reason':'PRESERVED_EXISTING_FOLDER_CONTENT','original_folder':original_folder,'actual_folder':folder,'packet_id':pid}
 if members in (D04_ALLOW,D04_ALLOW_BASE):receipt['drive_published_manifest']=generated_manifest
 pointer=descriptor.get('latest_pointer')
 if pointer:
  assert re.fullmatch(r'20\d{6}',pointer['date'])
  normalized_as_of=normalize_as_of(pointer['as_of'])
  assert pointer['kind'] in ('LATE_ADDENDUM','DAILY_BASE','AVAILABILITY_STATUS','D04_PREDICTION_PANEL','MORNING_FACT_PACK')
  pointer_dir='gdrive:D04_latest' if pointer['kind']=='D04_PREDICTION_PANEL' else 'gdrive:D02_latest'
  rclone('mkdir',pointer_dir)
  pointer_folder=[x for x in listing('gdrive:',dirs=True) if x['Name']==pointer_dir.split(':',1)[1]]
  assert len(pointer_folder)==1 and pointer_folder[0].get('ID')
  pointer_name='LATEST_'+pointer['date']+'_'+normalized_as_of+'_'+pid+'.json'
  pointer_body=json.dumps({'schema':'D04_LATEST_POINTER_V1' if pointer['kind']=='D04_PREDICTION_PANEL' else 'D02_LATEST_POINTER_V1','date':pointer['date'],
   'as_of':normalized_as_of,'kind':pointer['kind'],'package_version':item['package_version'],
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
def traceback_chain(error):
 tb=error.__traceback__
 while tb:
  yield tb
  tb=tb.tb_next

def main():
 check_config()
 # Scope this maintenance branch to the five approved #239 packet hashes.
 approved={
  '41a1e293161fcfe820acebb502512dc8647e23a9ec71938c068e27543fa14fae',
  '5c82b8bcc16288fb23387da3b04fa3a16a8795029c57780d83b4e4b549c0aa6e',
  '14c62bb8c80b5f631e7bb81a72e9228ffdcf6275ab131aaa0c8822dc55282298',
  '2d2c99d6f3dfaec4fd4aad8a286b90dd0520aa0c9272085b5137e9e11267d61c',
  '0d651190718ab26e4edee43c7f46b2ed26c9118215df74b080c4bef990846bde',
 }
 pending=[item for item in json.loads(ssh('LIST'))['packets']
          if hash_bytes(item['packet_id'].encode()) in approved]
 out=[];started=time.monotonic()
 for item in pending:
  if time.monotonic()-started>480:break
  print(json.dumps({'packet_id':item['packet_id'],'publication_state':'STARTED','package_version':item['package_version']}),flush=True)
  try:
   value=process(item);out.append(value);print(json.dumps(value),flush=True)
  except Exception as e:
   out.append({'packet_id':item.get('packet_id'),'status':'FAILED_RETRY_PENDING','error_type':type(e).__name__,
               'error_code':str(e)[:100] if str(e).startswith(('COMMAND_FAILED_','REMOTE_','DUPLICATE_')) else 'WORKER_STEP_FAILED',
               'failed_line':max((tb.tb_lineno for tb in traceback_chain(e)),default=None)})
 print(json.dumps({'processed':len(out),'results':out},ensure_ascii=False))
 if any(x['status']=='FAILED_RETRY_PENDING' for x in out):raise SystemExit(1)
if __name__=='__main__':main()


