"""Poll only server-registered private Drive folders, using existing bridge OAuth.

No permission creation/update, OAuth scope change, repo access, arbitrary command
or client-selected output folder is supported. Run in the existing ephemeral
publisher; credentials remain in that runner and are never returned or logged.
"""
import configparser,hashlib,json,re,tempfile,time,urllib.error,urllib.parse,urllib.request
from pathlib import Path
API='https://www.googleapis.com/drive/v3/files'
def canon(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def token(bridge):
 cfg=configparser.RawConfigParser();cfg.read(bridge.RCLONE_CONFIG)
 return json.loads(cfg.get('gdrive','token'))['access_token']
def api(bridge,url):
 req=urllib.request.Request(url,headers={'Authorization':'Bearer '+token(bridge)})
 try:
  with urllib.request.urlopen(req,timeout=40) as r:return r.read(65537)
 except urllib.error.HTTPError as e:raise RuntimeError('DRIVE_HTTP_'+str(e.code)) from None
def meta(bridge,fid,fields):
 return json.loads(api(bridge,API+'/'+fid+'?'+urllib.parse.urlencode({'fields':fields})))
def profile_preflight(bridge,profile):
 fid=profile['folder_id']
 if not re.fullmatch('[A-Za-z0-9_-]{20,100}',fid):raise ValueError('PROFILE_FOLDER_ID_INVALID')
 bridge.ACTIVE_ROOT_OVERRIDE=fid
 # A read-only rclone operation refreshes its existing OAuth token if needed.
 bridge.rclone('lsjson','gdrive:','--dirs-only','--max-depth','1')
 m=meta(bridge,fid,'id,mimeType,permissions,capabilities,parents')
 if m.get('mimeType')!='application/vnd.google-apps.folder':raise ValueError('PROFILE_FOLDER_REQUIRED')
 permissions=m.get('permissions')
 if not permissions or any(p.get('type')!='user' or p.get('role')!='owner' for p in permissions):
  raise ValueError('PRIVATE_OWNER_ONLY_FOLDER_REQUIRED')
 if m.get('capabilities',{}).get('canAddChildren') is not True:raise ValueError('PROFILE_FOLDER_WRITE_NOT_AUTHORIZED')
 return m
def list_requests(bridge,fid):
 found=[];page=None
 for _ in range(10):
  params={'q':"'"+fid+"' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder'",
   'fields':'nextPageToken,files(id,name,mimeType,size,modifiedTime,parents)','pageSize':100}
  if page:params['pageToken']=page
  response=json.loads(api(bridge,API+'?'+urllib.parse.urlencode(params)))
  for f in response.get('files',[]):
   if re.fullmatch(r'REQUEST_[A-Za-z0-9_-]{1,64}(?:\.json)?',f['name']):found.append(f)
  page=response.get('nextPageToken')
  if not page:return found
 raise RuntimeError('REQUEST_DIRECTORY_PAGINATION_CAP')
def read_request(bridge,item):
 if item['mimeType']=='application/vnd.google-apps.document':
  raw=api(bridge,API+'/'+item['id']+'/export?mimeType=text%2Fplain')
 elif item['mimeType'] in ['application/json','text/plain','application/octet-stream']:
  raw=api(bridge,API+'/'+item['id']+'?alt=media')
 else:raise ValueError('REQUEST_MIME_TYPE_DENIED')
 if len(raw)>65536:raise ValueError('REQUEST_SIZE_CAP')
 latest=meta(bridge,item['id'],'id,parents,modifiedTime')
 if latest.get('parents')!=item.get('parents') or latest.get('modifiedTime')!=item.get('modifiedTime'):
  raise RuntimeError('REQUEST_CHANGED_DURING_READ')
 return raw,json.loads(raw.decode('utf-8-sig'))
def publish(bridge,profile,job,files):
 bridge.ACTIVE_ROOT_OVERRIDE=profile['folder_id'];folder='RESULT_'+job
 bridge.rclone('mkdir','gdrive:'+folder)
 dirs=json.loads(bridge.rclone('lsjson','gdrive:','--dirs-only'))
 matches=[x for x in dirs if x['Name']==folder]
 if len(matches)!=1:raise RuntimeError('RESULT_FOLDER_AMBIGUOUS')
 folderid=matches[0]['ID'];records=[]
 with tempfile.TemporaryDirectory(prefix='external_query_') as tmp:
  for name,body in files.items():
   p=Path(tmp)/name;p.write_bytes(body)
   prior=json.loads(bridge.rclone('lsjson','gdrive:'+folder,'--files-only','--hash'))
   same=[x for x in prior if x['Name']==name]
   if len(same)>1:raise RuntimeError('RESULT_FILE_AMBIGUOUS')
   if same:
    if sha(bridge.rclone('cat','gdrive:'+folder+'/'+name))!=sha(body):raise RuntimeError('RESULT_IMMUTABLE_CONFLICT')
   else:bridge.rclone('copyto',str(p),'gdrive:'+folder+'/'+name)
   actual=json.loads(bridge.rclone('lsjson','gdrive:'+folder,'--files-only','--hash'))
   item=[x for x in actual if x['Name']==name]
   if len(item)!=1:raise RuntimeError('RESULT_FILE_NOT_FOUND')
   back=bridge.rclone('cat','gdrive:'+folder+'/'+name)
   m=meta(bridge,item[0]['ID'],'id,parents,size,sha256Checksum')
   if m.get('parents')!=[folderid] or len(back)!=len(body) or sha(back)!=sha(body) or m.get('sha256Checksum')!=sha(body):
    raise RuntimeError('RESULT_READBACK_SHA_MISMATCH')
   records.append({'name':name,'file_id':item[0]['ID'],'bytes':len(body),'sha256':sha(body)})
 return {'folder_id':folderid,'folder_url':'https://drive.google.com/drive/folders/'+folderid,'files':records,'all_files_verified':True}
def poll(bridge,preflight_only=False):
 profiles=json.loads(bridge.ssh('EXTERNAL_PROFILES'))['profiles'];results=[]
 deadline=time.monotonic()+180;new_jobs=0
 for profile in profiles:
  if time.monotonic()>deadline:break
  started=time.monotonic();pid=profile['profile_id']
  try:
   profile_preflight(bridge,profile)
   if preflight_only:results.append({'profile_id':pid,'status':'AUTHORIZED_WITH_EXISTING_SCOPE'});continue
   entries=list_requests(bridge,profile['folder_id'])
   for item in sorted(entries,key=lambda x:x['modifiedTime'],reverse=True)[:20]:
    if time.monotonic()>deadline or new_jobs>=2:break
    raw,request=read_request(bridge,item);job=sha((item['id']+sha(raw)).encode())[:24]
    bridge.ACTIVE_ROOT_OVERRIDE=profile['folder_id']
    dirs=json.loads(bridge.rclone('lsjson','gdrive:','--dirs-only'))
    done=[x for x in dirs if x['Name']=='RESULT_'+job]
    if len(done)==1:
     files=json.loads(bridge.rclone('lsjson','gdrive:RESULT_'+job,'--files-only'))
     if any(x['Name']=='receipt.json' for x in files):
      results.append({'profile_id':pid,'job':job,'status':'EXISTING_VERIFIED_RESULT'});continue
    response=json.loads(bridge.ssh('EXTERNAL_QUERY '+pid,canon(request)))
    body=canon(response)
    if len(body)>240000:raise RuntimeError('BOUNDED_RESULT_CAP')
    manifest={'schema':'EXTERNAL_DRIVE_QUERY_MANIFEST_V0.1','profile_id':pid,'request_file_id':item['id'],
      'raw_request_sha256':sha(raw),'canonical_request_sha256':sha(canon(request)),
      'result_sha256':sha(body),'result_bytes':len(body),'status':response.get('status'),
      'worker_code_sha256':sha(Path(__file__).read_bytes()),'server_policy_sha256':response.get('server_policy_sha256'),
      'server_metrics':response.get('metrics'),'source_request_modified_time':item['modifiedTime'],
      'identity_boundary':'server-registered folder; same Google owner does not prove separate model identity'}
    receipt=publish(bridge,profile,job,{'request.json':raw,'result.json':body,'manifest.json':canon(manifest)})
    publish(bridge,profile,job,{'receipt.json':canon(receipt)})
    new_jobs+=1
    results.append({'profile_id':pid,'job':job,'status':'PUBLISHED_AND_READBACK_VERIFIED','file_count':3,
                    'elapsed_seconds':round(time.monotonic()-started,3)})
  except Exception as e:
   results.append({'profile_id':pid,'status':'BLOCKED','error_code':str(e) if re.fullmatch('[A-Z0-9_]{3,100}',str(e)) else type(e).__name__})
  finally:bridge.ACTIVE_ROOT_OVERRIDE=None
 return {'schema':'EXTERNAL_DRIVE_POLL_V0.1','results':results,'external_researcher_acceptance':'REQUIRES_ACTUAL_CLAUDE_THEN_GEMINI_SUBMISSION_AND_READBACK'}
