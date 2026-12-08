"""One-shot synthetic network and rclone-startup timing; logs never contain config."""
from datetime import datetime,timezone
from pathlib import Path
import base64,configparser,hashlib,json,os,subprocess,tempfile,time,urllib.request

def main():
 out={'schema':'D03_ZERO_COST_NETWORK_DIAGNOSTIC_V1','observed_at':datetime.now(timezone.utc).isoformat(),'host':'github_actions','run_id':os.environ.get('GITHUB_RUN_ID'),'public_http':[],'drive_trials':[]}
 for name,url in [('github_api','https://api.github.com/repos/wangmian9602-crypto/a-share-drive-bridge'),('google_drive','https://drive.google.com'),('google_drive_api','https://www.googleapis.com/drive/v3/files?pageSize=1')]:
  for n in range(3):
   p=subprocess.run(['curl','-sS','--connect-timeout','4','--max-time','10','-o','/dev/null','-w','%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download}',url],capture_output=True,text=True,timeout=12)
   out['public_http'].append({'target':name,'trial':n+1,'exit':p.returncode,'http_dns_tcp_tls_ttfb_total_bytes':p.stdout.strip()})
 with tempfile.TemporaryDirectory(prefix='d03_diagnostic_') as d:
  root=Path(d);config=root/'rclone.conf';config.write_bytes(base64.b64decode(os.environ['D02_RCLONE_CONFIG_B64']));config.chmod(0o600)
  cfg=configparser.RawConfigParser();cfg.read(config)
  assert cfg.get('gdrive','root_folder_id')=='1Bqe9Suo6VChCzbjTfz7x1mTmhjfbXHxA'
  def invoke(label,args):
   start=time.monotonic()
   try:
    p=subprocess.run(['rclone','--config',str(config),*args],capture_output=True,timeout=45)
    out['drive_trials'].append({'op':label,'seconds':round(time.monotonic()-start,4),'exit':p.returncode,'response_bytes':len(p.stdout)})
    return p.stdout if p.returncode==0 else None
   except subprocess.TimeoutExpired:
    out['drive_trials'].append({'op':label,'seconds':round(time.monotonic()-start,4),'error':'TimeoutExpired'})
    return None
  remote='gdrive:D03_network_diagnostic_'+os.environ['GITHUB_RUN_ID']
  invoke('mkdir_unique_diagnostic',['mkdir',remote])
  for n in range(3):
   invoke('list_empty_or_synthetic_folder',['lsjson',remote,'--files-only'])
  for size in (4096,262144):
   body=(b'D03 SYNTHETIC NETWORK TEST\n'*(size//27+2))[:size];local=root/('synthetic_'+str(size)+'.txt');local.write_bytes(body)
   name=remote+'/'+local.name
   invoke('upload_'+str(size),['copyto',str(local),name,'--immutable'])
   raw=invoke('download_'+str(size),['cat',name])
   out['drive_trials'].append({'op':'hash_verify_'+str(size),'verified':raw is not None and hashlib.sha256(raw).digest()==hashlib.sha256(body).digest()})
  # An authenticated GitHub API POST sends only synthetic text; it creates no repository asset.
  data=json.dumps({'text':'D03 synthetic connectivity probe','mode':'markdown'}).encode()
  req=urllib.request.Request('https://api.github.com/markdown',data=data,headers={'Authorization':'Bearer '+os.environ['GH_DIAGNOSTIC_TOKEN'],'Content-Type':'application/json','User-Agent':'d03-network-diagnostic'})
  start=time.monotonic()
  try:
   with urllib.request.urlopen(req,timeout=10) as resp:raw=resp.read();code=resp.status
   out['github_synthetic_post']={'http':code,'seconds':round(time.monotonic()-start,4),'upload_bytes':len(data),'download_bytes':len(raw),'repository_file_upload_tested':False}
  except Exception as e:out['github_synthetic_post']={'error_type':type(e).__name__,'seconds':round(time.monotonic()-start,4)}
  out['probe_remote_folder']=remote.split(':',1)[1]
  # Result summary is also immutable; only synthetic data and timing metrics are published.
  result=json.dumps(out,sort_keys=True).encode();path=root/'diagnostic_result.json';path.write_bytes(result)
  invoke('upload_result_summary',['copyto',str(path),remote+'/diagnostic_result.json','--immutable'])
 print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
