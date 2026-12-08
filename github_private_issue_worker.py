"""Public code-only Actions runner; private Issue body is never logged or stored in repo."""
from __future__ import annotations
from pathlib import Path
import hashlib,json,os,subprocess,tempfile,urllib.request

REPO='wangmian9602-crypto/a-share-research-institute'
OWNER='wangmian9602-crypto'
TITLE='D03_QUERY_REQUEST_V0.1'
SERVER='124.220.28.2'
LIMIT=65536

def canonical(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def get_issues(token):
    issues=[]
    for page in range(1,11):
        url=f'https://api.github.com/repos/{REPO}/issues?state=open&per_page=100&page={page}'
        request=urllib.request.Request(url,headers={
            'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json',
            'X-GitHub-Api-Version':'2022-11-28','User-Agent':'d03-private-issue-bridge'})
        with urllib.request.urlopen(request,timeout=30) as response:
            batch=json.load(response)
        if not isinstance(batch,list):raise RuntimeError('INVALID_ISSUES_API_RESPONSE')
        issues+=batch
        if len(batch)<100:break
    else:raise RuntimeError('ISSUE_SCAN_CAP_REACHED')
    return issues

def allowed(issue):
    if issue.get('pull_request') or issue.get('title')!=TITLE:return None
    if issue.get('user',{}).get('login')!=OWNER:return None
    number=issue.get('number');body=issue.get('body')
    if not isinstance(number,int) or not 1<=number<100000000:return None
    if not isinstance(body,str) or len(body.encode())>LIMIT:return None
    try:data=json.loads(body)
    except json.JSONDecodeError:return None
    if not isinstance(data,dict) or set(data)!={'schema','request'}:
        return None
    if data['schema']!='D03_PRIVATE_ISSUE_REQUEST_V0.1':return None
    req=data['request']
    if not isinstance(req,dict):return None
    if req.get('schema')=='D03_APPROVED_JOB_V0.1':
        if req!={'schema':'D03_APPROVED_JOB_V0.1','job_id':'f44b_06b1'}:return None
    elif req.get('schema')!='D03_QUERY_BATCH_V0.1':return None
    return number,canonical(data)

def submit(number,body,key,known):
    command=['ssh','-i',str(key),'-o','BatchMode=yes',
             '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),
             '-o','ConnectTimeout=12','ubuntu@'+SERVER,'D03_SUBMIT '+str(number)]
    result=subprocess.run(command,input=body,capture_output=True,timeout=45)
    if result.returncode:
        # Do not echo remote stderr: a malformed request could reflect private text.
        raise RuntimeError('D03_SUBMIT_FAILED_'+str(result.returncode))
    receipt=json.loads(result.stdout)
    if receipt.get('issue_number')!=number or receipt.get('sha256')!=hashlib.sha256(body).hexdigest():
        raise RuntimeError('D03_RECEIPT_MISMATCH')
    return receipt['status']

def main():
    token=os.environ.get('D03_PRIVATE_ISSUES_TOKEN')
    sshkey=os.environ.get('D02_BRIDGE_SSH_KEY')
    if not token or not sshkey:raise RuntimeError('REQUIRED_SECRET_NOT_CONFIGURED')
    issues=get_issues(token)
    accepted=[x for issue in issues if (x:=allowed(issue)) is not None]
    with tempfile.TemporaryDirectory(prefix='d03_private_') as directory:
        root=Path(directory);key=root/'key';key.write_text(sshkey);key.chmod(0o600)
        known=root/'known_hosts';known.write_bytes(Path('bridge_known_hosts').read_bytes())
        states=[]
        for number,body in accepted:
            states.append({'issue_number':number,'status':submit(number,body,key,known)})
    print(json.dumps({'scanned_issues':len(issues),'accepted_requests':len(accepted),
                      'submissions':states},sort_keys=True))

if __name__=='__main__':main()

