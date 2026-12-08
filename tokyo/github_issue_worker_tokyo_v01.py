"""Poll one private GitHub Issue repo, run bounded D03 queries, publish to Drive.

No inbound port, shell from issue body, repository write permission or database
write permission is required.  The repository token is read from a service-owned
credential file and is never logged.  This is a Tokyo trial, not a production
cutover of the domestic D03 bridge.
"""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile
import urllib.request

ROOT = Path('/srv/a-share-research')
PYTHON = ROOT / 'runtime312/bin/python'
RUNNER = ROOT / 'code/d03_tokyo_v01/tokyo_trial_runner_v02.py'
STATE = ROOT / 'derived/d03_tokyo_issues'
TOKEN_FILE = Path('/etc/a-share-research/credentials/github_issues_read')
REPO = 'wangmian9602-crypto/a-share-research-institute'
OWNER = 'wangmian9602-crypto'
TITLE = 'D03_TOKYO_QUERY_REQUEST_V0.1'
MAX_BODY = 65536
MAX_PAGES = 5
MAX_PER_RUN = 20
MIN_ISSUE = 10


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode()


def digest(body):
    return hashlib.sha256(body).hexdigest()


def atomic(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def load_runner():
    spec = importlib.util.spec_from_file_location('tokyo_trial_runner_v02', RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def get_issues():
    meta = TOKEN_FILE.stat()
    if meta.st_mode & 0o077 or meta.st_uid != os.getuid():
        raise RuntimeError('GITHUB_TOKEN_FILE_PERMISSIONS')
    token = TOKEN_FILE.read_text().strip()
    if not token:
        raise RuntimeError('GITHUB_TOKEN_EMPTY')
    issues = []
    for page in range(1, MAX_PAGES + 1):
        url = (f'https://api.github.com/repos/{REPO}/issues?state=open&'
               f'per_page=100&page={page}&sort=created&direction=asc')
        headers = {'Authorization': 'Bearer ' + token,
                   'Accept': 'application/vnd.github+json',
                   'X-GitHub-Api-Version': '2022-11-28',
                   'User-Agent': 'd03-tokyo-readonly-issue-worker'}
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                    timeout=25) as response:
            batch = json.load(response)
        if not isinstance(batch, list):
            raise RuntimeError('INVALID_GITHUB_RESPONSE')
        issues.extend(batch)
        if len(batch) < 100:
            break
    else:
        raise RuntimeError('GITHUB_ISSUE_SCAN_CAP_REACHED')
    return issues


def accepted(issue):
    if issue.get('pull_request') or issue.get('title') != TITLE:
        return None
    if issue.get('user', {}).get('login') != OWNER:
        return None
    number = issue.get('number')
    body = issue.get('body')
    if not isinstance(number, int) or number < MIN_ISSUE or number >= 100000000:
        return None
    if not isinstance(body, str) or len(body.encode()) > MAX_BODY:
        return None
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    if (not isinstance(data, dict) or set(data) != {'schema', 'request'} or
            data['schema'] != 'D03_PRIVATE_ISSUE_REQUEST_V0.1' or
            not isinstance(data['request'], dict) or
            data['request'].get('schema') != 'D03_QUERY_BATCH_V0.1'):
        return None
    return number, canonical(data)


def stage(number, stage_name, item):
    path = STATE / str(number) / ('status_' + stage_name + '.json')
    body = canonical(item)
    if path.exists():
        if path.read_bytes() != body:
            raise RuntimeError('IMMUTABLE_STAGE_CONFLICT')
    else:
        with path.open('xb') as output:
            output.write(body)
    return path


def reconcile_stages(number, runner):
    home = STATE / str(number)
    os.environ['D03_ISSUE_NUMBER'] = str(number)
    receipt_path = home / 'stage_receipts.json'
    receipts = json.loads(receipt_path.read_text()) if receipt_path.exists() else {}
    published = []
    for path in sorted(home.glob('status_*.json')):
        body = path.read_bytes()
        prior = receipts.get(path.name)
        if prior and prior['sha256'] == digest(body):
            continue
        token = runner.token()
        receipt = runner.publish('STATUS', {path.name: body}, token)
        receipts[path.name] = {'sha256': digest(body),
                               'folder_url': receipt['folder_url'],
                               'file_id': receipt['files'][0]['file_id']}
        atomic(receipt_path, canonical(receipts))
        published.append(path.name)
    return published


def process(number, body, runner):
    home = STATE / str(number)
    home.mkdir(parents=True, exist_ok=True)
    status = home / 'state.json'
    request_hash = digest(body)
    prior = json.loads(status.read_text()) if status.exists() else {}
    if prior and prior['issue_body_sha256'] != request_hash:
        raise RuntimeError('ISSUE_BODY_CHANGED')
    if prior.get('state') == 'PUBLISHED':
        return {'issue_number': number, 'state': 'PUBLISHED', 'cache_hit': True}
    attempts = int(prior.get('attempts', 0))
    if attempts >= 3:
        return {'issue_number': number, 'state': 'FAILED_MAX_RETRIES'}
    now = datetime.now(timezone.utc).isoformat()
    if not prior:
        stage(number, 'RECEIVED', {'issue_number': number, 'state': 'RECEIVED',
                                   'issue_body_sha256': request_hash, 'at': now})
    running = {'issue_number': number, 'state': 'RUNNING',
               'issue_body_sha256': request_hash, 'attempts': attempts + 1,
               'started_at': now}
    atomic(status, canonical(running))
    stage(number, f'RUNNING_{attempts + 1}', running)
    try:
        reconcile_stages(number, runner)
    except Exception:
        pass  # The research calculation must not depend on status transport.
    request = json.loads(body)['request']
    env = os.environ.copy()
    env['D03_ISSUE_NUMBER'] = str(number)
    try:
        result = subprocess.run([str(PYTHON), str(RUNNER)], input=canonical(request),
                                capture_output=True, timeout=240, env=env)
    except Exception as error:
        ended = datetime.now(timezone.utc).isoformat()
        failed = {**running, 'state': 'FAILED_RETRYABLE' if attempts < 2 else 'FAILED',
                  'ended_at': ended, 'error_type': type(error).__name__}
        atomic(status, canonical(failed))
        stage(number, f'FAILED_{attempts + 1}', failed)
        return {'issue_number': number, 'state': failed['state']}
    ended = datetime.now(timezone.utc).isoformat()
    if result.returncode:
        failed = {**running, 'state': 'FAILED_RETRYABLE' if attempts < 2 else 'FAILED',
                  'ended_at': ended, 'error_type': 'RUNNER_EXIT_' + str(result.returncode)}
        atomic(status, canonical(failed))
        stage(number, f'FAILED_{attempts + 1}', failed)
        return {'issue_number': number, 'state': failed['state']}
    outcome = json.loads(result.stdout)
    if outcome.get('status') != 'PUBLISHED':
        raise RuntimeError('RUNNER_NO_PUBLICATION')
    published = {**running, 'state': 'PUBLISHED', 'ended_at': ended,
                 'job': outcome['job'], 'folder_url': outcome['publication']['folder_url'],
                 'result_files': outcome['publication']['files']}
    atomic(status, canonical(published))
    stage(number, 'PUBLISHED', published)
    return {'issue_number': number, 'state': 'PUBLISHED', 'job': outcome['job'],
            'folder_url': outcome['publication']['folder_url']}


def main():
    if os.getuid() != pwd.getpwnam('d03').pw_uid:
        raise RuntimeError('MUST_RUN_AS_D03')
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,100}',
                        os.environ.get('D03_DRIVE_PARENT_ID', '')):
        raise RuntimeError('DRIVE_PARENT_NOT_CONFIGURED')
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / 'worker.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        runner = load_runner()
        valid = [entry for issue in get_issues()
                 if (entry := accepted(issue)) is not None]
        outcomes = []
        candidates = []
        for number, body in valid:
            home = STATE / str(number)
            status = home / 'state.json'
            receipts = home / 'stage_receipts.json'
            stage_files = list(home.glob('status_*.json')) if home.exists() else []
            known = json.loads(receipts.read_text()) if receipts.exists() else {}
            done = (status.exists() and
                    json.loads(status.read_text()).get('state') in ('PUBLISHED', 'FAILED') and
                    all(p.name in known for p in stage_files))
            if not done:
                candidates.append((number, body))
        for number, body in candidates[:MAX_PER_RUN]:
            try:
                result = process(number, body, runner)
                stages = reconcile_stages(number, runner)
                outcomes.append({**result, 'new_status_stages_verified': len(stages)})
            except Exception as error:
                outcomes.append({'issue_number': number, 'state': 'ERROR',
                                 'error_type': type(error).__name__})
        return {'repo': REPO, 'scanned_valid': len(valid),
                'processed': len(outcomes), 'outcomes': outcomes}


if __name__ == '__main__':
    print(json.dumps(main(), ensure_ascii=False, sort_keys=True))

