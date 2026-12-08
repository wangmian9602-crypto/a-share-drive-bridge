"""Bounded Tokyo D03 trial: existing query engine, immutable result, direct Drive.

The caller must already be authenticated. This script is not a public endpoint.
No query text is interpreted as SQL or a shell command.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path('/srv/a-share-research')
CODE = ROOT / 'code/d03_v04/query_bridge.py'
CREDS = Path('/etc/a-share-research/credentials/drive_dedicated.json')
STATE = ROOT / 'derived/d03_tokyo_trial'
MAX_INPUT = 65536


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


def request(method, url, token, body=None, content_type=None):
    headers = {'Authorization': 'Bearer ' + token}
    if content_type:
        headers['Content-Type'] = content_type
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(
                    url, data=body, headers=headers, method=method), timeout=40) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise RuntimeError('DRIVE_HTTP_' + str(error.code)) from None
            time.sleep(2 ** attempt)


def token():
    credential = json.loads(CREDS.read_text())
    data = urllib.parse.urlencode({
        'client_id': credential['client_id'],
        'client_secret': credential['client_secret'],
        'refresh_token': credential['refresh_token'],
        'grant_type': 'refresh_token',
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(
            'https://oauth2.googleapis.com/token', data=data), timeout=30) as response:
        return json.load(response)['access_token']


def children(parent, name, access_token):
    query = urllib.parse.urlencode({
        'q': f"'{parent}' in parents and name = '{name}' and trashed = false",
        'fields': 'nextPageToken,files(id,name,parents,size,sha256Checksum,webViewLink,mimeType)',
        'pageSize': 100,
    })
    found = json.loads(request('GET',
        'https://www.googleapis.com/drive/v3/files?' + query, access_token))
    if found.get('nextPageToken') or len(found.get('files', [])) > 1:
        raise RuntimeError('DUPLICATE_OR_TRUNCATED_DRIVE_NAME')
    return found.get('files', [])


def verify_file(fid, name, parent, body, access_token):
    meta = json.loads(request('GET',
        'https://www.googleapis.com/drive/v3/files/' + fid +
        '?fields=id,name,parents,size,sha256Checksum,webViewLink', access_token))
    back = request('GET', 'https://www.googleapis.com/drive/v3/files/' + fid +
                   '?alt=media', access_token)
    if (meta['name'] != name or meta['parents'] != [parent] or
            int(meta['size']) != len(body) or digest(back) != digest(body) or
            meta.get('sha256Checksum') != digest(body)):
        raise RuntimeError('DRIVE_READBACK_MISMATCH')
    return {'name': name, 'file_id': fid, 'bytes': len(body),
            'sha256': digest(body), 'verified': True}


def publish(job, files, access_token):
    parent = os.environ.get('D03_DRIVE_PARENT_ID', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,100}', parent):
        raise ValueError('INVALID_DRIVE_PARENT_ID')
    issue = os.environ.get('D03_ISSUE_NUMBER', '')
    if issue and not re.fullmatch(r'[1-9][0-9]{0,7}', issue):
        raise ValueError('INVALID_ISSUE_NUMBER')
    folder_name = ('D03_TOKYO_ISSUE_' + issue + '_' if issue else 'D03_TOKYO_TRIAL_') + job
    existing = children(parent, folder_name, access_token)
    folder = existing[0] if existing else json.loads(request('POST',
        'https://www.googleapis.com/drive/v3/files?fields=id,name,parents,webViewLink,mimeType',
        access_token, canonical({'name': folder_name, 'parents': [parent],
             'mimeType': 'application/vnd.google-apps.folder'}), 'application/json'))
    assert folder['parents'] == [parent] and folder['name'] == folder_name
    assert folder['mimeType'] == 'application/vnd.google-apps.folder'
    records = []
    for name, body in files.items():
        prior = children(folder['id'], name, access_token)
        if prior:
            records.append(verify_file(prior[0]['id'], name, folder['id'], body, access_token))
            continue
        boundary = 'd03' + os.urandom(12).hex()
        metadata = canonical({'name': name, 'parents': [folder['id']],
                              'appProperties': {'sha256': digest(body), 'job': job}})
        payload = (('--' + boundary + '\r\nContent-Type: application/json; charset=UTF-8'
                    '\r\n\r\n').encode() + metadata +
                   ('\r\n--' + boundary + '\r\nContent-Type: application/octet-stream'
                    '\r\n\r\n').encode() + body +
                   ('\r\n--' + boundary + '--\r\n').encode())
        uploaded = json.loads(request('POST',
            'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id',
            access_token, payload, 'multipart/related; boundary=' + boundary))
        fid = uploaded['id']
        records.append(verify_file(fid, name, folder['id'], body, access_token))
    return {'folder_id': folder['id'], 'folder_url': folder.get('webViewLink'),
            'files': records}


def stable(value):
    if isinstance(value, dict):
        return {key: stable(item) for key, item in value.items()
                if key not in ('cache_hit', 'generated_at')}
    if isinstance(value, list):
        return [stable(item) for item in value]
    return value


def main():
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError('REQUEST_TOO_LARGE')
    payload = json.loads(raw)
    if set(payload) != {'schema', 'requests'} or payload['schema'] != 'D03_QUERY_BATCH_V0.1':
        raise ValueError('INVALID_REQUEST_SCHEMA')
    spec = importlib.util.spec_from_file_location('d03_query_bridge', CODE)
    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)
    request_hash = digest(canonical(payload))
    started = time.monotonic()
    result = stable(engine.execute(payload))
    compute_seconds = round(time.monotonic() - started, 4)
    result_body = canonical(result)
    if len(result_body) > 1_000_000:
        raise ValueError('RESULT_TOO_LARGE')
    versions = [{'id': item['id'], 'status': item['status'],
                 'data_version': (item.get('result') or {}).get('metadata', {}).get('data_version'),
                 'source_sha256': (item.get('result') or {}).get('metadata', {}).get('source_sha256'),
                 'code_sha256': (item.get('result') or {}).get('metadata', {}).get('code_sha256')}
                for item in result['requests']]
    engine_sha = digest(CODE.read_bytes())
    job = 'J' + digest(canonical({'request': request_hash, 'engine': engine_sha,
                                'versions': versions}))[:16]
    home = STATE / job
    home.mkdir(parents=True, exist_ok=True)
    status_path = home / 'status.json'
    if status_path.exists():
        prior = json.loads(status_path.read_text())
        if prior['request_sha256'] != request_hash:
            raise RuntimeError('JOB_HASH_CONFLICT')
        if prior['status'] == 'PUBLISHED':
            return {'job': job, 'status': 'PUBLISHED', 'cache_hit': True,
                    'publication': prior['publication']}
    atomic(status_path, canonical({'job': job, 'status': 'RUNNING',
                                   'request_sha256': request_hash}))
    manifest_path = home / 'manifest.json'
    result_path = home / 'research_brief.json'
    if manifest_path.exists() or result_path.exists():
        if not (manifest_path.exists() and result_path.exists()):
            raise RuntimeError('INCOMPLETE_LOCAL_RESULT')
        manifest = json.loads(manifest_path.read_text())
        if (manifest['job'] != job or manifest['request_sha256'] != request_hash or
                manifest['code_sha256'] != engine_sha or
                manifest['source_versions'] != versions or
                result_path.read_bytes() != result_body):
            raise RuntimeError('IMMUTABLE_RESULT_CONFLICT')
        files = {'research_brief.json': result_path.read_bytes(),
                 'manifest.json': manifest_path.read_bytes()}
    else:
        # The root-owned audit directory stays private. A verified, single-file
        # attestation is copied into the d03-readable research state directory.
        progress_path = ROOT / 'derived/d03_tokyo_trial/replica_progress_verified.json'
        complete = (progress_path.is_file() and
                    json.loads(progress_path.read_text()).get('stage') == 'VERIFIED')
        manifest = {'schema': 'D03_TOKYO_TRIAL_V0.2', 'job': job,
                    'request_sha256': request_hash, 'result_sha256': digest(result_body),
                    'code_sha256': engine_sha, 'compute_seconds': compute_seconds,
                    'source_versions': versions, 'source_subset_complete': complete,
                    'not_formal_researcher_acceptance': True}
        files = {'research_brief.json': result_body,
                 'manifest.json': canonical(manifest)}
        with result_path.open('xb') as output:
            output.write(files['research_brief.json'])
        with manifest_path.open('xb') as output:
            output.write(files['manifest.json'])
    access_token = token()
    publication = publish(job, files, access_token)
    status = {'job': job, 'status': 'PUBLISHED', 'request_sha256': request_hash,
              'compute_seconds': compute_seconds, 'publication': publication}
    atomic(status_path, canonical(status))
    return status


if __name__ == '__main__':
    print(json.dumps(main(), ensure_ascii=False))

