"""Fetch and verify the original 26100.1 desktop component package."""
import hashlib
import json
import os
from pathlib import Path
import requests

manifest = json.loads(Path('tools/pdb_offset_generator/uup-26100.1-links.json').read_text(encoding='utf-8'))
name = 'Microsoft-Windows-Client-Desktop-Required-Package.ESD'
item = manifest['response']['files'][name]
root = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages\rtm-26100.1')
root.mkdir(parents=True, exist_ok=True)
dest = root / name
part = dest.with_suffix(dest.suffix + '.part')
expected, size = item['sha256'].lower(), int(item['size'])
if dest.exists():
    with dest.open('rb') as f:
        if dest.stat().st_size == size and hashlib.file_digest(f, 'sha256').hexdigest() == expected:
            print('already verified', dest, flush=True)
            raise SystemExit
    raise ValueError('Existing package failed hash verification')
start = part.stat().st_size if part.exists() else 0
if start > size:
    raise ValueError('Partial package exceeds expected size')
if start < size:
    headers = {'Range': f'bytes={start}-'} if start else {}
    with requests.get(item['url'], headers=headers, stream=True, timeout=(30, 120)) as r:
        r.raise_for_status()
        if start and (r.status_code != 206 or not r.headers.get('Content-Range', '').startswith(f'bytes {start}-')):
            raise ValueError('Server did not honor resume range')
        with part.open('ab' if start else 'wb') as out:
            for chunk in r.iter_content(1024*1024):
                if chunk:
                    out.write(chunk)
with part.open('rb') as f:
    actual = hashlib.file_digest(f, 'sha256').hexdigest()
if part.stat().st_size != size or actual != expected:
    raise ValueError('Downloaded component package failed size or SHA256 check')
os.replace(part, dest)
print('verified', dest, 'sha256', actual, flush=True)
