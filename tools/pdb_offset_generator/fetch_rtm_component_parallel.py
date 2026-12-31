"""Resume a partial RTM package with parallel verified byte ranges."""
import concurrent.futures
import argparse
import hashlib
import json
import os
from pathlib import Path
import requests

parser = argparse.ArgumentParser()
parser.add_argument('--manifest', default='tools/pdb_offset_generator/uup-26100.1-links.json')
parser.add_argument('--name', default='Microsoft-Windows-Client-Desktop-Required-Package.ESD')
parser.add_argument('--directory', default=r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages\rtm-26100.1')
args = parser.parse_args()
data = json.loads(Path(args.manifest).read_text(encoding='utf-8'))
name = args.name
item = data['response']['files'][name]
root = Path(args.directory)
root.mkdir(parents=True, exist_ok=True)
final, prefix, manifest = root / name, root / (name + '.part'), root / 'ranges.json'
size, expected = int(item['size']), item['sha256'].lower()
if final.exists():
    with final.open('rb') as f:
        if final.stat().st_size != size or hashlib.file_digest(f, 'sha256').hexdigest() != expected:
            raise ValueError('Existing final package failed verification')
    print('already verified', final, flush=True)
    raise SystemExit
if manifest.exists():
    plan = json.loads(manifest.read_text(encoding='utf-8'))
    if (prefix.stat().st_size if prefix.exists() else 0) != plan['prefixSize']:
        raise ValueError('Prefix size changed')
else:
    start = prefix.stat().st_size if prefix.exists() else 0
    if start > size:
        raise ValueError('Prefix exceeds expected length')
    stride = max(1, (size - start + 15) // 16)
    plan = {'prefixSize': start, 'ranges': [{'start': p, 'end': min(p+stride, size)-1} for p in range(start, size, stride)]}
    manifest.write_text(json.dumps(plan, indent=2), encoding='utf-8')
def fetch(job):
    i, span = job
    path = root / f'range-{i:02d}.part'
    length = span['end'] - span['start'] + 1
    have = path.stat().st_size if path.exists() else 0
    if have > length:
        raise ValueError('Range exceeds expected length')
    attempts = 0
    while have < length:
        start = span['start'] + have
        try:
            with requests.get(item['url'], headers={'Range': f"bytes={start}-{span['end']}"}, stream=True, timeout=(30, 120)) as r:
                r.raise_for_status()
                if r.status_code != 206 or not r.headers.get('Content-Range', '').startswith(f"bytes {start}-{span['end']}/"):
                    raise ValueError('Invalid range response')
                with path.open('ab' if have else 'wb') as out:
                    for chunk in r.iter_content(1024*1024):
                        if chunk:
                            out.write(chunk)
        except requests.RequestException as exc:
            if isinstance(exc, requests.HTTPError) and exc.response is not None and exc.response.status_code not in (408, 429, 500, 502, 503, 504):
                raise
            attempts += 1
            if attempts >= 10:
                raise
            print('range retry',i+1,'attempt',attempts,type(exc).__name__,flush=True)
        have = path.stat().st_size if path.exists() else 0
        if have > length:
            raise ValueError('Range exceeds expected length')
    if path.stat().st_size != length:
        raise ValueError('Incomplete range')
    print('range complete', i+1, '/', len(plan['ranges']), flush=True)
    return path
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    parts = list(pool.map(fetch, enumerate(plan['ranges'])))
assembling = root / (name + '.assembling')
sha = hashlib.sha256()
with assembling.open('wb') as out:
    for path in [prefix, *parts]:
        if not path.exists() and path == prefix and not plan['prefixSize']:
            continue
        with path.open('rb') as f:
            for chunk in iter(lambda: f.read(4*1024*1024), b''):
                out.write(chunk)
                sha.update(chunk)
if assembling.stat().st_size != size or sha.hexdigest() != expected:
    raise ValueError('Assembled package failed size or SHA256 verification')
os.replace(assembling, final)
print('verified', final, 'sha256', sha.hexdigest(), flush=True)
