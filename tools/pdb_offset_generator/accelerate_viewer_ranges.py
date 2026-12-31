"""Subdivide unfinished persisted ranges without changing completed data."""
import concurrent.futures
import json
import os
from pathlib import Path
import requests

root = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages\KB5101683')
name = 'Windows11.0-KB5101683-x64.msu'
manifest = json.loads(Path('tools/pdb_offset_generator/uup-26220.9022-links.json').read_text(encoding='utf-8'))
url = manifest['response']['files'][name]['url']
plan = json.loads((root / 'ranges.json').read_text(encoding='utf-8'))
subplan_path = root / 'subranges.json'
if subplan_path.exists():
    jobs = json.loads(subplan_path.read_text(encoding='utf-8'))
else:
    jobs = []
    for i, span in enumerate(plan['ranges']):
        path = root / f'range-{i:02d}.part'
        length = span['end'] - span['start'] + 1
        have = path.stat().st_size if path.exists() else 0
        if have >= length:
            continue
        stride = max(1, (length-have+7)//8)
        subs = [{'start': p, 'end': min(p+stride, span['end']+1)-1} for p in range(span['start']+have, span['end']+1, stride)]
        jobs.append({'index': i, 'base': have, 'length': length, 'subs': subs})
    subplan_path.write_text(json.dumps(jobs, indent=2), encoding='utf-8')
tasks = [(job, j, span) for job in jobs for j, span in enumerate(job['subs'])]
def download(task):
    job, j, span = task
    path = root / f"range-{job['index']:02d}.sub-{j:02d}.part"
    length = span['end']-span['start']+1
    have = path.stat().st_size if path.exists() else 0
    if have > length:
        raise ValueError('Subrange longer than expected')
    if have < length:
        start = span['start']+have
        with requests.get(url, headers={'Range': f"bytes={start}-{span['end']}"}, stream=True, timeout=(30,120)) as response:
            response.raise_for_status()
            if response.status_code != 206 or not response.headers.get('Content-Range','').startswith(f"bytes {start}-{span['end']}/"):
                raise ValueError('Invalid subrange response')
            with path.open('ab' if have else 'wb') as f:
                for data in response.iter_content(1024*1024):
                    if data:
                        f.write(data)
    if path.stat().st_size != length:
        raise ValueError('Incomplete subrange')
    print('subrange complete',job['index'],j,flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    list(pool.map(download, tasks))
for job in jobs:
    original = root / f"range-{job['index']:02d}.part"
    if original.stat().st_size == job['length']:
        continue
    if original.stat().st_size != job['base']:
        raise ValueError('Original range changed during subdivision')
    temp = root / f"range-{job['index']:02d}.assembling"
    with temp.open('wb') as out:
        for path in [original, *(root / f"range-{job['index']:02d}.sub-{j:02d}.part" for j in range(len(job['subs'])) )]:
            with path.open('rb') as src:
                for block in iter(lambda: src.read(4*1024*1024), b''):
                    out.write(block)
    if temp.stat().st_size != job['length']:
        raise ValueError('Reassembled range length mismatch')
    os.replace(temp, original)
    print('range assembled', job['index'], flush=True)
