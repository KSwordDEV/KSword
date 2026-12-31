"""Resume the update package using independently resumable byte ranges."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import requests
from fetch_viewer_update_package import URL, EXPECTED, SIZE, ROOT

def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    final = ROOT / 'Windows11.0-KB5101682-x64.msu'
    prefix = ROOT / 'Windows11.0-KB5101682-x64.msu.part'
    manifest = ROOT / 'KB5101682-ranges.json'
    if final.is_file():
        with final.open('rb') as source:
            if final.stat().st_size == SIZE and hashlib.file_digest(source, 'sha256').hexdigest() == EXPECTED:
                print('already verified', final, flush=True)
                return
        raise ValueError('existing final package is not the expected file')
    if manifest.exists():
        plan = json.loads(manifest.read_text(encoding='utf-8'))
        if prefix.stat().st_size != plan['prefixSize']:
            raise ValueError('prefix changed after range plan was frozen')
    else:
        start = prefix.stat().st_size if prefix.exists() else 0
        if not 0 <= start < SIZE:
            raise ValueError('unexpected prefix size')
        stride = (SIZE - start + 15) // 16
        ranges = [{'start': p, 'end': min(p + stride, SIZE) - 1} for p in range(start, SIZE, stride)]
        plan = {'prefixSize': start, 'ranges': ranges}
        manifest.write_text(json.dumps(plan, indent=2), encoding='utf-8')
    def fetch(job):
        index, item = job
        dest = ROOT / f'KB5101682-range-{index:02d}.part'
        length = item['end'] - item['start'] + 1
        have = dest.stat().st_size if dest.exists() else 0
        if have > length:
            raise ValueError(f'range {index} exceeds expected length')
        if have < length:
            start = item['start'] + have
            with requests.get(URL, headers={'Range': f"bytes={start}-{item['end']}"}, stream=True,
                              timeout=(30, 120)) as response:
                response.raise_for_status()
                if response.status_code != 206 or not response.headers.get('Content-Range','').startswith(f'bytes {start}-{item["end"]}/'):
                    raise ValueError(f'invalid range response {index}')
                with dest.open('ab' if have else 'wb') as output:
                    for block in response.iter_content(1024*1024):
                        if block:
                            output.write(block)
        if dest.stat().st_size != length:
            raise ValueError(f'incomplete range {index}')
        print('range complete', index + 1, '/', len(plan['ranges']), flush=True)
        return dest
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        parts = list(pool.map(fetch, enumerate(plan['ranges'])))
    assembling = ROOT / 'Windows11.0-KB5101682-x64.msu.assembling'
    sha = hashlib.sha256()
    with assembling.open('wb') as output:
        for part in [prefix, *parts]:
            if not part.exists() and part == prefix and plan['prefixSize'] == 0:
                continue
            with part.open('rb') as source:
                for block in iter(lambda: source.read(4*1024*1024), b''):
                    output.write(block)
                    sha.update(block)
    if assembling.stat().st_size != SIZE or sha.hexdigest() != EXPECTED:
        raise ValueError('assembled package SHA256 or size mismatch')
    os.replace(assembling, final)
    print('verified',final,'sha256',sha.hexdigest(),flush=True)

if __name__ == '__main__':
    main()
