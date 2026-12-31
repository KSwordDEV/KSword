"""Recover exact missing corpus candidates from existing Windows component files."""
import csv
import argparse
import hashlib
import json
import os
from collections import defaultdict, Counter
from pathlib import Path
import pefile
from acquire_viewer_candidates import ROOT, WORK, process

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', default=r'C:\Windows\WinSxS')
    args = parser.parse_args()
    items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    with (ROOT / 'matrix' / 'kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as stream:
        present = {(r['module'].lower(), r['actualSha256'].lower()) for r in csv.DictReader(stream)}
    wanted = defaultdict(list)
    unknown_size = defaultdict(list)
    for item in items:
        if (item['module'],item['sha256']) in present:
            continue
        if item['fileInfo'].get('size'):
            wanted[(item['module'], int(item['fileInfo']['size']))].append(item)
        else:
            unknown_size[item['module']].append(item)
    names = {module for module, _ in wanted} | set(unknown_size)
    counts = Counter(); found = set()
    for directory, _, files in os.walk(args.root, onerror=lambda _: counts.update(['accessError'])):
        for name in files:
            module = name.lower()
            if module not in names:
                continue
            path = Path(directory) / name
            try:
                group = wanted.get((module, path.stat().st_size), []) + unknown_size.get(module, [])
                if not group:
                    continue
                counts['sizeMatches'] += 1
                with path.open('rb') as source:
                    sha = hashlib.file_digest(source, 'sha256').hexdigest()
                for item in group:
                    if item['sha256'] != sha or (module,sha) in found:
                        continue
                    found.add((module,sha))
                    image = pefile.PE(str(path), fast_load=True)
                    try:
                        info = {**item['fileInfo'], 'virtualSize': image.OPTIONAL_HEADER.SizeOfImage}
                        if info.get('timestamp') is None:
                            info['timestamp'] = image.FILE_HEADER.TimeDateStamp
                    finally:
                        image.close()
                    status = process({**item, 'fileInfo':info}, local_path=path)
                    counts[status] += 1
                    print('matched',module,item['version'],status,flush=True)
            except (OSError, ValueError, pefile.PEFormatError) as exc:
                counts[type(exc).__name__] += 1
    print('finished',dict(counts),'exact',len(found),flush=True)

if __name__ == '__main__':
    main()
