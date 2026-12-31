"""Match staged PEs to candidate hashes and acquire symbols concurrently."""
import argparse
import concurrent.futures
import csv
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
import pefile
from acquire_viewer_candidates import ROOT, WORK, process

parser = argparse.ArgumentParser()
parser.add_argument('roots', nargs='+', type=Path)
parser.add_argument('--workers', type=int, default=16)
parser.add_argument('--skip-resolved', action='store_true', help='reuse valid successful receipts awaiting matrix merge')
args = parser.parse_args()
if args.workers < 1:
    raise ValueError('workers must be positive')
items = json.loads((WORK/'candidates.json').read_text(encoding='utf-8'))['candidates']
with (ROOT/'matrix/kernel-module-matrix.csv').open(encoding='utf-8-sig',newline='') as f:
    present = {(r['module'].lower(),r['actualSha256'].lower()) for r in csv.DictReader(f)}
wanted = {(x['module'],x['sha256']):x for x in items if (x['module'],x['sha256']) not in present}
names = {x[0] for x in wanted}
matches = {}
for root in args.roots:
    for directory, _, files in os.walk(root):
        for name in files:
            module = name.lower()
            if module not in names:
                continue
            path = Path(directory)/name
            with path.open('rb') as f:
                digest = hashlib.file_digest(f,'sha256').hexdigest()
            key = module,digest
            if key in wanted and key not in matches:
                if args.skip_resolved:
                    receipt = WORK/'receipts'/key[0]/(key[1]+'.json')
                    if receipt.is_file():
                        record = json.loads(receipt.read_text(encoding='utf-8'))
                        if record.get('status') in ('complete','pe-only') and record.get('actualSha256') == key[1] and Path(record.get('pePath','')).is_file():
                            continue
                matches[key] = path
print('exact candidates',len(matches),flush=True)
def acquire(job):
    key,path = job
    item = wanted[key]
    image = pefile.PE(str(path),fast_load=True)
    try:
        info = {**item['fileInfo'],'virtualSize':image.OPTIONAL_HEADER.SizeOfImage}
        if info.get('timestamp') is None:
            info['timestamp'] = image.FILE_HEADER.TimeDateStamp
    finally:
        image.close()
    status = process({**item,'fileInfo':info},local_path=path)
    print('matched',key[0],item['version'],status,flush=True)
    return status
with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
    counts = Counter(pool.map(acquire,matches.items()))
print('finished',dict(counts),flush=True)
