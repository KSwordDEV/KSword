"""Fetch and verify only indexed PSF payloads for existing matrix modules."""
import argparse
import concurrent.futures
import hashlib
import json
import ntpath
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import requests

parser = argparse.ArgumentParser()
parser.add_argument('--package', required=True)
parser.add_argument('--manifest', type=Path, required=True)
parser.add_argument('--name', required=True)
args = parser.parse_args()
work = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge')
source = work / 'packages' / args.package
dest = work / 'packages' / (args.package + '-targeted')
names = {x['module'].lower() for x in json.loads((work / 'candidates.json').read_text(encoding='utf-8'))['candidates']}
item = json.loads(args.manifest.read_text(encoding='utf-8'))['response']['files'][args.name]
ns = '{urn:ContainerIndex}'
tree = ET.parse(source / 'metadata' / 'express.psf.cix.xml')
files = tree.getroot().find(ns + 'Files')
selected = []
for entry in list(files):
    name = entry.get('name', '')
    src = entry.find('.//' + ns + 'Source')
    if (name.startswith('amd64_') and ntpath.basename(name).lower() in names
            and ntpath.basename(ntpath.dirname(name)) == 'f'
            and src is not None and src.get('type') == 'RAW'):
        selected.append((entry, src))
    else:
        files.remove(entry)

def fetch(pair):
    _, src = pair
    start, length = int(src.get('offset')), int(src.get('length'))
    expected = src.find(ns + 'Hash').get('value').lower()
    for attempt in range(6):
        try:
            response = requests.get(item['url'], headers={'Range': f'bytes={start}-{start + length - 1}'}, timeout=(30, 120))
            response.raise_for_status()
            if response.status_code != 206 or not response.headers.get('Content-Range', '').startswith(f'bytes {start}-{start + length - 1}/'):
                raise ValueError('server returned an unexpected range')
            payload = response.content
            if len(payload) != length or hashlib.sha256(payload).hexdigest() != expected:
                raise ValueError('payload failed length or SHA-256 verification')
            return payload
        except requests.RequestException:
            if attempt == 5:
                raise
            time.sleep(1)

with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    payloads = list(pool.map(fetch, selected))
dest.mkdir(parents=True, exist_ok=True)
(dest / 'metadata').mkdir(exist_ok=True)
with (dest / args.name).open('wb') as out:
    for (_, src), payload in zip(selected, payloads):
        src.set('offset', str(out.tell()))
        out.write(payload)
tree.write(dest / 'metadata' / 'express.psf.cix.xml', encoding='utf-8', xml_declaration=True)
print(args.package, 'verified payloads', len(payloads), 'bytes', sum(map(len, payloads)), flush=True)
