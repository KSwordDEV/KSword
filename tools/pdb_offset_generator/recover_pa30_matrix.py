"""Try existing same-family PE sources against verified PA30 payloads."""
import argparse
import csv
import ctypes
import hashlib
import json
import ntpath
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

root = Path(r'F:\KswordPDB\PDB')
work = root / 'logs/viewer-version-merge'
parser = argparse.ArgumentParser()
parser.add_argument('--base', type=Path, action='append', default=[])
parser.add_argument('--base-only', action='store_true')
args = parser.parse_args()
class Input(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t), ('editable', ctypes.c_int)]
class Output(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t)]
api = ctypes.WinDLL(str(work / 'packages/KB5101682-extract/ssu/UpdateCompression.dll'), use_last_error=True)
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, Input, Input, ctypes.POINTER(Output)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]
items = json.loads((work / 'candidates.json').read_text(encoding='utf-8'))['candidates']
wanted = {(x['module'].lower(), x['sha256'].lower()) for x in items}
sources = defaultdict(list)
with (root / 'matrix/kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        if not args.base_only and row['version'].startswith(('10.0.22621.', '10.0.22631.')):
            sources[row['module'].lower()].append(row)
for rows in sources.values():
    rows.sort(key=lambda r: int(r['version'].split('.')[3]))
names = {name for name, _ in wanted}
for base in args.base:
    for path in base.rglob('*'):
        if path.is_file() and path.name.lower() in names:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            sources[path.name.lower()].append({'version': 'verified package source', 'pePath': str(path), 'actualSha256': digest})
ns = '{urn:ContainerIndex}'
seen, counts = set(), Counter()
for package in ('KB5131087-targeted', 'KB5136483-targeted'):
    directory = work / 'packages' / package
    files = ET.parse(directory / 'metadata/express.psf.cix.xml').getroot().find(ns + 'Files')
    with next(directory.glob('*.psf')).open('rb') as psf:
        for entry in files:
            module = ntpath.basename(entry.get('name')).lower()
            src = entry.find('.//' + ns + 'Source')
            psf.seek(int(src.get('offset'))); delta = psf.read(int(src.get('length')))
            payload_hash = src.find(ns + 'Hash').get('value').lower()
            if hashlib.sha256(delta).hexdigest() != payload_hash:
                raise ValueError('PSF payload hash mismatch')
            key = module, payload_hash
            if key in seen or delta[4:8] != b'PA30':
                continue
            seen.add(key)
            delta_buf = ctypes.create_string_buffer(delta[4:])
            for row in sources[module]:
                path = Path(row['pePath'])
                if not path.is_file():
                    counts['source_missing'] += 1
                    continue
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != row['actualSha256'].lower():
                    raise ValueError('source hash mismatch: ' + str(path))
                source_buf = ctypes.create_string_buffer(data)
                out = Output()
                counts['attempts'] += 1
                if not api.ApplyDeltaB(0, Input(ctypes.addressof(source_buf), len(data), 0), Input(ctypes.addressof(delta_buf), len(delta)-4, 0), ctypes.byref(out)):
                    continue
                try:
                    result = ctypes.string_at(out.p, out.n)
                finally:
                    api.DeltaFree(out.p)
                digest = hashlib.sha256(result).hexdigest()
                if (module, digest) in wanted:
                    dest = work / 'packages/chained' / module / digest / module
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(result)
                    counts['matched'] += 1
                    print('matched', module, digest, 'source', row['version'], flush=True)
                else:
                    counts['decoded_not_candidate'] += 1
                break
            else:
                counts['no_source'] += 1
print('result', dict(counts), flush=True)
