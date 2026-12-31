"""Reconstruct site candidates when PA31 embeds the exact available source hash."""
import argparse
import csv
import ctypes
import hashlib
import json
import ntpath
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from acquire_viewer_candidates import ROOT, WORK
from inspect_pa31_source import inspect

class Input(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t), ('editable', ctypes.c_int)]
class Output(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t)]

parser = argparse.ArgumentParser()
parser.add_argument('--base', type=Path, nargs='+', required=True)
args = parser.parse_args()
api = ctypes.WinDLL(str(WORK / 'packages/KB5101682-extract/ssu/UpdateCompression.dll'), use_last_error=True)
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, Input, Input, ctypes.POINTER(Output)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]
items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
wanted = {(x['module'], x['sha256']) for x in items}
names = {x[0] for x in wanted}
sources = {}
with (ROOT / 'matrix/kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        sources[(row['module'].lower(),row['actualSha256'].lower())] = Path(row['pePath'])
for base in args.base:
    for path in base.rglob('*'):
        if path.is_file() and path.name.lower() in names:
            with path.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            sources[(path.name.lower(),digest)] = path
print('available source identities',len(sources),flush=True)
package_root = WORK / 'packages'
indexes = list(package_root.glob('*/extracted/metadata/express.psf.cix.xml'))
indexes.extend(package_root.glob('*/metadata/express.psf.cix.xml'))
packages = []
for index in sorted(indexes):
    package = index.parent.parent
    psfs = list(package.glob('*.psf'))
    if not psfs:
        print('skipping package with no complete PSF',package,flush=True)
        continue
    if len(psfs) != 1:
        raise ValueError(f'Expected one PSF beside {index}, found {len(psfs)}')
    packages.append((package, psfs[0]))
ns = '{urn:ContainerIndex}'
records = []
for package, psf_path in packages:
    entries = ET.parse(package / 'metadata/express.psf.cix.xml').getroot().find(ns+'Files')
    with psf_path.open('rb') as psf:
        for entry in entries:
            path = entry.get('name',''); module = ntpath.basename(path).lower()
            if not path.startswith('amd64_') or module not in names or ntpath.basename(ntpath.dirname(path)) != 'f':
                continue
            src = entry.find('.//'+ns+'Source')
            if src is None or src.get('type') != 'RAW':
                continue
            psf.seek(int(src.get('offset'))); payload = psf.read(int(src.get('length')))
            expected = src.find(ns+'Hash').get('value').lower()
            if hashlib.sha256(payload).hexdigest() != expected:
                raise ValueError('payload hash mismatch: '+path)
            if payload[4:8] != b'PA31':
                continue
            info = inspect(payload)
            if info['algorithm'] != 0x800c or not info['source']:
                continue
            records.append({'module':module,'target':info['target'],'source':info['source'],
                            'psf':psf_path,'offset':int(src.get('offset')),'length':int(src.get('length')),
                            'payloadHash':expected})
required = set(wanted)
while True:
    previous = len(required)
    required.update((r['module'], r['source']) for r in records if (r['module'], r['target']) in required)
    if len(required) == previous:
        break
remaining = [r for r in records if (r['module'],r['target']) in required]
print('needed delta records',len(remaining),'required identities',len(required),flush=True)
counts = Counter()
while remaining:
    next_round = []; progress = 0
    for rec in remaining:
        target_key = rec['module'],rec['target']
        if target_key in sources:
            counts['already_present'] += 1
            continue
        source_path = sources.get((rec['module'],rec['source']))
        if not source_path:
            next_round.append(rec); continue
        data = source_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != rec['source']:
            raise ValueError('source hash changed: '+str(source_path))
        with rec['psf'].open('rb') as f:
            f.seek(rec['offset']); payload = f.read(rec['length'])
        if hashlib.sha256(payload).hexdigest() != rec['payloadHash']:
            raise ValueError('payload hash changed')
        source, delta = ctypes.create_string_buffer(data), ctypes.create_string_buffer(payload[4:])
        out = Output(); ctypes.set_last_error(0)
        if not api.ApplyDeltaB(0, Input(ctypes.addressof(source),len(data),0), Input(ctypes.addressof(delta),len(payload)-4,0), ctypes.byref(out)):
            print('decode failed',rec['module'],rec['target'],ctypes.get_last_error(),flush=True)
            counts['decode_failed'] += 1; continue
        try:
            result = ctypes.string_at(out.p,out.n)
        finally:
            api.DeltaFree(out.p)
        if hashlib.sha256(result).hexdigest() != rec['target']:
            raise ValueError('decoded target hash mismatch')
        dest = WORK / 'packages/chained' / rec['module'] / rec['target'] / rec['module']
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(result)
        sources[target_key] = dest; counts['decoded'] += 1; progress += 1
        print('decoded',rec['module'],rec['target'],flush=True)
    remaining = next_round
    if not progress:
        break
counts['missing_source'] = len(remaining)
report = {'counts':dict(counts), 'missing': [{k:v for k,v in x.items() if k != 'psf'} for x in remaining]}
(WORK / 'chain-recovery-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print('finished',dict(counts),flush=True)
