"""Apply indexed PSF deltas to existing RTM bases and retain exact site matches."""
import csv
import argparse
import ctypes
import hashlib
import json
import ntpath
import os
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from acquire_viewer_candidates import ROOT, WORK

class Input(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t), ('editable', ctypes.c_int)]
class Output(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t)]

parser = argparse.ArgumentParser()
parser.add_argument('--package', type=Path, default=WORK / 'packages' / 'KB5101682-extract')
parser.add_argument('--psf', default='Windows11.0-KB5101682-x64.psf')
args = parser.parse_args()
api = ctypes.WinDLL(str(WORK / 'packages' / 'KB5101682-extract' / 'ssu' / 'UpdateCompression.dll'), use_last_error=True)
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, Input, Input, ctypes.POINTER(Output)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]
items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
wanted = defaultdict(set)
for item in items:
    wanted[item['module']].add(item['sha256'])
bases = defaultdict(list)
with (ROOT / 'matrix' / 'kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        if row['version'].startswith('10.0.26100.'):
            bases[row['module'].lower()].append(Path(row['pePath']))
root = args.package
ns = '{urn:ContainerIndex}'
files = ET.parse(root / 'metadata' / 'express.psf.cix.xml').getroot().find(ns + 'Files')
with (root / args.psf).open('rb') as psf:
    for entry in files:
        name = entry.get('name', '')
        module = ntpath.basename(name).lower()
        if os.environ.get('KSWORD_DELTA_MODULE') and module != os.environ['KSWORD_DELTA_MODULE']:
            continue
        if not name.startswith('amd64_') or module not in wanted or ntpath.basename(ntpath.dirname(name)) != 'f':
            continue
        source = entry.find('.//' + ns + 'Source')
        if source is None or source.get('type') != 'RAW':
            continue
        psf.seek(int(source.get('offset')))
        patch = psf.read(int(source.get('length')))
        if hashlib.sha256(patch).hexdigest() != source.find(ns + 'Hash').get('value').lower():
            raise ValueError('delta checksum mismatch: ' + name)
        if patch[4:8] not in (b'PA30', b'PA31'):
            print(module, 'unsupported delta header', flush=True)
            continue
        delta = ctypes.create_string_buffer(patch[4:])
        success = False
        detail = 'no usable base'
        for path in ([None] if os.environ.get('KSWORD_DELTA_EMPTY') else [None, *bases[module]]):
            base = path.read_bytes() if path else b''
            buf = ctypes.create_string_buffer(base)
            out = Output()
            ctypes.set_last_error(0)
            if not api.ApplyDeltaB(0, Input(ctypes.addressof(buf) if base else None, len(base), 1), Input(ctypes.addressof(delta), len(patch)-4, 1), ctypes.byref(out)):
                detail = 'ApplyDeltaB error ' + str(ctypes.get_last_error())
                continue
            try:
                result = ctypes.string_at(out.start, out.size)
            finally:
                api.DeltaFree(out.start)
            sha = hashlib.sha256(result).hexdigest()
            detail = 'decoded SHA256 ' + sha
            if sha in wanted[module]:
                dest = root / 'decoded-forward' / entry.get('id') / module
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(result)
                print(module, 'exact match', sha, flush=True)
                success = True
                break
        if not success:
            print(module, 'no exact match; bases', len(bases[module]), detail, flush=True)
