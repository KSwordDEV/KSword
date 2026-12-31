"""Identify update delta targets whose embedded hashes match site candidates."""
import argparse
import ctypes
import csv
import json
import ntpath
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from acquire_viewer_candidates import ROOT, WORK

class Input(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t), ('edit', ctypes.c_int)]
parser = argparse.ArgumentParser()
parser.add_argument('package', type=Path)
parser.add_argument('psf')
args = parser.parse_args()
api = ctypes.WinDLL(str(WORK / 'packages/KB5101682-extract/ssu/UpdateCompression.dll'), use_last_error=True)
api.GetDeltaInfoB.argtypes = [Input, ctypes.c_void_p]
api.GetDeltaInfoB.restype = ctypes.c_int
items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
wanted = {(x['module'], x['sha256']) for x in items}
with (ROOT / 'matrix/kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as f:
    present = {(r['module'].lower(), r['actualSha256'].lower()) for r in csv.DictReader(f)}
names = {x[0] for x in wanted}
ns = '{urn:ContainerIndex}'
entries = ET.parse(args.package / 'metadata/express.psf.cix.xml').getroot().find(ns + 'Files')
found = []
counts = Counter()
with (args.package / args.psf).open('rb') as source:
    for entry in entries:
        name = entry.get('name', '')
        module = ntpath.basename(name).lower()
        if not name.startswith('amd64_') or module not in names:
            continue
        kind = ntpath.basename(ntpath.dirname(name))
        s = entry.find('.//' + ns + 'Source')
        if s is None or s.get('type') != 'RAW':
            counts['other_source'] += 1
            continue
        source.seek(int(s.get('offset')))
        data = source.read(int(s.get('length')))
        if data[4:8] not in (b'PA30', b'PA31'):
            counts['other_header'] += 1
            continue
        buf = ctypes.create_string_buffer(data[4:]); out = ctypes.create_string_buffer(1024)
        if not api.GetDeltaInfoB(Input(ctypes.addressof(buf), len(data)-4, 0), out):
            counts['invalid_delta'] += 1
            continue
        digest = out.raw[48:80].hex()
        if (module, digest) in wanted:
            status = 'present' if (module, digest) in present else 'missing'
            counts[kind + '_' + status] += 1
            found.append({'module': module, 'sha256': digest, 'kind': kind, 'status': status, 'entry': name})
        else:
            counts[kind + '_outside_candidates'] += 1
print(json.dumps({'counts': dict(counts), 'matches': found}, ensure_ascii=False, indent=2))
