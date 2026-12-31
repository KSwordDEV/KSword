"""Acquire a previously transient PDB and update its existing matrix identity."""
import csv
import io
import json
import os
from pathlib import Path
from urllib.parse import quote
from acquire_viewer_candidates import ROOT, WORK, SYMBOLS, atomic, get
from ksword_thread_symbol_corpus import pdb_identity

receipt = WORK / 'receipts/dxgkrnl.sys/1b852557d70f11541a8452c9fd058eb841557b66712de47ba5a7d0b531d4ddaa.json'
rec = json.loads(receipt.read_text(encoding='utf-8'))
name, key = rec['pdbName'], rec['pdbSymbolKey']
data = get(SYMBOLS + quote(name) + '/' + key + '/' + quote(name))
identity = pdb_identity(io.BytesIO(data))
if identity['guid'].replace('-', '').upper() != rec['pdbGuid']:
    raise ValueError('PDB GUID mismatch')
dest = ROOT / 'pdb-cache/amd64' / name / key / name
if dest.exists():
    with dest.open('rb') as f:
        if pdb_identity(f)['guid'].replace('-', '').upper() != rec['pdbGuid']:
            raise ValueError('Existing PDB GUID mismatch')
else:
    atomic(dest, data)
matrix = ROOT / 'matrix'
combined_path = matrix / 'kernel-module-pdb-matrix.json'
combined = json.loads(combined_path.read_text(encoding='utf-8'))
matches = [x for x in combined['pairs'] if x['module'].lower() == rec['module'] and x['actualSha256'].lower() == rec['actualSha256']]
if len(matches) != 1:
    raise ValueError('Expected exactly one matrix PE record')
matches[0].update(pdbPath=str(dest), availability='pe+pdb', pdbValidation='GUID verified; PE RSDS age is symbol cache identity')
def csv_data(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)
fields, rows = csv_data(matrix / 'kernel-module-matrix.csv')
rows_match = [r for r in rows if r['module'].lower() == rec['module'] and r['actualSha256'].lower() == rec['actualSha256']]
if len(rows_match) != 1:
    raise ValueError('Expected exactly one CSV PE record')
rows_match[0].update(pdbPath=str(dest), availability='pe+pdb')
pdb_fields, pdb_rows = csv_data(matrix / 'pdb-matrix.csv')
pdb_match = [r for r in pdb_rows if r['pdbName'].lower() == name.lower() and r['pdbSymbolKey'].upper() == key.upper()]
if len(pdb_match) != 1:
    raise ValueError('Expected exactly one PDB identity record')
pdb_match[0].update(pdbPath=str(dest), available='True')
summary_path = matrix / 'final-summary.json'
summary = json.loads(summary_path.read_text(encoding='utf-8'))
summary['matrixAvailablePDBIdentities'] = sum(r.get('available', '').lower() == 'true' for r in pdb_rows)
stage = WORK / 'pdb-upgrade-stage'; stage.mkdir(exist_ok=True)
(stage / combined_path.name).write_text(json.dumps(combined, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
for path, header, data_rows in ((stage / 'kernel-module-matrix.csv', fields, rows), (stage / 'pdb-matrix.csv', pdb_fields, pdb_rows)):
    with path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=header, extrasaction='ignore'); writer.writeheader(); writer.writerows(data_rows)
(stage / summary_path.name).write_text(json.dumps(summary, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
for path in stage.iterdir():
    os.replace(path, matrix / path.name)
rec.update(status='complete', pdbPath=str(dest), pdbIdentity=identity)
rec.pop('pdbError', None)
atomic(receipt, json.dumps(rec, ensure_ascii=False, indent=2).encode('utf-8'))
print('upgraded', rec['module'], rec['version'], dest, flush=True)
