"""Merge finished viewer acquisition receipts into the existing corpus matrix."""
import csv
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil

ROOT = Path(r'F:\KswordPDB\PDB')
WORK = ROOT / 'logs' / 'viewer-version-merge'
MATRIX = ROOT / 'matrix'

def load_csv(path):
    with path.open('r', encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        return reader.fieldnames, list(reader)

def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

def write_csv(path, fields, rows):
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--selected-root', type=Path, action='append', help='merge only exact candidate hashes found under these verified extractions')
    args = parser.parse_args()
    manifest = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))
    candidates = manifest['candidates']
    selected = None
    if args.selected_root:
        names = {item['module'] for item in candidates}
        selected = set()
        for root in args.selected_root:
            for path in root.rglob('*'):
                if path.is_file() and path.name.lower() in names:
                    with path.open('rb') as stream:
                        selected.add((path.name.lower(), hashlib.file_digest(stream, 'sha256').hexdigest()))
    receipts = []
    for item in candidates:
        if selected is not None and (item['module'], item['sha256']) not in selected:
            continue
        path = WORK / 'receipts' / item['module'] / (item['sha256'] + '.json')
        if not path.is_file():
            raise RuntimeError(f'Acquisition still incomplete: {path}')
        record = json.loads(path.read_text(encoding='utf-8'))
        if record['expectedSha256'] != item['sha256'] or record['module'] != item['module']:
            raise ValueError(f'Receipt identity mismatch: {path}')
        receipts.append(record)
    primary_receipts = list(receipts)
    if selected is None:
        for path in (WORK / 'alternate-receipts').glob('*/*.json'):
            record = json.loads(path.read_text(encoding='utf-8'))
            if record.get('status') in ('complete', 'pe-only'):
                receipts.append(record)
    combined_path = MATRIX / 'kernel-module-pdb-matrix.json'
    combined = json.loads(combined_path.read_text(encoding='utf-8'))
    fields, rows = load_csv(MATRIX / 'kernel-module-matrix.csv')
    pdb_fields, pdb_rows = load_csv(MATRIX / 'pdb-matrix.csv')
    unresolved = json.loads((MATRIX / 'unresolved.json').read_text(encoding='utf-8'))
    seen = {(str(r.get('module','')).lower(), str(r.get('actualSha256','')).lower()) for r in combined['pairs']}
    unresolved_seen = {(str(r.get('module','')).lower(), str(r.get('expectedSha256','')).lower()) for r in unresolved}
    pdbs = {(r['pdbName'].lower(), r['pdbSymbolKey'].upper()): r for r in pdb_rows}
    added = 0
    for rec in receipts:
        key = rec['module'], rec.get('actualSha256', rec['expectedSha256'])
        if rec['status'] not in ('complete', 'pe-only'):
            if key not in unresolved_seen:
                unresolved.append({**rec, 'source': 'NT Kernel Viewer metadata', 'status': 'not_acquired'})
                unresolved_seen.add(key)
            continue
        if key in seen:
            continue
        pe = Path(rec['pePath'])
        if not pe.is_file() or hashlib.sha256(pe.read_bytes()).hexdigest() != rec['actualSha256']:
            raise ValueError(f'PE missing or changed: {pe}')
        expected = ROOT / 'pdb-cache' / 'amd64' / rec['pdbName'] / rec['pdbSymbolKey'] / rec['pdbName']
        available = rec['status'] == 'complete' and Path(rec['pdbPath']).is_file()
        if rec['status'] == 'complete' and not available:
            raise ValueError(f'PDB missing: {rec["pdbPath"]}')
        identity = {'machine': 34404, 'timeDateStamp': rec['timestamp'], 'sizeOfImage': rec['imageSize'],
                    'pdbName': rec['pdbName'], 'pdbGuid': rec['pdbGuid'], 'pdbAge': rec['pdbAge'], 'pdbSymbolKey': rec['pdbSymbolKey']}
        pair = {'module':rec['module'], 'version':rec['version'], 'indexVersion':rec.get('indexVersion'),
                'expectedSha256':rec['expectedSha256'], 'actualSha256':rec['actualSha256'],
                'timestamp':rec['timestamp'], 'imageSize':rec['imageSize'], 'source':'NT Kernel Viewer',
                'datasets':rec['datasets'], 'identity':identity, 'pePath':str(pe), 'peUrl':rec['peUrl'],
                'localSource':rec.get('localSource', ''),
                'pdbPath':rec.get('pdbPath',''), 'expectedPdbPath':str(expected),
                'availability':'pe+pdb' if available else 'pe-only',
                'hashDifferentFromIndex':rec['actualSha256'] != rec['expectedSha256'],
                'pdbValidation':'GUID verified; PE RSDS age is symbol cache identity' if available else rec.get('pdbError','')}
        combined['pairs'].append(pair)
        rows.append({'module':rec['module'], 'version':rec['version'], 'actualSha256':rec['actualSha256'],
                     'expectedSha256':rec['expectedSha256'], **identity, 'pePath':str(pe),
                     'pdbPath':rec.get('pdbPath',''), 'expectedPdbPath':str(expected),
                     'source':'NT Kernel Viewer', 'hashDifferentFromIndex':pair['hashDifferentFromIndex'], 'availability':pair['availability']})
        pk = rec['pdbName'].lower(), rec['pdbSymbolKey'].upper()
        if pk not in pdbs:
            pdbs[pk] = {'pdbName':rec['pdbName'], 'pdbGuid':rec['pdbGuid'], 'pdbAge':rec['pdbAge'],
                        'pdbSymbolKey':rec['pdbSymbolKey'], 'pdbPath':rec.get('pdbPath',''),
                        'expectedPdbPath':str(expected), 'available':str(available), 'peReferenceCount':'0'}
            pdb_rows.append(pdbs[pk])
        pdbs[pk]['peReferenceCount'] = str(int(pdbs[pk]['peReferenceCount']) + 1)
        if available:
            pdbs[pk].update(available='True', pdbPath=rec['pdbPath'])
        seen.add(key)
        added += 1
    for item in manifest['unknownVersion']:
        key = item['module'], item['sha256']
        if key not in unresolved_seen:
            unresolved.append({**item, 'source':'NT Kernel Viewer metadata', 'status':'unknown_version'})
    acquired = {(r['module'], r['expectedSha256']) for r in receipts
                if r['status'] in ('complete', 'pe-only') and r['actualSha256'] == r['expectedSha256']}
    unresolved = [row for row in unresolved if (str(row.get('module', '')).lower(),
                  str(row.get('expectedSha256', '')).lower()) not in acquired]
    combined['generatedUtc'] = datetime.now(timezone.utc).isoformat()
    if 'NT Kernel Viewer' not in combined['sources']:
        combined['sources'].append('NT Kernel Viewer')
    stage = WORK / 'matrix-stage'
    stage.mkdir(parents=True, exist_ok=True)
    write_json(stage / combined_path.name, combined)
    write_csv(stage / 'kernel-module-matrix.csv', fields, rows)
    write_csv(stage / 'pdb-matrix.csv', pdb_fields, pdb_rows)
    write_json(stage / 'unresolved.json', unresolved)
    summary_path = MATRIX / 'final-summary.json'
    summary = json.loads(summary_path.read_text(encoding='utf-8'))
    summary['generatedUtc'] = combined['generatedUtc']
    summary['matrixPEReferences'] = len(combined['pairs'])
    summary['matrixPDBIdentities'] = len(pdb_rows)
    summary['matrixAvailablePDBIdentities'] = sum(str(row.get('available', '')).lower() == 'true' for row in pdb_rows)
    summary['remainingUnresolved'] = len(unresolved)
    prior_added = int(summary.get('viewerMerge', {}).get('addedPEReferences', 0))
    summary['viewerMerge'] = {'addedPEReferences': prior_added + added, 'candidateCount': len(candidates),
                              'unknownVersionCount': len(manifest['unknownVersion'])}
    write_json(stage / summary_path.name, summary)
    readme = (MATRIX / 'README.md').read_text(encoding='utf-8').split('\n\n## NT Kernel Viewer version merge', 1)[0].rstrip()
    readme += ('\n\n## NT Kernel Viewer version merge\n\n'
               f"Updated {combined['generatedUtc']}. Added {prior_added + added} independently verified PE references; "
               f"the matrix now contains {len(combined['pairs'])} PE references and "
               f"{summary['matrixAvailablePDBIdentities']} available PDB identities. "
               f"Unresolved records: {len(unresolved)}. The source snapshot and per-item receipts are "
               'in `../logs/viewer-version-merge/`. PE hash collisions retain the expected and actual hashes separately.\n')
    (stage / 'README.md').write_text(readme, encoding='utf-8')
    backup = WORK / 'matrix-before-viewer-merge'
    backup.mkdir(parents=True, exist_ok=True)
    for path in stage.iterdir():
        dest = MATRIX / path.name
        saved = backup / path.name
        if not saved.exists():
            shutil.copy2(dest, saved)
        os.replace(path, dest)
    print('added=', added, 'total_pairs=', len(combined['pairs']), 'unresolved=', len(unresolved))

if __name__ == '__main__':
    main()
