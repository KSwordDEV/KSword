"""Try the symbol server's compressed PDB form for PE-only receipts."""
import concurrent.futures
import io
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote
from acquire_viewer_candidates import ROOT, WORK, SYMBOLS, atomic, get
from ksword_thread_symbol_corpus import pdb_identity

def recover(receipt):
    record = json.loads(receipt.read_text(encoding='utf-8'))
    name, key = record['pdbName'], record['pdbSymbolKey']
    compressed = name[:-1] + '_'
    staging = WORK / 'compressed-pdb' / name / key
    source, target = staging / compressed, staging / name
    try:
        data = get(SYMBOLS + quote(name) + '/' + key + '/' + quote(compressed))
        atomic(source, data)
        result = subprocess.run(['expand.exe', str(source), str(target)], capture_output=True, timeout=120)
        if result.returncode != 0 or not target.is_file():
            raise ValueError('expand failed: ' + result.stderr.decode(errors='replace')[:200])
        data = target.read_bytes()
        identity = pdb_identity(io.BytesIO(data))
        if identity['guid'].replace('-', '').upper() != record['pdbGuid']:
            raise ValueError('expanded PDB GUID mismatch')
        destination = ROOT / 'pdb-cache' / 'amd64' / name / key / name
        if not destination.is_file():
            atomic(destination, data)
        else:
            with destination.open('rb') as existing:
                existing_identity = pdb_identity(existing)
            if existing_identity['guid'].replace('-', '').upper() != record['pdbGuid']:
                raise ValueError('existing PDB GUID mismatch')
        record.update(status='complete', pdbPath=str(destination), pdbIdentity=identity, pdbSource='compressed')
        record.pop('pdbError', None)
        atomic(receipt, json.dumps(record, ensure_ascii=False, indent=2).encode('utf-8'))
        return 'complete'
    except Exception as exc:
        return type(exc).__name__ + ': ' + str(exc)[:100]
    finally:
        source.unlink(missing_ok=True)
        target.unlink(missing_ok=True)
        try:
            staging.rmdir()
        except OSError:
            pass

def main():
    receipts = []
    for path in (WORK / 'receipts').glob('*/*.json'):
        record = json.loads(path.read_text(encoding='utf-8'))
        if record.get('status') == 'pe-only' and '404 Client Error' in record.get('pdbError', ''):
            receipts.append(path)
    from collections import Counter
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        result = Counter(pool.map(recover, receipts))
    print('compressed attempts',len(receipts),dict(result),flush=True)

if __name__ == '__main__':
    main()
