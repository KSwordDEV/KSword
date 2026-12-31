"""Retry transient PE and PDB network failures after the main acquisition."""
import concurrent.futures
import io
import json
from pathlib import Path
from urllib.parse import quote
from acquire_viewer_candidates import ROOT, WORK, SYMBOLS, atomic, get, process
from ksword_thread_symbol_corpus import pdb_identity

def retry_pdb(path):
    record = json.loads(path.read_text(encoding='utf-8'))
    try:
        name, key = record['pdbName'], record['pdbSymbolKey']
        target = ROOT / 'pdb-cache' / 'amd64' / name / key / name
        data = target.read_bytes() if target.is_file() else get(SYMBOLS + quote(name) + '/' + key + '/' + quote(name))
        identity = pdb_identity(io.BytesIO(data))
        if identity['guid'].replace('-', '').upper() != record['pdbGuid']:
            raise ValueError('PDB GUID mismatch')
        if not target.is_file():
            atomic(target, data)
        record.update(status='complete', pdbPath=str(target), pdbIdentity=identity)
        record.pop('pdbError', None)
    except Exception as exc:
        record['pdbError'] = str(exc)
    atomic(path, json.dumps(record, ensure_ascii=False, indent=2).encode('utf-8'))
    return record['status']

def main():
    candidates = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    jobs = []
    for item in candidates:
        path = WORK / 'receipts' / item['module'] / (item['sha256'] + '.json')
        if not path.exists():
            continue
        record = json.loads(path.read_text(encoding='utf-8'))
        if record.get('status') == 'pe-only' and 'HTTPSConnectionPool' in record.get('pdbError', ''):
            jobs.append(('pdb', path))
        elif record.get('status') == 'failed' and 'HTTPSConnectionPool' in record.get('error', ''):
            jobs.append(('pe', item))
    def run(job):
        return retry_pdb(job[1]) if job[0] == 'pdb' else process(job[1])
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(run, jobs))
    from collections import Counter
    print('retried', len(jobs), dict(Counter(results)), flush=True)

if __name__ == '__main__':
    main()
