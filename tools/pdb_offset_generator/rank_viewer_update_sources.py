"""Rank viewer update records by uncovered local module/version candidates."""
import csv
import gzip
import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r'F:\KswordPDB\PDB')
WORK = ROOT / 'logs' / 'viewer-version-merge'

def main():
    candidates = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    with (ROOT / 'matrix' / 'kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    versions = {(x['module'].lower(), x['version'].lower()) for x in rows}
    hashes = {(x['module'].lower(), x['actualSha256'].lower()) for x in rows}
    wanted = {(x['module'], x['sha256']): x for x in candidates
              if (x['module'], x['version'].lower()) not in versions
              and (x['module'], x['sha256']) not in hashes}
    updates = {}
    for path in (WORK / 'metadata').glob('*/*.json.gz'):
        module = path.name[:-8].lower()
        if not any(k[0] == module for k in wanted):
            continue
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            metadata = json.load(stream)
        for digest, record in metadata.items():
            item = wanted.get((module, digest.lower()))
            if item is None:
                continue
            for windows, group in record.get('windowsVersions', {}).items():
                if not isinstance(group, dict):
                    continue
                for update_id, update in group.items():
                    info = update.get('updateInfo', {}) or {}
                    key = path.parent.name, windows, update_id
                    entry = updates.setdefault(key, {'dataset':key[0], 'windows':key[1], 'updateId':key[2],
                                                     'updateInfo':info, 'items':{}})
                    entry['items'][(module, digest.lower())] = {'module':module, 'sha256':digest.lower(),
                                                              'indexVersion':item['version'],
                                                              'versionBasis':item['versionBasis']}
    result = []
    for entry in updates.values():
        values = list(entry['items'].values())
        entry['items'] = sorted(values, key=lambda x:(x['module'], x['indexVersion'], x['sha256']))
        entry['candidateCount'] = len(values)
        entry['moduleCount'] = len({x['module'] for x in values})
        result.append(entry)
    result.sort(key=lambda x:(-x['candidateCount'], -x['moduleCount'], x['updateId']))
    report = {'generatedUtc':datetime.now(timezone.utc).isoformat(), 'uncoveredCandidateCount':len(wanted),
              'updateCount':len(result), 'updates':result}
    dest = WORK / 'uncovered-update-sources.json'
    temp = dest.with_suffix('.json.part')
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    os.replace(temp, dest)
    print('uncovered',len(wanted),'updates',len(result),'top',[(x['candidateCount'],x['moduleCount'],x['updateId'],x['updateInfo'].get('build','')) for x in result[:10]])

if __name__ == '__main__':
    main()
