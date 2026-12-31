"""Report how viewer version labels relate to verified local PE identities."""
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import os
from collections import defaultdict, Counter

ROOT = Path(r'F:\KswordPDB\PDB')
WORK = ROOT / 'logs' / 'viewer-version-merge'

def main():
    items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    with (ROOT / 'matrix' / 'kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    by_hash = defaultdict(list)
    versions = set()
    for row in rows:
        by_hash[(row['module'].lower(), row['actualSha256'].lower())].append(row)
        versions.add((row['module'].lower(), row['version'].lower()))
    associations, counts = [], Counter()
    for item in items:
        key = (item['module'], item['sha256'])
        if (item['module'], item['version'].lower()) in versions:
            counts['versionPresent'] += 1
            continue
        matches = by_hash.get(key, [])
        if not matches:
            counts['noMatchingVersionOrHash'] += 1
            continue
        available = [r for r in matches if Path(r['pePath']).is_file()]
        if not available:
            counts['matchingHashPathMissing'] += 1
            continue
        counts['matchingHashOtherFileVersion'] += 1
        associations.append({'module': item['module'], 'indexVersion': item['version'],
                             'versionBasis': item['versionBasis'], 'sha256': item['sha256'],
                             'datasets': item['datasets'], 'files': [
                                 {'fileVersion': r['version'], 'pePath': r['pePath'],
                                  'availability': r['availability'], 'pdbPath': r['pdbPath']}
                                 for r in available]})
    output = {'generatedUtc': datetime.now(timezone.utc).isoformat(),
              'meaning': 'Index version and actual PE file version are separate observations; matching hash connects them.',
              'candidateCount': len(items), 'counts': dict(counts), 'associations': associations}
    destination = ROOT / 'matrix' / 'viewer-version-associations.json'
    temp = destination.with_suffix('.json.part')
    temp.write_text(json.dumps(output, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(temp, destination)
    print('counts', dict(counts), 'path', destination)

if __name__ == '__main__':
    main()
