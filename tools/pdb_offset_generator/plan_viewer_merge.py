"""Build a resumable acquisition manifest from the saved viewer metadata."""
import gzip
import json
import pathlib
import re
from datetime import datetime, timezone

ROOT = pathlib.Path(r'F:\KswordPDB\PDB')
META = ROOT / 'logs' / 'viewer-version-merge' / 'metadata'
OUT = META.parent / 'candidates.json'
VERSION = re.compile(r'\d+(?:\.\d+){1,3}')

def version(value):
    found = VERSION.search(str(value or ''))
    return found.group() if found else ''

def metadata_version(record):
    result = version(record.get('fileInfo', {}).get('version'))
    if result:
        return result, 'fileInfo'
    versions = []
    for group in record.get('windowsVersions', {}).values():
        for update in group.values():
            for assembly in update.get('assemblies', {}).values():
                v = version(assembly.get('assemblyIdentity', {}).get('version'))
                if v:
                    versions.append(v)
    return (max(versions, key=lambda s: tuple(map(int, s.split('.')))), 'assembly') if versions else ('', 'unknown')

def main():
    local = {}
    for module in (ROOT / 'pe-store' / 'amd64').iterdir():
        if not module.is_dir() or module.name.lower() == 'ntkrla57.exe':
            continue
        prefix = module.name.lower() + '.'
        local[module.name.lower()] = {p.name[len(prefix):].lower() for p in module.iterdir()
                                      if p.is_dir() and p.name.lower().startswith(prefix)}
    items, unknown = {}, {}
    for source in sorted(META.glob('*/*.json.gz')):
        module = source.name[:-8].lower()
        if module not in local:
            continue
        with gzip.open(source, 'rt', encoding='utf-8') as stream:
            records = json.load(stream)
        for digest, record in records.items():
            info = record.get('fileInfo', {})
            if info.get('machineType') != 34404 or not re.fullmatch(r'[0-9a-fA-F]{64}', digest):
                continue
            v, basis = metadata_version(record)
            key = module + '|' + digest.lower()
            target = unknown if not v else items
            if v and v.lower() in local[module]:
                continue
            if key not in target:
                target[key] = {'module': module, 'version': v, 'versionBasis': basis,
                               'sha256': digest.lower(), 'fileInfo': info, 'datasets': []}
            if source.parent.name not in target[key]['datasets']:
                target[key]['datasets'].append(source.parent.name)
    payload = {'generatedUtc': datetime.now(timezone.utc).isoformat(), 'localModuleCount': len(local),
               'candidates': list(items.values()), 'unknownVersion': list(unknown.values())}
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print('candidate_hashes=', len(items), 'version_keys=', len({(x['module'], x['version']) for x in items.values()}),
          'unknown=', len(unknown), 'output=', OUT)

if __name__ == '__main__':
    main()
