"""Remove redundant range parts only after validating their complete package."""
import hashlib
import json
from pathlib import Path

root = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages').resolve()
jobs = [
    ('uup-22631.7711-base', 'tools/pdb_offset_generator/uup-22631.7711-links.json', 'Microsoft-Windows-Client-Desktop-Required-Package.ESD'),
    ('uup-22631.7711-editionpack', 'tools/pdb_offset_generator/uup-22631.7711-links.json', 'Microsoft-Windows-EditionPack-Professional-Package.ESD'),
    ('uup-22631.7711-features', 'tools/pdb_offset_generator/uup-22631.7711-links.json', 'Microsoft-Windows-Client-Features-Package.ESD'),
    ('uup-28020.2623-win4', 'tools/pdb_offset_generator/uup-28020.2623-links.json', 'Microsoft-Win4-Feature.esd'),
    ('uup-28020.2623-editionpack', 'tools/pdb_offset_generator/uup-28020.2623-links.json', 'Microsoft-Windows-EditionPack-Professional-Package.esd'),
    ('KB5131087', 'tools/pdb_offset_generator/uup-22631.7711-links.json', 'Windows11.0-KB5131087-x64.psf'),
    ('KB5136483-wim', 'tools/pdb_offset_generator/uup-22631.7714-links.json', 'Windows11.0-KB5136483-x64.wim'),
    ('KB5136483', 'tools/pdb_offset_generator/uup-22631.7714-links.json', 'Windows11.0-KB5136483-x64.psf'),
    ('uup-28020.2623-features', 'tools/pdb_offset_generator/uup-28020.2623-links.json', 'Microsoft-Windows-Client-Features-Package.esd'),
]
total = 0
for directory, manifest, name in jobs:
    folder = (root / directory).resolve()
    if folder.parent != root:
        raise ValueError('unexpected resolved directory')
    package = folder / name
    item = json.loads(Path(manifest).read_text(encoding='utf-8'))['response']['files'][name]
    with package.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if package.stat().st_size != int(item['size']) or digest != item['sha256'].lower():
        raise ValueError('package verification failed: ' + directory)
    plan = json.loads((folder / 'ranges.json').read_text(encoding='utf-8'))
    parts = [folder / f'range-{i:02d}.part' for i in range(len(plan['ranges']))]
    if not any(p.exists() for p in parts) and not list(folder.glob('range-*.part')):
        continue
    if set(folder.glob('range-*.part')) != set(parts) or any(not p.is_file() for p in parts):
        raise ValueError('unexpected parts: ' + directory)
    for part, span in zip(parts, plan['ranges']):
        if part.stat().st_size != span['end'] - span['start'] + 1:
            raise ValueError('incomplete part: ' + str(part))
    removed = sum(p.stat().st_size for p in parts)
    for part in parts:
        part.unlink()
    total += removed
    print(directory, 'verified and removed duplicate bytes', removed, flush=True)
print('total bytes', total, flush=True)
