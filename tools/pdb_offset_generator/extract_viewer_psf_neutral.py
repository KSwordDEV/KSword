"""Extract indexed neutral payloads for existing module names, retaining provenance."""
import hashlib
import argparse
import json
import ntpath
import xml.etree.ElementTree as ET
from pathlib import Path
from acquire_viewer_candidates import WORK

parser = argparse.ArgumentParser()
parser.add_argument('--package', type=Path, default=WORK / 'packages' / 'KB5101682-extract')
parser.add_argument('--index', default='metadata/express.psf.cix.xml')
parser.add_argument('--psf', default='Windows11.0-KB5101682-x64.psf')
args = parser.parse_args()
package = args.package
items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
names = {item['module'] for item in items}
ns = '{urn:ContainerIndex}'
files = ET.parse(package / args.index).getroot().find(ns + 'Files')
out = package / 'neutral'
out.mkdir(exist_ok=True)
with (package / args.psf).open('rb') as source:
    for f in files:
        name = f.get('name', '')
        module = ntpath.basename(name).lower()
        if not name.startswith('amd64_') or module not in names or ntpath.basename(ntpath.dirname(name)) != 'n':
            continue
        record = f.find('.//' + ns + 'Source')
        if record is None or record.get('type') != 'RAW':
            continue
        source.seek(int(record.get('offset')))
        data = source.read(int(record.get('length')))
        expected = record.find(ns + 'Hash').get('value').lower()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('PSF payload hash mismatch: ' + name)
        dest = out / f.get('id') / module
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes(data)
        print(module, len(data), data[:8].hex(), expected, flush=True)
