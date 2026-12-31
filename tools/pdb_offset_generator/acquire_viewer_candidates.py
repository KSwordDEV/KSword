"""Acquire snapshot candidates into the existing symbol corpus; resumable per hash."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import struct
import threading
from urllib.parse import quote
from uuid import UUID

import pefile
import requests
from ksword_thread_symbol_corpus import pdb_identity

ROOT = Path(r'F:\KswordPDB\PDB')
WORK = ROOT / 'logs' / 'viewer-version-merge'
SYMBOLS = 'https://msdl.microsoft.com/download/symbols/'
local = threading.local()

def get(url):
    if not hasattr(local, 'session'):
        local.session = requests.Session()
    response = local.session.get(url, timeout=(20, 120))
    response.raise_for_status()
    return response.content

def atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.' + str(threading.get_ident()) + '.part')
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)

def process(item, allow_alternate=False, local_path=None):
    module, version, sha, info = (item[k] for k in ('module', 'version', 'sha256', 'fileInfo'))
    receipt = WORK / ('alternate-receipts' if allow_alternate else 'receipts') / module / (sha + '.json')
    if receipt.exists():
        old = json.loads(receipt.read_text(encoding='utf-8'))
        if old.get('status') in ('complete', 'pe-only') and Path(old['pePath']).is_file():
            data = Path(old['pePath']).read_bytes()
            if hashlib.sha256(data).hexdigest() == old.get('actualSha256'):
                image = pefile.PE(data=data, fast_load=False)
                try:
                    fixed = getattr(image, 'VS_FIXEDFILEINFO', [])
                    if fixed:
                        f = fixed[0]
                        actual_version = f'{f.FileVersionMS >> 16}.{f.FileVersionMS & 65535}.{f.FileVersionLS >> 16}.{f.FileVersionLS & 65535}'
                        target = ROOT / 'pe-store' / 'amd64' / module / (module + '.' + actual_version) / old['actualSha256'] / module
                        if not target.exists():
                            atomic(target, data)
                        old.update(indexVersion=version, version=actual_version, pePath=str(target))
                        atomic(receipt, json.dumps(old, ensure_ascii=False, indent=2).encode('utf-8'))
                finally:
                    image.close()
                return old['status']
    record = {'module': module, 'version': version, 'expectedSha256': sha, 'datasets': item['datasets']}
    try:
        stamp, size = int(info['timestamp']), int(info['virtualSize'])
        pe_url = SYMBOLS + quote(module) + '/' + f'{stamp:08X}{size:x}' + '/' + quote(module)
        data = Path(local_path).read_bytes() if local_path else get(pe_url)
        actual = hashlib.sha256(data).hexdigest()
        if actual != sha and not allow_alternate:
            raise ValueError('PE SHA256 mismatch: ' + actual)
        image = pefile.PE(data=data, fast_load=False)
        try:
            if image.FILE_HEADER.Machine != 0x8664 or image.FILE_HEADER.TimeDateStamp != stamp or image.OPTIONAL_HEADER.SizeOfImage != size:
                raise ValueError('PE header identity mismatch')
            fixed = getattr(image, 'VS_FIXEDFILEINFO', [])
            if not fixed:
                raise ValueError('PE fixed file version missing')
            f = fixed[0]
            actual_version = f'{f.FileVersionMS >> 16}.{f.FileVersionMS & 65535}.{f.FileVersionLS >> 16}.{f.FileVersionLS & 65535}'
            found = []
            for entry in getattr(image, 'DIRECTORY_ENTRY_DEBUG', []):
                raw = image.get_data(entry.struct.AddressOfRawData, entry.struct.SizeOfData)
                if entry.struct.Type == 2 and raw[:4] == b'RSDS' and len(raw) >= 25:
                    name = PureWindowsPath(raw[24:].split(b'\0', 1)[0].decode('utf-8', 'replace')).name
                    found.append((name, UUID(bytes_le=raw[4:20]).hex.upper(), struct.unpack_from('<I', raw, 20)[0]))
            if len(set(found)) != 1:
                raise ValueError('PE requires one RSDS identity')
            name, guid, age = found[0]
            if not name or name in ('.', '..') or any(c in name for c in '/\\:'):
                raise ValueError('invalid PDB name')
        finally:
            image.close()
        pe_path = ROOT / 'pe-store' / 'amd64' / module / (module + '.' + actual_version) / actual / module
        atomic(pe_path, data)
        key = guid + f'{age:X}'
        pdb_path = ROOT / 'pdb-cache' / 'amd64' / name / key / name
        record.update(indexVersion=version, version=actual_version, pePath=str(pe_path), actualSha256=actual, timestamp=stamp, imageSize=size,
                      pdbName=name, pdbGuid=guid, pdbAge=age, pdbSymbolKey=key,
                      peUrl=pe_url if not local_path else '', localSource=str(local_path) if local_path else '')
        try:
            pdb_data = pdb_path.read_bytes() if pdb_path.is_file() else get(SYMBOLS + quote(name) + '/' + key + '/' + quote(name))
            import io
            identity = pdb_identity(io.BytesIO(pdb_data))
            if identity['guid'].replace('-', '').upper() != guid:
                raise ValueError('PDB GUID mismatch')
            if not pdb_path.is_file():
                atomic(pdb_path, pdb_data)
            record.update(status='complete', pdbPath=str(pdb_path), pdbIdentity=identity)
        except Exception as exc:
            record.update(status='pe-only', pdbError=str(exc))
    except Exception as exc:
        record.update(status='failed', error=str(exc))
    atomic(receipt, json.dumps(record, ensure_ascii=False, indent=2).encode('utf-8'))
    return record['status']

def main():
    candidates = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    totals = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for i, result in enumerate(pool.map(process, candidates), 1):
            totals[result] = totals.get(result, 0) + 1
            if i % 100 == 0:
                print(i, '/', len(candidates), totals, flush=True)
    print('finished', totals, flush=True)

if __name__ == '__main__':
    main()
