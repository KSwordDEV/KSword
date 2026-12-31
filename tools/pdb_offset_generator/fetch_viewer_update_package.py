"""Download a resumable update package for offline corpus inspection."""
import hashlib
from pathlib import Path
import requests

URL = 'https://dl.comss.org/download/Windows11.0-KB5101682-x64.msu'
EXPECTED = 'e884dac78d429d2f3b2b6274c2ec4df09e0b5951bea94a96cfa76634052b7d7c'
SIZE = 4890601155
ROOT = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages')

def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    destination = ROOT / 'Windows11.0-KB5101682-x64.msu'
    partial = destination.with_suffix('.msu.part')
    if destination.exists():
        with destination.open('rb') as source:
            digest = hashlib.file_digest(source, 'sha256').hexdigest()
        if destination.stat().st_size == SIZE and digest == EXPECTED:
            print('already verified',destination,flush=True)
            return
        raise ValueError('existing final package does not match expected identity')
    offset = partial.stat().st_size if partial.exists() else 0
    if offset > SIZE:
        raise ValueError('partial exceeds expected size')
    if offset < SIZE:
        headers = {'Range': f'bytes={offset}-'} if offset else {}
        with requests.get(URL, headers=headers, stream=True, timeout=(30,120)) as response:
            response.raise_for_status()
            if offset and (response.status_code != 206 or not response.headers.get('Content-Range','').startswith(f'bytes {offset}-')):
                raise ValueError('server did not honor requested resume offset')
            with partial.open('ab' if offset else 'wb') as output:
                next_report = offset + 512 * 1024 * 1024
                for block in response.iter_content(1024 * 1024):
                    if block:
                        output.write(block)
                        offset += len(block)
                        if offset >= next_report:
                            print('downloaded',offset,'/',SIZE,flush=True)
                            next_report = offset + 512 * 1024 * 1024
    if partial.stat().st_size != SIZE:
        raise ValueError(f'incomplete package: {partial.stat().st_size}/{SIZE}')
    with partial.open('rb') as source:
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
    if digest != EXPECTED:
        raise ValueError('package SHA256 mismatch: ' + digest)
    partial.replace(destination)
    print('verified',destination,'sha256',digest,flush=True)

if __name__ == '__main__':
    main()
