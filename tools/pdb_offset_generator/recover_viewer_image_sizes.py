"""Resolve missing image sizes from PE section metadata, then acquire candidates."""
import concurrent.futures
import argparse
import json
import threading
from urllib.parse import quote
import requests
from acquire_viewer_candidates import WORK, SYMBOLS, process

local = threading.local()

def recover(item):
    info = item['fileInfo']
    receipt = WORK / 'receipts' / item['module'] / (item['sha256'] + '.json')
    if not receipt.exists():
        return 'not-yet-attempted'
    old = json.loads(receipt.read_text(encoding='utf-8'))
    if old.get('status') in ('complete', 'pe-only'):
        return 'already-acquired'
    try:
        start = int(info['lastSectionVirtualAddress'])
        end = (start + int(info['size']) - int(info['lastSectionPointerToRawData']) + 4095) & ~4095
        if not hasattr(local, 'session'):
            local.session = requests.Session()
        matches = []
        for size in range(end, start, -4096):
            url = SYMBOLS + quote(item['module']) + '/' + f"{int(info['timestamp']):08X}{size:x}" + '/' + quote(item['module'])
            response = local.session.head(url, timeout=(15, 30), allow_redirects=False)
            status = response.status_code
            response.close()
            if status == 405:
                response = local.session.get(url, headers={'Range': 'bytes=0-0'}, stream=True,
                                             timeout=(15, 30), allow_redirects=False)
                status = response.status_code
                response.close()
            if status in (200, 206, 301, 302, 307, 308):
                matches.append(size)
            elif status != 404:
                return 'probe-http-' + str(status)
        if len(matches) != 1:
            return 'probe-matches-' + str(len(matches))
        enriched = {**item, 'fileInfo': {**info, 'virtualSize': matches[0]}}
        return process(enriched)
    except Exception as exc:
        return 'probe-error:' + str(exc)[:100]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--completed-prefix', type=int, required=True,
                        help='Only inspect candidates covered by the primary process completed prefix')
    parser.add_argument('--start', type=int, default=0,
                        help='Zero-based start of the already completed candidate range')
    args = parser.parse_args()
    all_items = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    items = [item for item in all_items[args.start:args.completed_prefix] if 'virtualSize' not in item['fileInfo']]
    counts = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for i, status in enumerate(pool.map(recover, items), 1):
            counts[status] = counts.get(status, 0) + 1
            if i % 100 == 0:
                print(i, '/', len(items), counts, flush=True)
    print('finished', counts, flush=True)

if __name__ == '__main__':
    main()
