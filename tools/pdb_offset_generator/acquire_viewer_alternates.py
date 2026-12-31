"""Retain independently verified symbol-server collision results as separate PEs."""
import concurrent.futures
import json
from acquire_viewer_candidates import WORK, process

def main():
    candidates = json.loads((WORK / 'candidates.json').read_text(encoding='utf-8'))['candidates']
    items = []
    for item in candidates:
        path = WORK / 'receipts' / item['module'] / (item['sha256'] + '.json')
        if path.is_file():
            receipt = json.loads(path.read_text(encoding='utf-8'))
            if receipt.get('status') == 'failed' and 'PE SHA256 mismatch:' in receipt.get('error', ''):
                items.append(item)
    print('alternate candidates',len(items),flush=True)
    totals = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for i, result in enumerate(pool.map(lambda item: process(item, allow_alternate=True), items), 1):
            totals[result] = totals.get(result, 0) + 1
            if i % 100 == 0:
                print(i, '/', len(items), totals, flush=True)
    print('finished',totals,flush=True)

if __name__ == '__main__':
    main()
