"""Check compressed symbols for the newly recovered 26100 chain."""
import concurrent.futures
import json
from collections import Counter
from recover_viewer_compressed_pdb import recover
from acquire_viewer_candidates import WORK

paths = []
for path in (WORK/'receipts').glob('*/*.json'):
    rec = json.loads(path.read_text(encoding='utf-8'))
    source = rec.get('localSource','').lower()
    if rec.get('status') == 'pe-only' and ('uup-26300.9032' in source or 'packages\\chained' in source):
        paths.append(path)
print('checking',len(paths),'compressed PDB identities',flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    results = list(pool.map(recover, paths))
report = [{'receipt':str(p),'result':s} for p,s in zip(paths,results)]
dest = WORK/'chain-compressed-pdb-results.json'
dest.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print('finished',dict(Counter(s.split(':',1)[0] for s in results)),flush=True)
