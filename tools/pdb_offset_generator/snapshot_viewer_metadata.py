"""Snapshot public viewer metadata for modules already present in the corpus."""
import concurrent.futures
import json
import pathlib
import time
import requests

BASE = 'https://1111111111111111111111111111111111111111111111111111111111111.softaa.org'
ROOT = pathlib.Path(r'F:\KswordPDB\PDB')
OUT = ROOT / 'logs' / 'viewer-version-merge' / 'metadata'
MODULES = sorted(p.name.lower() for p in (ROOT / 'pe-store' / 'amd64').iterdir()
                 if p.is_dir() and p.name.lower() != 'ntkrla57.exe')

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    jobs = []
    summary = {'modules': MODULES, 'datasets': {}, 'errors': []}
    for arch in ('x64', 'insider'):
        response = requests.get(BASE + '/api/index', params={'arch': arch}, timeout=60)
        response.raise_for_status()
        index = response.json()
        names = {s.lower() for s in index['files']}
        selected = [m for m in MODULES if m in names]
        summary['datasets'][arch] = {'selected': selected, 'indexSource': index.get('source'),
                                     'indexFetchedAt': index.get('fetchedAt')}
        jobs.extend((arch, name) for name in selected)

    def fetch(job):
        arch, name = job
        dest = OUT / arch / (name + '.json.gz')
        if dest.exists():
            import gzip
            with gzip.open(dest, 'rt', encoding='utf-8') as f:
                json.load(f)
            return (job, 'existing')
        response = requests.get(BASE + '/api/metadata', params={'arch': arch, 'file': name}, timeout=90)
        response.raise_for_status()
        import gzip
        data = response.content
        json.loads(gzip.decompress(data))
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix('.part')
        tmp.write_bytes(data)
        tmp.replace(dest)
        return (job, 'saved')

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(fetch, job): job for job in jobs}
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            try:
                future.result()
            except Exception as exc:
                summary['errors'].append({'job': futures[future], 'error': str(exc)})
            if i % 25 == 0:
                print(f'{i}/{len(jobs)} errors={len(summary["errors"])}', flush=True)
    summary['completedUnix'] = time.time()
    (OUT.parent / 'metadata-snapshot.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'completed={len(jobs)} errors={len(summary["errors"])}', flush=True)

if __name__ == '__main__':
    main()
