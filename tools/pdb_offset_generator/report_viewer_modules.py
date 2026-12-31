"""Compare module versions in the original and current matrices."""
import csv
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

root = Path(r'F:\KswordPDB\PDB')
work = root / 'logs/viewer-version-merge'
def read(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))
before = read(work / 'matrix-before-viewer-merge/kernel-module-matrix.csv')
after = read(root / 'matrix/kernel-module-matrix.csv')
versions = [defaultdict(set), defaultdict(set)]
refs = [defaultdict(set), defaultdict(set)]
for idx, rows in enumerate((before, after)):
    for row in rows:
        name = row['module'].lower()
        if name == 'ntkrla57.exe':
            continue
        versions[idx][name].add(row['version'])
        refs[idx][name].add((row['version'], row['actualSha256'].lower()))
names = sorted(set(versions[0]) | set(versions[1]))
lines = ['# 各模块版本合并统计', '', f'生成时间：{datetime.now(timezone.utc).isoformat()}', '',
         '以合并前矩阵备份为基线；版本按 PE 实际版本字符串去重，文件条目按版本和 SHA-256 去重。排除 ntkrla57.exe。', '',
         '| 模块 | 原版本数 | 当前版本数 | 新增版本数 | 新增文件条目数 |', '| --- | ---: | ---: | ---: | ---: |']
for name in names:
    old, new = versions[0][name], versions[1][name]
    lines.append(f'| {name} | {len(old)} | {len(new)} | {len(new-old)} | {len(refs[1][name]-refs[0][name])} |')
lines += ['', f"模块数：{len(names)}；新增版本合计：{sum(len(versions[1][n]-versions[0][n]) for n in names)}；新增文件条目合计：{sum(len(refs[1][n]-refs[0][n]) for n in names)}。", '']
dest = work / 'module-version-report.md'
dest.write_text('\n'.join(lines), encoding='utf-8')
print('\n'.join(lines))
