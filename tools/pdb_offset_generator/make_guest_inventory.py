import json
from pathlib import Path

root = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge')
items = json.loads((root / 'candidates.json').read_text(encoding='utf-8'))['candidates']
names = sorted({item['module'] for item in items})
script = "$names = @(" + ','.join("'" + name + "'" for name in names) + ")\n" + r'''
$set = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($n in $names) { [void]$set.Add($n) }
Get-ChildItem -LiteralPath C:\Windows\WinSxS -File -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $set.Contains($_.Name) } | ForEach-Object {
    $h = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
    [pscustomobject]@{Name=$_.Name;Path=$_.FullName;Hash=$h.Hash;Length=$_.Length}
  } | ConvertTo-Json -Compress
'''
Path('tools/pdb_offset_generator/guest_inventory.ps1').write_text(script, encoding='utf-8')
