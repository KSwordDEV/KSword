"""Check whether the decoder can construct and apply a PE delta locally."""
import csv
import ctypes
import hashlib
import os
from pathlib import Path

root = Path(r'F:\KswordPDB\PDB')
api = ctypes.WinDLL(str(root / 'logs/viewer-version-merge/packages/KB5101682-extract/ssu/UpdateCompression.dll'), use_last_error=True)
class Input(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t), ('edit', ctypes.c_int)]
class Output(ctypes.Structure):
    _fields_ = [('p', ctypes.c_void_p), ('n', ctypes.c_size_t)]
api.CreateDeltaB.argtypes = [ctypes.c_longlong]*3 + [Input]*5 + [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(Output)]
api.CreateDeltaB.restype = ctypes.c_int
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, Input, Input, ctypes.POINTER(Output)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]
with (root / 'matrix/kernel-module-matrix.csv').open(encoding='utf-8-sig', newline='') as f:
    rows = [r for r in csv.DictReader(f) if r['module'].lower() == 'acpi.sys' and r['version'] in ('10.0.26100.1', '10.0.26100.1150')]
rows.sort(key=lambda r: r['version'] != '10.0.26100.1')
assert len(rows) == 2
source, target = [Path(r['pePath']).read_bytes() for r in rows]
a, b = ctypes.create_string_buffer(source), ctypes.create_string_buffer(target)
empty = Input(None, 0, 0)
src, dst = Input(ctypes.addressof(a), len(source), 0), Input(ctypes.addressof(b), len(target), 0)
patch = Output()
ctypes.set_last_error(0)
flags = int(os.environ.get('KSWORD_DELTA_FLAGS', '0'), 0)
ok = api.CreateDeltaB(0xF5, flags, 0, src, dst, empty, empty, empty, None, 0x800C, ctypes.byref(patch))
print('create', ok, 'error', ctypes.get_last_error(), flush=True)
if ok:
    out = Output()
    try:
        api.GetDeltaInfoB.argtypes = [Input, ctypes.c_void_p]
        api.GetDeltaInfoB.restype = ctypes.c_int
        info = ctypes.create_string_buffer(1024)
        if api.GetDeltaInfoB(Input(patch.p, patch.n, 0), info):
            print('file type', hex(int.from_bytes(info.raw[8:16], 'little')), 'flags', hex(int.from_bytes(info.raw[16:24], 'little')), flush=True)
        ctypes.set_last_error(0)
        ok = api.ApplyDeltaB(0, src, Input(patch.p, patch.n, 0), ctypes.byref(out))
        print('apply', ok, 'error', ctypes.get_last_error(), flush=True)
        if ok:
            print('target hash matches', hashlib.sha256(ctypes.string_at(out.p, out.n)).digest() == hashlib.sha256(target).digest(), flush=True)
            api.DeltaFree(out.p)
    finally:
        api.DeltaFree(patch.p)
