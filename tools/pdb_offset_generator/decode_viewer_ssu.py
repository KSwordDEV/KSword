"""Restore the servicing decoder from the package's indexed PA30 chain."""
import ctypes
import hashlib
from pathlib import Path
from acquire_viewer_candidates import WORK
class DeltaInput(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t), ('editable', ctypes.c_int)]

class DeltaOutput(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t)]

root = WORK / 'packages' / 'KB5101682-extract' / 'ssu'
api = ctypes.WinDLL(str(Path(__file__).with_name('UpdateCompression.dll').resolve()), use_last_error=True)
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, DeltaInput, DeltaInput, ctypes.POINTER(DeltaOutput)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]

def apply(source, patch):
    a = ctypes.create_string_buffer(source) if source else None
    b = ctypes.create_string_buffer(patch)
    out = DeltaOutput()
    if not api.ApplyDeltaB(0, DeltaInput(ctypes.addressof(a) if a else None, len(source), 0), DeltaInput(ctypes.addressof(b), len(patch), 0), ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), 'ApplyDeltaB failed')
    try:
        return ctypes.string_at(out.start, out.size)
    finally:
        api.DeltaFree(out.start)

base = apply(b'', (root / '7').read_bytes())
assert hashlib.sha256(base).hexdigest() == '43367a28c67771b9ad9aebb0b2a800b6f4ad30e7c7ad2c1cee463026c872c346'
result = apply(base, (root / '18').read_bytes())
print('restored decoder length', len(result), 'sha256', hashlib.sha256(result).hexdigest(), flush=True)
assert hashlib.sha256(result).hexdigest() == 'c460d8b18e03e872dd1e511cd7a6deb5ee59e9205f39be7da0574aa0d6ecb9a8'
(root / 'UpdateCompression.dll').write_bytes(result)
print('decoder restored and matched package index')
