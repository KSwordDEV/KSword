"""Decode baseless PA31 payloads using Windows' own delta implementation."""
import ctypes
import argparse
from pathlib import Path
from acquire_viewer_candidates import WORK

class DeltaInput(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t), ('editable', ctypes.c_int)]

class DeltaOutput(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t)]

parser = argparse.ArgumentParser()
parser.add_argument('--package', type=Path, default=WORK / 'packages' / 'KB5101682-extract')
parser.add_argument('--decoder', type=Path, default=Path(__file__).with_name('UpdateCompression.dll'))
args = parser.parse_args()
api = ctypes.WinDLL(str(args.decoder.resolve()), use_last_error=True)
api.ApplyDeltaB.argtypes = [ctypes.c_ulonglong, DeltaInput, DeltaInput, ctypes.POINTER(DeltaOutput)]
api.ApplyDeltaB.restype = ctypes.c_int
api.DeltaFree.argtypes = [ctypes.c_void_p]
root = args.package
for path in (root / 'neutral').glob('*/*'):
    data = path.read_bytes()
    if data.startswith(b'MZ'):
        result = data
        dest = root / 'decoded' / path.parent.name / path.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(result)
        print(path.name, len(result), 'raw PE', flush=True)
        continue
    if data[:4] in (b'PA30', b'PA31'):
        delta = data
    elif data[4:8] in (b'PA30', b'PA31'):
        delta = data[4:]
    else:
        print(path.name, 'unsupported header', data[:8].hex(), flush=True)
        continue
    buf = ctypes.create_string_buffer(delta)
    out = DeltaOutput()
    if not api.ApplyDeltaB(0, DeltaInput(None, 0, 0), DeltaInput(ctypes.addressof(buf), len(delta), 0), ctypes.byref(out)):
        print(path.name, 'error', ctypes.get_last_error(), flush=True)
        continue
    try:
        result = ctypes.string_at(out.start, out.size)
    finally:
        api.DeltaFree(out.start)
    dest = root / 'decoded' / path.parent.name / path.name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(result)
    print(path.name, len(result), result[:4].hex(), flush=True)
