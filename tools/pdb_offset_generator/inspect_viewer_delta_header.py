"""Print decoder-reported header fields for indexed sample deltas."""
import ctypes
import ntpath
import xml.etree.ElementTree as ET
from acquire_viewer_candidates import WORK

class Input(ctypes.Structure):
    _fields_ = [('start', ctypes.c_void_p), ('size', ctypes.c_size_t), ('editable', ctypes.c_int)]

root = WORK / 'packages' / 'KB5101682-extract'
api = ctypes.WinDLL(str(root / 'ssu' / 'UpdateCompression.dll'), use_last_error=True)
api.GetDeltaInfoB.argtypes = [Input, ctypes.c_void_p]
api.GetDeltaInfoB.restype = ctypes.c_int
ns = '{urn:ContainerIndex}'
files = ET.parse(root / 'metadata' / 'express.psf.cix.xml').getroot().find(ns + 'Files')
with (root / 'Windows11.0-KB5101682-x64.psf').open('rb') as psf:
    for f in files:
        name = f.get('name', '')
        if not name.startswith('amd64_') or ntpath.basename(name) not in ('acpi.sys', 'hvservice.sys'):
            continue
        src = f.find('.//' + ns + 'Source')
        psf.seek(int(src.get('offset')))
        data = psf.read(int(src.get('length')))
        buf = ctypes.create_string_buffer(data[4:])
        out = ctypes.create_string_buffer(1024)
        ctypes.set_last_error(0)
        ok = api.GetDeltaInfoB(Input(ctypes.addressof(buf), len(data)-4, 0), out)
        print(name, 'magic', data[:8].hex(), 'ok', ok, 'error', ctypes.get_last_error(), 'header', out.raw[:96].hex())
