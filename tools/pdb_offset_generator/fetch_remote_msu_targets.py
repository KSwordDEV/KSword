"""Extract WIM metadata and verified module PSF slices from an uncompressed MSU WIM."""
import argparse
import concurrent.futures
import hashlib
import json
import ntpath
import struct
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import requests

parser = argparse.ArgumentParser()
parser.add_argument('--manifest', type=Path, required=True)
parser.add_argument('--name', required=True)
parser.add_argument('--package', required=True)
args = parser.parse_args()
work = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge')
dest = work/'packages'/args.package
item = json.loads(args.manifest.read_text(encoding='utf-8'))['response']['files'][args.name]
url, file_size = item['url'], int(item['size'])

def read_range(offset, length):
    end = offset + length - 1
    for attempt in range(6):
        try:
            response = requests.get(url, headers={'Range': f'bytes={offset}-{end}'}, timeout=(30,120))
            response.raise_for_status()
            if response.status_code != 206 or not response.headers.get('Content-Range','').startswith(f'bytes {offset}-{end}/') or len(response.content) != length:
                raise ValueError('unexpected byte range')
            return response.content
        except requests.RequestException:
            if attempt == 5:
                raise

def descriptor(buf, offset):
    size_flags, start, original = struct.unpack_from('<QQQ', buf, offset)
    return size_flags & ((1<<56)-1), size_flags>>56, start, original

header = read_range(0,208)
if header[:8] != b'MSWIM\0\0\0':
    raise ValueError('MSU is not WIM')
lookup_len, lookup_flags, lookup_off, lookup_raw = descriptor(header,48)
if lookup_flags & 4 or lookup_len != lookup_raw or lookup_off + lookup_len > file_size:
    raise ValueError('unsupported compressed WIM lookup table')
lookup = read_range(lookup_off,lookup_len)
if len(lookup)%50:
    raise ValueError('invalid lookup length')
resources = {}
metadata = []
for offset in range(0,len(lookup),50):
    size, flags, start, original = descriptor(lookup,offset)
    if start + size > file_size:
        raise ValueError('resource extends beyond MSU')
    digest = lookup[offset+30:offset+50]
    resources[digest] = (size,flags,start,original)
    if flags & 2:
        metadata.append((size,flags,start,original))
if len(metadata) != 1 or metadata[0][1] & 4 or metadata[0][0] != metadata[0][3]:
    raise ValueError('unsupported MSU metadata')
directory = read_range(metadata[0][2],metadata[0][0])

def locate(suffix):
    name = args.name[:-4] + suffix
    needle = name.encode('utf-16le')
    pos = directory.find(needle)
    if pos < 38 or directory.find(needle,pos+1) != -1:
        raise ValueError('missing or ambiguous resource name: '+name)
    digest = directory[pos-38:pos-18]
    if digest not in resources:
        raise ValueError('directory resource identity not in lookup')
    size,flags,start,original = resources[digest]
    if flags != 0 or size != original:
        raise ValueError('resource is not stored verbatim')
    return name,digest,size,start

wim_name,wim_hash,wim_size,wim_offset = locate('.wim')
psf_name,_,psf_size,psf_offset = locate('.psf')
dest.mkdir(parents=True,exist_ok=True)
wim_path = dest/wim_name
if not wim_path.exists():
    stride = (wim_size+15)//16
    spans = [(start,min(stride,wim_size-start)) for start in range(0,wim_size,stride)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        parts = list(pool.map(lambda x: read_range(wim_offset+x[0],x[1]),spans))
    wim_data = b''.join(parts)
    if len(wim_data)!=wim_size or hashlib.sha1(wim_data).digest()!=wim_hash:
        raise ValueError('embedded WIM failed SHA-1 identity')
    wim_path.write_bytes(wim_data)
else:
    if wim_path.stat().st_size != wim_size or hashlib.sha1(wim_path.read_bytes()).digest()!=wim_hash:
        raise ValueError('cached WIM failed SHA-1 identity')
print('verified embedded WIM',wim_size,flush=True)
metadata_dir = dest/'metadata'
metadata_dir.mkdir(exist_ok=True)
subprocess.run([r'C:\Program Files\7-Zip\7z.exe','e','-y','-o'+str(metadata_dir),str(wim_path),'express.psf.cix.xml'],check=True,stdout=subprocess.DEVNULL)
ns = '{urn:ContainerIndex}'
tree = ET.parse(metadata_dir/'express.psf.cix.xml')
files = tree.getroot().find(ns+'Files')
names = {x['module'].lower() for x in json.loads((work/'candidates.json').read_text(encoding='utf-8'))['candidates']}
selected=[]
for entry in list(files):
    name=entry.get('name','');src=entry.find('.//'+ns+'Source')
    if (name.startswith('amd64_') and ntpath.basename(name).lower() in names
            and ntpath.basename(ntpath.dirname(name)) in ('f','n')
            and src is not None and src.get('type') == 'RAW'):
        offset,length=int(src.get('offset')),int(src.get('length'))
        if offset+length > psf_size:
            raise ValueError('PSF slice outside resource')
        selected.append((entry,src))
    else:
        files.remove(entry)
def fetch(pair):
    _,src=pair
    data=read_range(psf_offset+int(src.get('offset')),int(src.get('length')))
    if hashlib.sha256(data).hexdigest()!=src.find(ns+'Hash').get('value').lower():
        raise ValueError('PSF slice SHA-256 mismatch')
    return data
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    payloads=list(pool.map(fetch,selected))
with (dest/psf_name).open('wb') as out:
    for (_,src),payload in zip(selected,payloads):
        src.set('offset',str(out.tell()));out.write(payload)
tree.write(metadata_dir/'express.psf.cix.xml',encoding='utf-8',xml_declaration=True)
print('verified target slices',len(payloads),'bytes',sum(map(len,payloads)),flush=True)
