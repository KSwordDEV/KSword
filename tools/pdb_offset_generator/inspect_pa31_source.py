"""Inspect PA31 target and optional source digests without reconstructing files."""
import hashlib
from pathlib import Path

class Bits:
    def __init__(self, data):
        if not data:
            raise ValueError('empty stream')
        self.data = data
        self.pos = 3
        self.end = len(data)*8 - (data[0] & 7)
    def read(self, count):
        if count < 0 or self.pos+count > self.end:
            raise ValueError('truncated stream')
        result = 0
        for i in range(count):
            result |= ((self.data[self.pos//8] >> (self.pos%8)) & 1) << i
            self.pos += 1
        return result
    def number(self, limit=16):
        n = 1
        while self.read(1) == 0:
            n += 1
            if n > limit:
                raise ValueError('integer width')
        return self.read(n*4)
    def buffer(self):
        length = self.number()
        self.pos = (self.pos+7) & ~7
        start = self.pos//8
        if (start+length)*8 > self.end:
            raise ValueError('buffer exceeds stream')
        self.pos += length*8
        return self.data[start:start+length]

def inspect(sample):
    delta = sample[4:] if sample[4:8] == b'PA31' else sample
    if delta[:4] != b'PA31':
        raise ValueError('not PA31')
    outer = Bits(delta[12:]); header = Bits(outer.buffer())
    types, kind, flags, size, algorithm = [header.number() for _ in range(5)]
    target = header.buffer()
    fields = [header.number(8) for _ in range(3)]
    source = header.buffer()
    return {'types':types, 'kind':kind, 'flags':flags, 'size':size, 'algorithm':algorithm,
            'target':target.hex(), 'fields':fields, 'source':source.hex()}

if __name__ == '__main__':
    sample = Path('tools/pdb_offset_generator/acpi-sample.delta').read_bytes()
    print(inspect(sample))
    base = Path(r'F:\KswordPDB\PDB\logs\viewer-version-merge\packages\rtm-26100.1\sample\acpi.sys')
    print('26100.1 base sha256', hashlib.sha256(base.read_bytes()).hexdigest())
