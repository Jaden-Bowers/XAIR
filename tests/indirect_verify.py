"""Check supplied register and input-object targets through the CLI."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def fixture(instruction):
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128)
    struct.pack_into('<4sHHIIIHH', data, 128, b'PE\0\0', 0x8664, 1,
                     0, 0, 0, 240, 0x22)
    opt = 152
    struct.pack_into('<H', data, opt, 0x20b)
    struct.pack_into('<IIQII', data, opt + 16, 4096, 4096,
                     0x140000000, 4096, 512)
    struct.pack_into('<II', data, opt + 56, 8192, 512)
    struct.pack_into('<H', data, opt + 68, 1)
    struct.pack_into('<I', data, opt + 108, 16)
    struct.pack_into('<8sIIII12xI', data, opt + 240, b'CODE',
                     512, 4096, 512, 512, 0x60000020)
    data[512:512 + len(instruction)] = instruction
    data[512 + 0x80] = 0xc3
    data[512 + 0x90] = 0xc3
    return data


with tempfile.TemporaryDirectory() as temp:
    binary = Path(temp) / 'fixture.sys'
    common = [sys.argv[1], str(binary), '--entry', '0x140001000',
              '--site', '0x140001002', '--candidate', '0x140001080',
              '--candidate', '0x140001090', '--candidate', '0x1400010a0']
    cases = [
        (b'\xff\xd1\xc3', ['--reg', 'rcx=0x140001080,0x140001090']),
        (b'\xff\x11\xc3', ['--reg', 'rcx=0x5000', '--object',
                           '0x5000:8', '--ptr',
                           '0x5000=0x140001080,0x140001090']),
    ]
    for code, supplied in cases:
        binary.write_bytes(fixture(code))
        process = subprocess.run(common + supplied, capture_output=True,
                                 text=True, timeout=20)
        assert process.returncode == 0, process
        report = json.loads(process.stdout)
        assert report['reached_states'] >= 1, report
        assert report['witness_target'] in ('0x140001080', '0x140001090'), report
        assert [item['result'] for item in report['candidates']] == [
            'possible', 'possible', 'unknown'], report
        assert report['other'] == 'unknown', report
