"""End-to-end binary lifting, symbolic execution, and terminal query oracle."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def fixture(code, writable=False):
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128)
    struct.pack_into('<4sHHIIIHH', data, 128, b'PE\0\0', 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 152
    struct.pack_into('<H', data, opt, 0x20b)
    struct.pack_into('<IIQII', data, opt + 16, 4096, 4096, 0x140000000, 4096, 512)
    struct.pack_into('<II', data, opt + 56, 8192, 512)
    struct.pack_into('<H', data, opt + 68, 1)
    struct.pack_into('<I', data, opt + 108, 16)
    struct.pack_into('<8sIIII12xI', data, opt + 240, b'CODE', 512,
                     4096, 512, 512, 0xe0000020 if writable else 0x60000020)
    data[512:512 + len(code)] = code
    return data


with tempfile.TemporaryDirectory() as temp:
    file = Path(temp) / 'driver.sys'
    file.write_bytes(fixture(b'\xb8\x2a\x00\x00\x00\xc3'))
    for value, expected in ((42, 'possible'), (43, 'impossible')):
        p = subprocess.run([sys.argv[1], str(file), 'zero_extend', 'eq', str(value)],
                           capture_output=True, text=True, timeout=15)
        result = json.loads(p.stdout)
        assert p.returncode == 0 and result['verdict'] == expected, (p, result)
        assert result['terminal_states'] == 1 and result['unknown_states'] == 0
        assert result['states_processed'] >= 1 and result['limits_reached'] == 0
        assert result['peak_memory_bytes'] is None
    p = subprocess.run([sys.argv[1], str(file), 'zero_extend', 'eq', '42',
                        '--entry', '0x140001000', '--states', '256'],
                       capture_output=True, text=True, timeout=15)
    assert p.returncode == 0 and json.loads(p.stdout)['verdict'] == 'possible', p
    p = subprocess.run([sys.argv[1], str(file), 'mem:0x140001000', 'eq', '184',
                        '--at', '0x140001000'],
                       capture_output=True, text=True, timeout=15)
    result = json.loads(p.stdout)
    assert p.returncode == 0 and result['verdict'] == 'possible', (p, result)
    assert result['query_point'] == 'block_entry' and result['query_states'] == 1
    p = subprocess.run([sys.argv[1], str(file), 'mem:0x140001000', 'eq', '440',
                        '--at', '0x140001000'],
                       capture_output=True, text=True, timeout=15)
    result = json.loads(p.stdout)
    assert p.returncode == 0 and result['verdict'] == 'impossible', (p, result)
    p = subprocess.run([sys.argv[1], str(file), 'mem:0xffffa10000020040', 'eq', '1',
                        '--entry', '0x140001000', '--at', '0x140001000',
                        '--wdm-layout', 'x64-28000', '--wdm-ioctl', '0x222000',
                        '--wdm-in', '4', '--wdm-out', '8'],
                       capture_output=True, text=True, timeout=15)
    result = json.loads(p.stdout)
    assert p.returncode == 2 and result['verdict'] == 'unknown', (p, result)
    assert result['request_model'] == 'wdm_x64_28000_conditional'
    assert result['query_states'] == 1 and result['matching_states'] == 1
    assert result['model_verdict'] == 'possible'
    file.write_bytes(fixture(b'\xff\xe0'))  # jmp rax has no known target
    p = subprocess.run([sys.argv[1], str(file), 'zero_extend', 'eq', '42'],
                       capture_output=True, text=True, timeout=15)
    result = json.loads(p.stdout)
    assert p.returncode == 2 and result['verdict'] == 'unknown', (p, result)

    # mov byte ptr [rip+0x5d], 42; ret. The target byte starts at 1.
    data = fixture(b'\xc6\x05\x5d\x00\x00\x00\x2a\xc3', writable=True)
    data[512 + 100] = 1
    file.write_bytes(data)
    for value, expected in ((42, 'possible'), (1, 'impossible')):
        p = subprocess.run([sys.argv[1], str(file), 'mem:0x140001064', 'eq', str(value)],
                           capture_output=True, text=True, timeout=15)
        result = json.loads(p.stdout)
        assert p.returncode == 0 and result['verdict'] == expected, (p, result)
