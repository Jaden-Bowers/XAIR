"""Exercise reporting with synthetic PE32+ files without executing them."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def image(writable):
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
    flags = 0x60000020 | (0x80000000 if writable else 0)
    struct.pack_into('<8sIIII12xI', data, opt + 240, b'CODE', 1, 4096, 512, 512, flags)
    data[512] = 0xc3  # ret
    return data


def analyze(path, *options):
    return json.loads(subprocess.check_output(
        [sys.argv[1], 'analyze', '--json', *options, str(path)]))


with tempfile.TemporaryDirectory() as tmp:
    fixture = Path(tmp) / 'test.sys'
    cache = str(Path(tmp) / 'graph.cache')
    for writable in (False, True):
        fixture.write_bytes(image(writable))
        result = analyze(fixture, '--balanced')
        assert result['packed_or_obfuscated'] is None
        assert result['layout'] == dict(writable_executable=writable,
                                        overlaps=False, duplicate_names=False)
        assert result['analysis_incomplete'] is False, result
        assert result['analysis_incomplete_reasons'] == []
        assert result['completeness']['exact_blocks'] == result['nodes'] > 0
        assert result['unresolved_transfers']['calls'] == 0
        assert result['unresolved_transfers']['jumps'] == 0
        assert result['instruction_accounting']['exact_block_instructions'] == 1

    graph = analyze(fixture, '--graph-only', '--cache', cache)
    assert graph['analysis_incomplete'] and graph['graph_only']
    assert graph['analysis_incomplete_reasons'] == ['semantics_not_requested']
    cached = analyze(fixture, '--graph-only', '--cache', cache)
    assert cached['cache_hit']
    for key in ('layout', 'analysis_incomplete', 'analysis_incomplete_reasons', 'completeness'):
        assert cached[key] == graph[key]
    for key in ('instructions_decoded', 'bytes_decoded', 'decoded_attempts',
                'skipped_instructions', 'analyzed_instruction_population',
                'unsupported_blocks', 'peak_memory_bytes'):
        assert cached['stats'][key] is None
    for key in ('decoded_attempts', 'skipped_instructions',
                'analyzed_instruction_population'):
        assert cached['semantic_coverage'][key] is None

    for op, kind in ((b'\xff\xd0\xc3', 'calls'), (b'\xff\xe0', 'jumps')):
        data = image(False)
        data[512:512 + len(op)] = op
        struct.pack_into('<I', data, 400, len(op))
        fixture.write_bytes(data)
        cold = analyze(fixture, '--balanced', '--cache', cache)
        warm = analyze(fixture, '--balanced', '--cache', cache)
        assert cold['build_stats_available'] and not warm['build_stats_available']
        assert warm['cache_hit'] and not cold['cache_hit']
        assert cold['unresolved_transfers'][kind] == 1
        assert cold['indirect_coverage'][kind]['unknown'] == 1
        assert cold['indirect_coverage']['total']['external'] == 0
        assert cold['indirect_coverage'] == warm['indirect_coverage']
        assert cold['completeness']['unresolved_indirects'] == 1
        assert cold['stats']['call_sites'] == warm['stats']['call_sites']
        for key in ('unresolved_transfers', 'instruction_accounting', 'completeness'):
            assert cold[key] == warm[key]
        for key in ('exact_instructions', 'opaque_instructions', 'unique_instructions'):
            assert cold['semantic_coverage'][key] == warm['semantic_coverage'][key]
        assert warm['semantic_coverage']['decoded_attempts'] is None
