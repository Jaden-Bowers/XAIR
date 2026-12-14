"""Exercise the native binary adapter through the shared Python graph reader."""

from io import StringIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from xair.graph import Graph


def tiny_elf():
    # entry calls a function returning 42, then returns.
    code = bytes.fromhex("e8 01 00 00 00 c3 b8 2a 00 00 00 c3")
    ident = b"\x7fELF\x02\x01\x01"
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x1000, 64,
                         0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 120, 0x1000, 0x1000,
                          len(code), len(code), 1)
    return header + segment + code


def main(tool):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "example.elf"
        path.write_bytes(tiny_elf())
        data = subprocess.check_output([tool, path], text=True)
        graph = Graph.load(StringIO(data))
        assert graph.export() == json.loads(data)
        assert len(list(graph.select("operation", opcode="return"))) == 2
        entries = {n["origin"]["address"]: n["id"] for n in graph.select("function")}
        blocks = list(graph.related(entries["0x1000"], "contains"))
        call = next(graph.select("call"))
        assert call["origin"]["address"] == "0x1000"
        assert any(call["id"] in graph.related(b, "contains") for b in blocks)
        assert entries["0x1006"] in graph.related(call["id"], "calls")
        constant = next(graph.select("constant", value="0x2a"))
        assert list(graph.related(constant["id"], "flow"))
        path.write_bytes(b"not an ELF")
        result = subprocess.run([tool, path], capture_output=True)
        assert result.returncode != 0 and not result.stdout


if __name__ == "__main__":
    main(sys.argv[1])
