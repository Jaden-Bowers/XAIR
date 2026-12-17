"""Black-box checks for the stdin bit-vector protocol."""
import subprocess
import sys


def main(tool):
    def check(program, expected=None):
        result = subprocess.run([tool], input=program, text=True, capture_output=True, timeout=10)
        if expected is None:
            assert result.returncode != 0 and not result.stdout, (program, result)
        else:
            assert result.returncode == 0 and result.stdout == expected + "\n", (program, result)

    check("check", "sat")
    check("var 32\nvar 32\nult 0 1\nassume 2\ncheck\n", "sat")
    check("var 16\nconst 16 5\nult 0 1\nassume 2\nule 1 0\nassume 3\ncheck\n", "unsat")
    # Identical constants can intern to the same SYM ID. Protocol IDs stay distinct.
    check("const 8 255\nconst 8 255\nadd 0 1\nconst 8 254\neq 2 3\nassume 4\ncheck\n", "sat")
    check("const 8 255\nsext 0 64\nconst 64 18446744073709551615\neq 1 2\nassume 3\ncheck\n", "sat")
    check("var 8\nzext 0 32\ntrunc 1 8\nslt 2 0\nassume 3\ncheck\n", "unsat")
    check("const 1 0\nassume 0\ncheck\n", "unsat")
    check("var 8\nconst 8 2\nmul 0 1\nsub 2 0\nxor 3 0\nor 4 4\nand 5 0\n"
          "const 8 0\nsle 6 7\nassume 8\ncheck\n", "sat")
    for prefix in ("var 7", "var 32 extra", "const 8 256", "const 64 18446744073709551616",
                   "const 32 -1", "const 8 4x", "var 8\nassume 0", "var 8\nsext 0 8",
                   "var 8\ntrunc 0 16", "add 0 1", "var 8\nvar 16\neq 0 1",
                   "var 8\ninvalid 0 0", "check", "check garbage", "check\0",
                   "var 8\n" * 2048, " " * 129 + "var 8"):
        check(prefix + "\ncheck\n")
    check("var 8\n")


if __name__ == "__main__":
    main(sys.argv[1])
