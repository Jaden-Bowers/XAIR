"""Benign command-database controls. No build command should be executed."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from xair.project import analyze, database


class DriverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "compile_commands.json"
        self.source = self.root / "value.c"
        self.source.write_text("int value(void) { return 4; }")

    def save(self, **kwargs):
        self.db.write_text(json.dumps([dict(directory=".", file=self.source.name, **kwargs)]))

    def test_unsupported_flags_identify_entry_and_source(self):
        for unsupported in ("-Xclang", "-fplugin=unused", "@args.rsp", "-Wp,-MD,out",
                            "--config=unused", "-Wl,-rpath,test", "-include"):
            with self.subTest(flag=unsupported):
                self.save(arguments=["gcc", "-c", "value.c", unsupported])
                with self.assertRaisesRegex(ValueError, r"entry 0 .*value\.c"):
                    list(database(self.db))

    def test_malformed_database(self):
        for args in (None, [], ["cc", None], "cc -c value.c"):
            with self.subTest(args=args):
                self.save(arguments=args)
                with self.assertRaisesRegex(ValueError, r"value\.c"):
                    list(database(self.db))

    @unittest.skipUnless(shutil.which("clang"), "requires clang")
    def test_cmake_flags_launcher_and_cache(self):
        headers = self.root / "include path"
        headers.mkdir()
        (headers / "input.h").write_text("#define RESULT 13\n")
        self.source.write_text('#include <input.h>\nint value(void) { return RESULT; }')
        self.save(command='ccache /usr/bin/gcc -isystem "include path" -O2 -g -DNDEBUG '
                  '--target=x86_64-linux-gnu -fPIC -fvisibility=hidden -fno-strict-aliasing -Werror=return-type '
                  '-Wno-unused-parameter -Wall -Wextra -pipe -std=gnu11 -MMD -MT value.o '
                  '-MFvalue.d -o value.o -c value.c')
        for reused in (False, True):
            g = analyze(commands=self.root, cache=self.root / "cache", profile=True)
            self.assertTrue(list(g.select("constant", value=13)))
            profile = g.metadata["profile"]
            item, = profile["files"]
            self.assertEqual(item["reused"], reused)
            self.assertGreater(item["nodes"], 0)
            self.assertGreaterEqual(profile["elapsed_ms"], item["extraction_ms"])
        self.assertFalse((self.root / "value.o").exists())
        self.assertFalse((self.root / "value.d").exists())

    @unittest.skipUnless(shutil.which("clang"), "requires clang")
    def test_cpp_command_without_running_compiler_from_database(self):
        self.source = self.root / "number.cpp"
        self.source.write_text("constexpr int number() { return VALUE; }")
        self.save(arguments=["sccache", "nonexistent-compiler", "-DVALUE=42", "-fno-exceptions",
                             "-fno-rtti", "-std=c++17", "-Wconversion", "-O3", "-c", "number.cpp"])
        g = analyze(commands=self.db)
        self.assertTrue(list(g.select("constant", value=42)))
        self.assertNotIn("profile", g.metadata)

    @unittest.skipUnless(shutil.which("clang"), "requires clang")
    def test_compiler_timeout_and_bad_flags_are_localized(self):
        with patch("xair.project._run", side_effect=subprocess.TimeoutExpired("clang", 120)):
            with self.assertRaisesRegex(ValueError, r"value\.c: compiler timed out after 120s"):
                analyze([self.source])
        with self.assertRaisesRegex(ValueError, r"value\.c: Unsupported compilation"):
            analyze([self.source], flags=["-bad-option"])
