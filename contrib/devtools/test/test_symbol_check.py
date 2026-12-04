"""Tests of contrib/devtools/symbol-check.py and of the check-symbols rule of
src/Makefile.am.

The programs checked are built in a temporary directory with cc or c++, some
against small shared libraries built there with a version script. Their
symbols carry the version names of the script's limits, and the libraries
take the name of an allowed library the programs do not otherwise need, so
only the version check decides. Some programs get their ELF machine field or
a dynamic symbol's st_other field changed after the link, for the AArch64
tables and for readelf's extra symbol column. A stub readelf prints a real
program's output with one change, for output the script cannot read.

The cases skip without cc or readelf (the cases with c++, cc -m32 or make
without those).

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "symbol-check.py")
MAKEFILE_AM = os.path.join(HERE, "..", "..", "..", "src", "Makefile.am")

X86_64_INTERPRETER = "/lib64/ld-linux-x86-64.so.2"
AARCH64_INTERPRETER = "/lib/ld-linux-aarch64.so.1"
EM_AARCH64 = 183

# A program that needs glibc and libm symbols only.
PLAIN = r"""
#include <math.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    (void)argv;
    printf("%f\n", cbrt((double)argc));
    return 0;
}
"""

# A program that needs glibc symbols only.
LIBC_ONLY = r"""
#include <stdio.h>
int main(int argc, char **argv)
{
    (void)argv;
    printf("%d\n", argc);
    return 0;
}
"""

# The shared library's function and object, and programs that use one each.
FAKE_LIBRARY = """
int fake_data = 42;
int fake_func(void) { return 1; }
"""
CALLS_FAKE_FUNC = r"""
#include <stdio.h>
int fake_func(void);
int main(void) { printf("%d\n", fake_func()); return 0; }
"""
READS_FAKE_DATA = r"""
#include <stdio.h>
extern int fake_data;
int main(void) { printf("%d\n", fake_data); return 0; }
"""

CXX_PROGRAM = """
#include <iostream>
#include <string>
int main() { std::string s("x"); std::cout << s << std::endl; return 0; }
"""
CXX_EXPORTS = """
namespace ns { int exported_function(int x) { return x + 1; } }
extern "C" int c_exported(void) { return 2; }
int main() { return ns::exported_function(0) + c_exported(); }
"""
EXPORTED_MANGLED = "_ZN2ns17exported_functionEi"
EXPORTED_DEMANGLED = "ns::exported_function(int)"

# The library name the fake libraries take.
ALLOWED_NAME = "libdl.so.2"


def set_machine(path, machine):
    """Sets the ELF header's e_machine field of path."""
    with open(path, "r+b") as f:
        f.seek(18)
        f.write(struct.pack("<H", machine))


def set_st_other(path, name, bits):
    """ORs bits into the st_other field of the dynamic symbol name of the
    64-bit little-endian ELF file path."""
    with open(path, "rb") as f:
        data = bytearray(f.read())
    assert data[4] == 2 and data[5] == 1, "not a 64-bit little-endian ELF file"
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3a)
    # sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, ...
    sections = [struct.unpack_from("<IIQQQQII", data, shoff + i * shentsize) for i in range(shnum)]
    for section in sections:
        if section[1] != 11:  # SHT_DYNSYM
            continue
        strings = sections[section[6]][4]
        for entry in range(section[4], section[4] + section[5], 24):
            start = strings + struct.unpack_from("<I", data, entry)[0]
            if data[start:data.index(b"\0", start)] == name.encode():
                data[entry + 5] |= bits
                with open(path, "wb") as f:
                    f.write(data)
                return
    raise AssertionError("no dynamic symbol " + name)


def make_first_dynamic_symbol_a_local_section(path):
    """Turns entry 1 of the .dynsym of the 64-bit little-endian ELF file path
    into an unversioned local section symbol (of section 1), with the
    table's first global entry after it, as a linker leaves a section symbol
    there."""
    with open(path, "rb") as f:
        data = bytearray(f.read())
    assert data[4] == 2 and data[5] == 1, "not a 64-bit little-endian ELF file"
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3a)
    for i in range(shnum):
        header = shoff + i * shentsize
        sh_type, = struct.unpack_from("<I", data, header + 4)
        sh_offset, = struct.unpack_from("<Q", data, header + 24)
        if sh_type == 11:  # SHT_DYNSYM
            entry = sh_offset + 24
            struct.pack_into("<I", data, entry, 0)  # st_name
            data[entry + 4] = 3  # st_info: STB_LOCAL, STT_SECTION
            struct.pack_into("<H", data, entry + 6, 1)  # st_shndx
            struct.pack_into("<I", data, header + 44, 2)  # sh_info: first global entry
        elif sh_type == 0x6fffffff:  # SHT_GNU_versym
            struct.pack_into("<H", data, sh_offset + 2, 0)  # VER_NDX_LOCAL
    with open(path, "wb") as f:
        f.write(data)


def script_env(**tools):
    """The environment for the script: the caller's without READELF and
    CPPFILT, plus tools."""
    env = {k: v for k, v in os.environ.items() if k not in ("READELF", "CPPFILT")}
    env.update(tools)
    return env


@unittest.skipUnless(shutil.which("cc") and shutil.which("readelf"), "needs cc and readelf")
class SymbolCheckTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test_symbol_check.")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def build(self, name, source, *args, compiler="cc", suffix=".c"):
        """Compiles and links source into the program name; returns its path."""
        src = os.path.join(self.dir, name + suffix)
        out = os.path.join(self.dir, name)
        with open(src, "w", encoding="utf8") as f:
            f.write(source)
        subprocess.run([compiler, src, "-o", out] + list(args), check=True, cwd=self.dir)
        return out

    def fake_library(self, version):
        """Builds libfake.so, its symbols under the version node version, in a
        directory of its own; returns the link arguments for it."""
        d = os.path.join(self.dir, "lib-" + version)
        if os.path.isdir(d):
            return ["-L" + d, "-lfake"]
        os.mkdir(d)
        with open(os.path.join(d, "fake.c"), "w", encoding="utf8") as f:
            f.write(FAKE_LIBRARY)
        with open(os.path.join(d, "fake.map"), "w", encoding="utf8") as f:
            f.write("%s { global: fake_func; fake_data; local: *; };\n" % version)
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "libfake.so", "fake.c", "-Wl,--version-script=fake.map",
                        "-Wl,-soname," + ALLOWED_NAME], check=True, cwd=d)
        return ["-L" + d, "-lfake"]

    def readelf(self, option, path):
        return subprocess.run(["readelf", option, "-W", path], check=True, stdout=subprocess.PIPE,
                               universal_newlines=True, env=dict(os.environ, LC_ALL="C")).stdout

    def dynamic_symbol(self, path, name):
        """The --dyn-syms line of the symbol name of path."""
        lines = [line for line in self.readelf("--dyn-syms", path).splitlines()
                 if re.search(r"\s%s(@|$)" % re.escape(name), line)]
        self.assertEqual(len(lines), 1, lines)
        return lines[0]

    def check(self, *files, **tools):
        """Runs the script on files; returns its exit status and stdout lines."""
        p = subprocess.run([sys.executable, SCRIPT] + list(files), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=script_env(**tools), cwd=self.dir)
        self.assertEqual(p.stderr, "")
        return p.returncode, p.stdout.splitlines()

    def assertPasses(self, path, **tools):
        self.assertEqual(self.check(path, **tools), (0, [path + ": OK"]))


class SymbolVersionTests(SymbolCheckTestCase):
    def test_program_with_glibc_and_libm_symbols_passes(self):
        prog = self.build("plain", PLAIN, "-lm")
        self.assertIn("Shared library: [libm.so.6]", self.readelf("-d", prog))
        self.assertPasses(prog)

    def test_version_needs_of_one_library_are_read(self):
        prog = self.build("libc_only", LIBC_ONLY)
        self.assertRegex(self.readelf("-V", prog), r"Version needs section '[^']*' contains 1 entry:")
        self.assertPasses(prog)

    def test_glibc_version_above_2_35_fails(self):
        prog = self.build("glibc_2_36", CALLS_FAKE_FUNC, *self.fake_library("GLIBC_2.36"))
        self.assertRegex(self.dynamic_symbol(prog, "fake_func"), r" UND fake_func@GLIBC_2\.36 \(\d+\)$")
        self.assertIn("File: " + ALLOWED_NAME, self.readelf("-V", prog))
        self.assertEqual(self.check(prog), (1, [
            prog + ": symbol fake_func from unsupported version GLIBC_2.36",
            prog + ": failed IMPORTED_SYMBOLS",
        ]))

    def test_glibc_version_2_35_passes(self):
        prog = self.build("glibc_2_35", CALLS_FAKE_FUNC, *self.fake_library("GLIBC_2.35"))
        self.assertRegex(self.dynamic_symbol(prog, "fake_func"), r" UND fake_func@GLIBC_2\.35 \(\d+\)$")
        self.assertPasses(prog)

    def test_gcc_version_above_4_3_0_fails(self):
        prog = self.build("gcc_4_4_0", CALLS_FAKE_FUNC, *self.fake_library("GCC_4.4.0"))
        self.assertEqual(self.check(prog), (1, [
            prog + ": symbol fake_func from unsupported version GCC_4.4.0",
            prog + ": failed IMPORTED_SYMBOLS",
        ]))

    def test_gcc_version_4_3_0_passes(self):
        prog = self.build("gcc_4_3_0", CALLS_FAKE_FUNC, *self.fake_library("GCC_4.3.0"))
        self.assertRegex(self.dynamic_symbol(prog, "fake_func"), r" UND fake_func@GCC_4\.3\.0 \(\d+\)$")
        self.assertPasses(prog)

    def test_other_version_names_fail(self):
        for version in ("GLIBC_PRIVATE", "OTHER_1.0", "UNNUMBERED"):
            with self.subTest(version=version):
                prog = self.build("other_" + version, CALLS_FAKE_FUNC, *self.fake_library(version))
                self.assertEqual(self.check(prog), (1, [
                    prog + ": symbol fake_func from unsupported version " + version,
                    prog + ": failed IMPORTED_SYMBOLS",
                ]))

    @unittest.skipUnless(shutil.which("c++"), "needs c++")
    def test_libstdcxx_symbols_and_library_fail(self):
        prog = self.build("cxx", CXX_PROGRAM, compiler="c++", suffix=".cpp")
        status, lines = self.check(prog)
        self.assertEqual(status, 1)
        symbols = [line for line in lines if " from unsupported version " in line]
        self.assertTrue(any(line.endswith(" GLIBCXX_3.4") for line in symbols), lines)
        self.assertTrue(any(re.search(r" CXXABI_[0-9.]+$", line) for line in symbols), lines)
        self.assertTrue(any("std::" in line for line in symbols), lines)
        self.assertFalse([line for line in symbols if line.startswith(prog + ": symbol _Z")])
        self.assertIn(prog + ": NEEDED library libstdc++.so.6 is not allowed", lines)
        self.assertRegex(lines[-1], r"^%s: failed IMPORTED_SYMBOLS .*LIBRARY_DEPENDENCIES$" % re.escape(prog))

    def test_copy_relocated_object_is_checked_as_an_import(self):
        for version, ok in (("GLIBC_2.35", True), ("GLIBC_2.36", False)):
            with self.subTest(version=version):
                prog = self.build("data_" + version, READS_FAKE_DATA, *self.fake_library(version))
                # The object is defined in the program (a copy relocation),
                # with the library's version.
                line = self.dynamic_symbol(prog, "fake_data")
                self.assertRegex(line, r" \d+ fake_data@%s \(\d+\)$" % re.escape(version))
                self.assertNotIn(" UND ", line)
                if ok:
                    self.assertPasses(prog)
                else:
                    self.assertEqual(self.check(prog), (1, [
                        prog + ": symbol fake_data from unsupported version " + version,
                        prog + ": failed IMPORTED_SYMBOLS",
                    ]))


class LibraryTests(SymbolCheckTestCase):
    def test_library_outside_the_list_fails(self):
        d = os.path.join(self.dir, "extra")
        os.mkdir(d)
        with open(os.path.join(d, "extra.c"), "w", encoding="utf8") as f:
            f.write(FAKE_LIBRARY)
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "libextra.so", "extra.c", "-Wl,-soname,libextra.so"],
                       check=True, cwd=d)
        prog = self.build("uses_extra", CALLS_FAKE_FUNC, "-L" + d, "-lextra")
        self.assertEqual(self.check(prog), (1, [
            prog + ": NEEDED library libextra.so is not allowed",
            prog + ": failed LIBRARY_DEPENDENCIES",
        ]))


@unittest.skipUnless(shutil.which("c++"), "needs c++")
class ExportTests(SymbolCheckTestCase):
    def test_exported_function_fails_with_its_demangled_name(self):
        prog = self.build("export_one", CXX_EXPORTS, "-Wl,--export-dynamic-symbol=" + EXPORTED_MANGLED,
                          compiler="c++", suffix=".cpp")
        self.assertEqual(self.check(prog), (1, [
            prog + ": export of symbol " + EXPORTED_DEMANGLED + " not allowed",
            prog + ": failed EXPORTED_SYMBOLS",
        ]))

    def test_every_exported_symbol_fails_but_the_ones_of_every_executable(self):
        prog = self.build("export_all", CXX_EXPORTS, "-rdynamic", compiler="c++", suffix=".cpp")
        status, lines = self.check(prog)
        self.assertEqual(status, 1)
        for name in ("main", "c_exported", EXPORTED_DEMANGLED):
            self.assertIn(prog + ": export of symbol " + name + " not allowed", lines)
        for name in ("_edata", "_end", "__bss_start", "_IO_stdin_used"):
            self.assertIn(" " + name, self.readelf("--dyn-syms", prog))
            self.assertNotIn(prog + ": export of symbol " + name + " not allowed", lines)
        self.assertEqual(lines[-1], prog + ": failed EXPORTED_SYMBOLS")

    def test_symbol_of_a_version_the_program_defines_is_an_export(self):
        with open(os.path.join(self.dir, "own.map"), "w", encoding="utf8") as f:
            f.write("OWN_1 { global: c_exported; local: *; };\n")
        prog = self.build("export_own", CXX_EXPORTS, "-Wl,--export-dynamic-symbol=c_exported",
                          "-Wl,--version-script=own.map", compiler="c++", suffix=".cpp")
        self.assertRegex(self.dynamic_symbol(prog, "c_exported"), r" c_exported@@OWN_1$")
        status, lines = self.check(prog)
        self.assertEqual(status, 1)
        self.assertIn(prog + ": export of symbol c_exported not allowed", lines)
        self.assertFalse([line for line in lines if "unsupported version" in line])
        self.assertEqual(lines[-1], prog + ": failed EXPORTED_SYMBOLS")


class LocalSymbolTests(SymbolCheckTestCase):
    def test_local_section_symbol_is_not_an_export(self):
        prog = self.build("local_section", LIBC_ONLY)
        make_first_dynamic_symbol_a_local_section(prog)
        p = subprocess.run(["readelf", "--dyn-syms", "-W", prog], check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, env=dict(os.environ, LC_ALL="C"))
        self.assertEqual(p.stderr, "")
        self.assertRegex(p.stdout, r"\n\s+1: [0-9a-f]+\s+0 SECTION LOCAL  DEFAULT\s+1 \S+\n")
        self.assertPasses(prog)


class InterpreterAndArchitectureTests(SymbolCheckTestCase):
    def test_other_interpreter_fails(self):
        prog = self.build("interp", PLAIN, "-lm", "-Wl,--dynamic-linker=/lib/ld-other.so.1")
        self.assertEqual(self.check(prog), (1, [
            prog + ": interpreter /lib/ld-other.so.1 is not allowed, expected " + X86_64_INTERPRETER,
            prog + ": failed INTERPRETER",
        ]))

    def test_static_program_fails_only_the_interpreter(self):
        prog = self.build("static", PLAIN, "-static", "-lm")
        self.assertIn("There is no dynamic section in this file.", self.readelf("-d", prog))
        self.assertEqual(self.check(prog), (1, [
            prog + ": no interpreter, expected " + X86_64_INTERPRETER,
            prog + ": failed INTERPRETER",
        ]))

    def test_32_bit_program_fails_the_architecture(self):
        try:
            prog = self.build("plain32", PLAIN, "-m32", "-lm")
        except subprocess.CalledProcessError:
            self.skipTest("cc cannot build 32-bit programs")
        self.assertEqual(self.check(prog), (1, [
            prog + ": architecture ELF32 little endian Intel 80386 is not supported",
            prog + ": failed ARCHITECTURE",
        ]))

    def test_aarch64_program_needs_the_aarch64_interpreter(self):
        prog = self.build("a64", PLAIN, "-lm", "-Wl,--dynamic-linker=" + AARCH64_INTERPRETER)
        self.assertEqual(self.check(prog), (1, [
            prog + ": interpreter " + AARCH64_INTERPRETER + " is not allowed, expected " + X86_64_INTERPRETER,
            prog + ": failed INTERPRETER",
        ]))
        set_machine(prog, EM_AARCH64)
        self.assertRegex(self.readelf("-h", prog), r"Machine:\s+AArch64")
        self.assertPasses(prog)
        plain = self.build("a64_plain", PLAIN, "-lm")
        set_machine(plain, EM_AARCH64)
        self.assertEqual(self.check(plain), (1, [
            plain + ": interpreter " + X86_64_INTERPRETER + " is not allowed, expected " + AARCH64_INTERPRETER,
            plain + ": failed INTERPRETER",
        ]))

    def test_aarch64_glibc_limit(self):
        for version, ok in (("GLIBC_2.35", True), ("GLIBC_2.36", False)):
            with self.subTest(version=version):
                prog = self.build("a64_" + version, CALLS_FAKE_FUNC, *self.fake_library(version),
                                  "-Wl,--dynamic-linker=" + AARCH64_INTERPRETER)
                set_machine(prog, EM_AARCH64)
                self.assertRegex(self.dynamic_symbol(prog, "fake_func"),
                                 r" UND fake_func@%s \(\d+\)$" % re.escape(version))
                if ok:
                    self.assertPasses(prog)
                else:
                    self.assertEqual(self.check(prog), (1, [
                        prog + ": symbol fake_func from unsupported version " + version,
                        prog + ": failed IMPORTED_SYMBOLS",
                    ]))

    def test_symbol_with_an_extra_column_is_read(self):
        for machine, interpreter, column in ((EM_AARCH64, AARCH64_INTERPRETER, "[VARIANT_PCS]"),
                                             (None, X86_64_INTERPRETER, "[<other>: 80]")):
            with self.subTest(column=column):
                prog = self.build("column_%s" % machine, CALLS_FAKE_FUNC, *self.fake_library("GLIBC_2.36"),
                                  "-Wl,--dynamic-linker=" + interpreter)
                if machine:
                    set_machine(prog, machine)
                set_st_other(prog, "fake_func", 0x80)
                self.assertIn(" " + column + " ", self.dynamic_symbol(prog, "fake_func"))
                self.assertEqual(self.check(prog), (1, [
                    prog + ": symbol fake_func from unsupported version GLIBC_2.36",
                    prog + ": failed IMPORTED_SYMBOLS",
                ]))


class FileTests(SymbolCheckTestCase):
    def test_truncated_programs_cannot_be_read(self):
        prog = self.build("plain", PLAIN, "-lm")
        with open(prog, "rb") as f:
            data = f.read()
        for size in (2000, len(data) // 2):
            with self.subTest(size=size):
                truncated = "%s.%d" % (prog, size)
                with open(truncated, "wb") as f:
                    f.write(data[:size])
                status, lines = self.check(truncated)
                self.assertEqual(status, 1)
                self.assertEqual(len(lines), 1, lines)
                self.assertTrue(lines[0].startswith(truncated + ": error: "), lines)

    def test_file_readelf_refuses(self):
        magic = os.path.join(self.dir, "magic")
        with open(magic, "wb") as f:
            f.write(b"\x7fELF")
        status, lines = self.check(magic)
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^%s: error: readelf exited with status 1: " % re.escape(magic))

    def test_files_that_are_not_elf_fail(self):
        text = os.path.join(self.dir, "text.txt")
        with open(text, "w", encoding="utf8") as f:
            f.write("text\n")
        script = os.path.join(self.dir, "script.sh")
        with open(script, "w", encoding="utf8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(script, 0o755)
        missing = os.path.join(self.dir, "missing")
        self.assertEqual(self.check(text), (1, [text + ": unknown format"]))
        self.assertEqual(self.check(script), (1, [script + ": unknown format"]))
        self.assertEqual(self.check(missing), (1, [missing + ": cannot open"]))

    def test_every_file_is_checked(self):
        first = self.build("first", PLAIN, "-lm")
        failing = self.build("failing", CALLS_FAKE_FUNC, *self.fake_library("GLIBC_2.36"))
        last = self.build("last", PLAIN, "-lm")
        self.assertEqual(self.check(first, failing, last), (1, [
            first + ": OK",
            failing + ": symbol fake_func from unsupported version GLIBC_2.36",
            failing + ": failed IMPORTED_SYMBOLS",
            last + ": OK",
        ]))

    def test_usage_without_arguments(self):
        p = subprocess.run([sys.executable, SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=script_env())
        self.assertEqual((p.returncode, p.stdout), (2, ""))
        self.assertRegex(p.stderr, r"^usage: ")

    def test_tools_that_cannot_run(self):
        prog = self.build("plain", PLAIN, "-lm")
        status, lines = self.check(prog, READELF="/nonexistent/readelf")
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^%s: error: cannot run /nonexistent/readelf: " % re.escape(prog))
        failing = self.build("failing", CALLS_FAKE_FUNC, *self.fake_library("GLIBC_2.36"))
        status, lines = self.check(failing, CPPFILT="/nonexistent/c++filt")
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^%s: error: cannot run /nonexistent/c\+\+filt: " % re.escape(failing))

    def test_empty_tool_variables_count_as_unset(self):
        prog = self.build("plain", PLAIN, "-lm")
        self.assertPasses(prog, READELF="", CPPFILT="")


class ReadelfOutputTests(SymbolCheckTestCase):
    """The script reads every line of readelf's output it uses, or fails."""

    OPTIONS = ("-h", "-l", "-d", "-V", "--dyn-syms")

    def setUp(self):
        super().setUp()
        self.prog = self.build("plain", PLAIN, "-lm")
        self.outputs = {option: self.readelf(option, self.prog) for option in self.OPTIONS}
        self.stub = os.path.join(self.dir, "readelf-stub")

    def check_with(self, option, change):
        """Runs the script with a readelf that prints the program's real
        output, with change applied to the output of option."""
        out = os.path.join(self.dir, "out")
        os.makedirs(out, exist_ok=True)
        for o, text in self.outputs.items():
            with open(os.path.join(out, o.lstrip("-")), "w", encoding="utf8") as f:
                f.write(change(text) if o == option else text)
        with open(self.stub, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\nopt=${1#-}\nexec cat "%s/${opt#-}"\n' % out)
        os.chmod(self.stub, 0o755)
        return self.check(self.prog, READELF=self.stub)

    def assertReadError(self, option, change):
        status, lines = self.check_with(option, change)
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(self.prog + ": error: "), lines)

    def test_unchanged_output_passes(self):
        self.assertEqual(self.check_with("--dyn-syms", lambda text: text), (0, [self.prog + ": OK"]))

    def test_symbol_line_with_an_unknown_column(self):
        def change(text):
            new = re.sub(r"( DEFAULT)(\s+UND \S+@GLIBC_)", r"\1 EXTRA\2", text, count=1)
            self.assertNotEqual(new, text)
            return new
        self.assertReadError("--dyn-syms", change)

    def test_symbol_count_that_does_not_match(self):
        def change(text):
            new = re.sub(r"contains (\d+) entries:", lambda m: "contains %d entries:" % (int(m.group(1)) + 1), text)
            self.assertNotEqual(new, text)
            return new
        self.assertReadError("--dyn-syms", change)

    def test_version_index_that_is_not_a_version_need(self):
        def change(text):
            new = re.sub(r"(@GLIBC_[0-9.]+) \(\d+\)", r"\1 (99)", text, count=1)
            self.assertNotEqual(new, text)
            return new
        self.assertReadError("--dyn-syms", change)

    def test_dynamic_segment_without_dynamic_section(self):
        self.assertRegex(self.outputs["-l"], r"\n\s+DYNAMIC\s")
        self.assertReadError("-d", lambda text: "\nThere is no dynamic section in this file.\n")

    def test_libraries_without_dynamic_symbols(self):
        self.assertIn("(NEEDED)", self.outputs["-d"])
        self.assertReadError("--dyn-syms", lambda text: "")

    def test_version_need_count_that_does_not_match(self):
        def change(text):
            new = re.sub(r"(File: \S+\s+Cnt: )(\d+)", lambda m: m.group(1) + str(int(m.group(2)) + 1), text, count=1)
            self.assertNotEqual(new, text)
            return new
        self.assertReadError("-V", change)


@unittest.skipUnless(shutil.which("make"), "needs make")
class MakeRuleTests(unittest.TestCase):
    """The check-symbols rule of src/Makefile.am, its conditional resolved as
    automake does, run by make with a recorder in place of Python."""

    CLEARED_ENV = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "RECORDER_STATUS")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test_symbol_check.")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.calls = os.path.join(self.dir, "calls")
        self.recorder = os.path.join(self.dir, "recorder")
        with open(self.recorder, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\necho "READELF=$READELF CPPFILT=$CPPFILT $*" >> "%s"\nexit ${RECORDER_STATUS:-0}\n'
                    % self.calls)
        os.chmod(self.recorder, 0o755)

    def rule(self, linux):
        """The rule's lines with the TARGET_LINUX conditional resolved."""
        with open(MAKEFILE_AM, encoding="utf8") as f:
            lines = f.read().splitlines()
        start = lines.index("check-symbols: $(bin_PROGRAMS)")
        end = lines.index("", start)
        kept, keep = [], True
        for line in lines[start:end]:
            if line == "if TARGET_LINUX":
                keep = linux
            elif line == "else":
                keep = not linux
            elif line == "endif":
                keep = True
            else:
                self.assertNotRegex(line, r"^(if|else|endif)\b")
                if keep:
                    kept.append(line)
        return kept

    def make(self, programs, linux, *args, env=None):
        """Runs make check-symbols with programs as the only part of
        bin_PROGRAMS (automake's form); returns the completed process."""
        makefile = [
            "am__EXEEXT_1 = " + " ".join(programs),
            "am__EXEEXT_2 =",
            "bin_PROGRAMS = $(am__EXEEXT_1) $(am__EXEEXT_2)",
            "READELF = readelf",
            "CPPFILT = c++filt",
            "PYTHON = " + self.recorder,
            "top_srcdir = /s",
            "AM_V_at = @",
            "all:",
            "\t@:",
        ]
        if programs:
            makefile += [" ".join(programs) + ":", "\t@:"]
        with open(os.path.join(self.dir, "Makefile"), "w", encoding="utf8") as f:
            f.write("\n".join(makefile + self.rule(linux)) + "\n")
        environ = {k: v for k, v in os.environ.items() if k not in self.CLEARED_ENV}
        environ.update(env or {})
        return subprocess.run(["make", "-s", "-C", self.dir] + list(args) + ["check-symbols"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=environ)

    def recorded(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls, encoding="utf8") as f:
            return f.read().splitlines()

    def test_linux_checks_every_program_in_one_call(self):
        programs = ["yacoind", "yacoin-cli", "qt/yacoin-qt"]
        p = self.make(programs, True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.recorded(), [
            "READELF=readelf CPPFILT=c++filt /s/contrib/devtools/symbol-check.py yacoind yacoin-cli qt/yacoin-qt",
        ])
        self.assertIn("Checking", p.stdout)
        dry = self.make(programs, True, "-n")
        calls = [line for line in dry.stdout.splitlines() if "symbol-check.py" in line]
        self.assertEqual(len(calls), 1, dry.stdout)
        self.assertNotIn("<", calls[0])

    def test_linux_without_programs_calls_nothing(self):
        p = self.make([], True)
        self.assertEqual((p.returncode, p.stdout), (0, ""), p.stderr)
        self.assertEqual(self.recorded(), [])

    def test_linux_fails_when_the_check_fails(self):
        p = self.make(["yacoind"], True, env={"RECORDER_STATUS": "1"})
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.recorded()), 1)

    def test_other_hosts_check_nothing(self):
        p = self.make(["yacoind", "yacoin-cli"], False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, "check-symbols checks Linux programs only\n")
        self.assertEqual(self.recorded(), [])


if __name__ == "__main__":
    unittest.main()
