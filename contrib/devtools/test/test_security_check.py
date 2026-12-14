"""Tests of contrib/devtools/security-check.py and of the check-security rule
of src/Makefile.am.

The programs checked are built in a temporary directory from one small C
program, with the release build's flags for their format and with variants
that each change compile or link flags. Where a linker cannot produce a
variant, a stub tool prints the real output of one of the test's own
programs with one field changed; stub tools also print output the script
cannot read.
Synthetic file heads test the format identification.

The cases of a format skip without its tools (ELF: cc and readelf; PE:
x86_64-w64-mingw32-gcc and x86_64-w64-mingw32-objdump; Mach-O: clang,
ld64.lld, llvm-otool and the macOS SDK directory named by MACOS_SDK), unless
SECURITY_CHECK_TESTS_REQUIRE names the format (ELF, PE or MACHO, separated
by spaces): then they fail. The make rule cases skip without make.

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
SCRIPT = os.path.join(os.path.dirname(HERE), "security-check.py")
MAKEFILE_AM = os.path.join(HERE, "..", "..", "..", "src", "Makefile.am")

FORMATS = ("ELF", "PE", "MACHO")
TOOL_VARIABLES = ("READELF", "OBJDUMP", "OTOOL")

# A function with a local array, which the stack protector guards, filled
# with memcpy, which _FORTIFY_SOURCE replaces with a checked call.
PROGRAM = r"""
#include <stdio.h>
#include <string.h>
static int fill(const char *s, size_t n)
{
    char buf[64];
    memcpy(buf, s, n < 63 ? n : 63);
    buf[63] = 0;
    return (int)strlen(buf);
}
int main(int argc, char **argv)
{
    const char *s = argc > 1 ? argv[1] : "x";
    printf("%d\n", fill(s, strlen(s)));
    return 0;
}
"""


def required_formats():
    """The formats SECURITY_CHECK_TESTS_REQUIRE names, and the names in it
    that are no format."""
    names = os.environ.get("SECURITY_CHECK_TESTS_REQUIRE", "").split()
    return [n for n in names if n in FORMATS], [n for n in names if n not in FORMATS]


def need(case, fmt, *tools):
    """Skips the case without the tools of its format, or fails it when the
    format is required; fails it when the variable names no format."""
    required, unknown = required_formats()
    if unknown:
        case.fail("SECURITY_CHECK_TESTS_REQUIRE names no format: %s (formats: %s)" % (" ".join(unknown), " ".join(FORMATS)))
    missing = [t for t in tools if not shutil.which(t)]
    if fmt == "MACHO":
        sdk = os.environ.get("MACOS_SDK", "")
        if not sdk or not os.path.isdir(os.path.join(sdk, "usr", "include")):
            missing.append("MACOS_SDK (the macOS SDK directory)")
    if missing:
        message = "%s cases need %s" % (fmt, ", ".join(missing))
        if fmt in required:
            case.fail(message)
        case.skipTest(message)


def script_env(**tools):
    """The environment for the script: the caller's without the tool
    variables, plus tools."""
    env = {k: v for k, v in os.environ.items() if k not in TOOL_VARIABLES}
    env.update(tools)
    return env


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)
    return path


def elf_head(elf_class):
    return b"\x7fELF" + bytes([elf_class, 1, 1]) + bytes(57)


def pe_head(magic):
    """An MZ header pointing at a PE signature, a COFF header and the first
    bytes of an optional header with magic."""
    data = bytearray(512)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x80 + 24, magic)
    return bytes(data)


class CheckTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test_security_check.")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def check(self, *files, **tools):
        """Runs the script on files; returns its exit status and stdout lines."""
        p = subprocess.run([sys.executable, SCRIPT] + list(files), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=script_env(**tools), cwd=self.dir)
        self.assertEqual(p.stderr, "")
        return p.returncode, p.stdout.splitlines()

    def assertPasses(self, path, **tools):
        self.assertEqual(self.check(path, **tools), (0, [path + ": OK"]))

    def assertFails(self, path, findings, **tools):
        """findings: (property, finding) in the order the script checks them."""
        lines = ["%s: %s: %s" % (path, name, finding) for name, finding in findings]
        lines.append("%s: failed %s" % (path, " ".join(name for name, _ in findings)))
        self.assertEqual(self.check(path, **tools), (1, lines))

    def assertError(self, path, pattern=r".*", **tools):
        status, lines = self.check(path, **tools)
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^%s: error: %s" % (re.escape(path), pattern))

    def build(self, compiler, name, flags, libs=()):
        """Compiles and links PROGRAM into name with flags; returns its path."""
        src = self.path("program.c")
        if not os.path.exists(src):
            with open(src, "w", encoding="utf8") as f:
                f.write(PROGRAM)
        out = self.path(name)
        subprocess.run([compiler] + list(flags) + [src, "-o", out] + list(libs), check=True, cwd=self.dir,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out

    def stub_tool(self, tool, options, prog, change=None, option=None):
        """A stub of tool that prints the real output of each option for prog,
        with change applied to the output of option; returns its path."""
        out = self.path("stub-output")
        os.makedirs(out, exist_ok=True)
        for o in options:
            text = subprocess.run([tool] + o.split() + [prog], check=True, stdout=subprocess.PIPE,
                                  universal_newlines=True, env=dict(os.environ, LC_ALL="C")).stdout
            if o == option:
                new = change(text)
                self.assertNotEqual(new, text, "the change leaves the output of %s unchanged" % o)
                text = new
            with open(os.path.join(out, o.split()[0].lstrip("-")), "w", encoding="utf8") as f:
                f.write(text)
        stub = self.path("stub-" + os.path.basename(tool))
        # The first argument is the option, without its dashes the file name.
        with open(stub, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\no=${1#-}\nexec cat "%s/${o#-}"\n' % out)
        os.chmod(stub, 0o755)
        return stub


def sub(pattern, replacement, count=1, flags=re.M):
    """A change: re.sub that must change the text."""
    def change(text):
        return re.sub(pattern, replacement, text, count=count, flags=flags)
    return change


# ELF

ELF_HARDENED = ["-fPIE", "-pie", "-Wl,-z,relro", "-Wl,-z,now", "-fstack-protector-all"]
ELF_NO_PIE = ["-fno-PIE", "-no-pie", "-Wl,-z,relro", "-Wl,-z,now"]
ELF_OPTIONS = ("-h -W", "-l -W", "-d -W", "--dyn-syms -W")


class ElfTestCase(CheckTestCase):
    def setUp(self):
        super().setUp()
        need(self, "ELF", "cc", "readelf")

    def build_elf(self, name, flags):
        return self.build("cc", name, flags)


class ElfTests(ElfTestCase):
    def test_hardened_program_passes(self):
        self.assertPasses(self.build_elf("hardened", ELF_HARDENED))

    def test_program_without_pie_fails_pie(self):
        prog = self.build_elf("nopie", ELF_NO_PIE + ["-fstack-protector-all"])
        self.assertFails(prog, [("PIE", "ELF type is EXEC, not DYN")])

    def test_executable_stack_fails_nx(self):
        prog = self.build_elf("execstack", ELF_HARDENED + ["-Wl,-z,execstack"])
        self.assertFails(prog, [("NX", "GNU_STACK program header is writable and executable")])

    def test_program_without_relro_fails_relro(self):
        prog = self.build_elf("norelro", ["-fPIE", "-pie", "-Wl,-z,norelro", "-Wl,-z,now", "-fstack-protector-all"])
        self.assertFails(prog, [("RELRO", "no GNU_RELRO program header")])

    def test_lazy_binding_fails_relro(self):
        prog = self.build_elf("lazy", ELF_HARDENED + ["-Wl,-z,lazy"])
        self.assertFails(prog, [("RELRO", "no BIND_NOW flag")])

    def test_program_without_stack_protector_fails_canary(self):
        prog = self.build_elf("nocanary", ["-fPIE", "-pie", "-Wl,-z,relro", "-Wl,-z,now", "-fno-stack-protector"])
        self.assertFails(prog, [("Canary", "no dynamic symbol __stack_chk_fail")])

    def test_two_properties_removed_are_both_named(self):
        prog = self.build_elf("two", ELF_NO_PIE + ["-fno-stack-protector"])
        self.assertFails(prog, [("PIE", "ELF type is EXEC, not DYN"), ("Canary", "no dynamic symbol __stack_chk_fail")])

    def test_every_file_is_checked_in_order(self):
        first = self.build_elf("first", ELF_HARDENED)
        failing = self.build_elf("failing", ELF_HARDENED + ["-Wl,-z,lazy"])
        last = self.build_elf("last", ELF_HARDENED)
        self.assertEqual(self.check(first, failing, last), (1, [
            first + ": OK",
            failing + ": RELRO: no BIND_NOW flag",
            failing + ": failed RELRO",
            last + ": OK",
        ]))

    def test_truncated_program_is_an_error(self):
        prog = self.build_elf("hardened", ELF_HARDENED)
        with open(prog, "rb") as f:
            data = f.read()
        truncated = write(prog + ".truncated", data[:len(data) // 2])
        self.assertError(truncated)

    def test_file_readelf_refuses_is_an_error(self):
        self.assertError(write(self.path("head"), b"\x7fELF\x02\x01"), r"readelf exited with status 1: ")

    def test_32_bit_program_is_an_unknown_format(self):
        prog = self.build_elf("hardened", ELF_HARDENED)
        with open(prog, "rb") as f:
            data = bytearray(f.read())
        data[4] = 1  # EI_CLASS: ELFCLASS32
        elf32 = write(self.path("elf32"), bytes(data))
        self.assertEqual(self.check(elf32), (1, [elf32 + ": unknown format"]))

    def test_tool_that_cannot_run_is_an_error(self):
        prog = self.build_elf("hardened", ELF_HARDENED)
        self.assertError(prog, r"cannot run /nonexistent/readelf: ", READELF="/nonexistent/readelf")

    def test_empty_tool_variables_count_as_unset(self):
        self.assertPasses(self.build_elf("hardened", ELF_HARDENED), READELF="", OBJDUMP="", OTOOL="")


class ElfOutputTests(ElfTestCase):
    """readelf output with one field changed, and output the script cannot
    read."""

    def setUp(self):
        super().setUp()
        self.prog = self.build_elf("hardened", ELF_HARDENED)

    def check_with(self, option, change):
        return self.check(self.prog, READELF=self.stub_tool("readelf", ELF_OPTIONS, self.prog, change, option))

    def assertFindings(self, option, change, findings):
        lines = ["%s: %s: %s" % (self.prog, name, finding) for name, finding in findings]
        lines.append("%s: failed %s" % (self.prog, " ".join(name for name, _ in findings)))
        self.assertEqual(self.check_with(option, change), (1, lines))

    def assertReadError(self, option, change):
        status, lines = self.check_with(option, change)
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(self.prog + ": error: "), lines)

    def test_unchanged_output_passes(self):
        self.assertEqual(self.check_with(None, None), (0, [self.prog + ": OK"]))

    def test_writable_and_executable_load_header_fails_nx(self):
        finding = [("NX", "LOAD program header is writable and executable")]
        self.assertFindings("-l -W", sub(r"^(\s+LOAD\s.*) R E (0x)", r"\1 RWE \2"), finding)
        self.assertFindings("-l -W", sub(r"^(\s+LOAD\s.*) R E (0x)", r"\1  WE \2"), finding)

    def test_program_without_gnu_stack_fails_nx(self):
        self.assertFindings("-l -W", sub(r"^  GNU_STACK     ", "  NULL          "), [("NX", "no GNU_STACK program header")])

    def test_bind_now_tag_counts(self):
        change = sub(r"^(\s*0x[0-9a-f]+) \(FLAGS\)( +)BIND_NOW$", r"\1 (BIND_NOW)\2 0x0")
        self.assertEqual(self.check_with("-d -W", change), (0, [self.prog + ": OK"]))

    def test_program_header_count_that_does_not_match(self):
        self.assertReadError("-l -W", lambda text: re.sub(
            r"There are (\d+) program headers", lambda m: "There are %d program headers" % (int(m.group(1)) + 1), text))

    def test_program_header_line_that_cannot_be_read(self):
        self.assertReadError("-l -W", sub(r"^(\s+LOAD\s.*) R E (0x)", r"\1 R X \2"))

    def test_output_without_program_header_table(self):
        self.assertReadError("-l -W", sub(r"^Program Headers:$", "Program headers:"))

    def test_output_without_elf_type(self):
        self.assertReadError("-h -W", sub(r"^  Type:", "  Kind:"))

    def test_output_without_dynamic_section_line(self):
        self.assertReadError("-d -W", sub(r"^Dynamic section at offset", "Dynamic part at offset"))

    def test_output_without_dynamic_symbol_table(self):
        self.assertReadError("--dyn-syms -W", sub(r"^Symbol table '\.dynsym'", "Symbol table '.other'"))

    def test_tool_messages_and_exit_status_are_errors(self):
        stub = self.path("readelf-messages")
        with open(stub, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\necho "readelf: Warning: a message" >&2\nexec readelf "$@"\n')
        os.chmod(stub, 0o755)
        self.assertError(self.prog, r"%s printed: readelf: Warning: a message$" % re.escape(stub), READELF=stub)
        with open(stub, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\nreadelf "$@"\nexit 3\n')
        self.assertError(self.prog, r"%s exited with status 3$" % re.escape(stub), READELF=stub)


# Files and arguments, without a toolchain

class FileTests(CheckTestCase):
    def test_files_of_other_formats_are_unknown(self):
        files = {
            "text": b"text\n",
            "script": b"#!/bin/sh\nexit 0\n",
            "elf32": elf_head(1),
            "elf64-big-endian": b"\x7fELF\x02\x02\x01" + bytes(57),
            "mz": b"MZ" + bytes(62),
            "mz-short": b"MZ",
            "pe32": pe_head(0x10b),
            "macho32": b"\xce\xfa\xed\xfe" + bytes(28),
            "macho64-big-endian": b"\xfe\xed\xfa\xcf" + bytes(28),
            "fat": b"\xca\xfe\xba\xbe" + bytes(28),
            "empty": b"",
        }
        for name, data in files.items():
            with self.subTest(name=name):
                path = write(self.path(name), data)
                self.assertEqual(self.check(path), (1, [path + ": unknown format"]))

    def test_files_that_cannot_be_opened(self):
        missing = self.path("missing")
        self.assertEqual(self.check(missing, self.dir), (1, [missing + ": cannot open", self.dir + ": cannot open"]))

    def test_each_format_runs_its_tool(self):
        heads = {"READELF": elf_head(2), "OBJDUMP": pe_head(0x20b), "OTOOL": b"\xcf\xfa\xed\xfe" + bytes(28)}
        for variable, data in heads.items():
            with self.subTest(variable=variable):
                path = write(self.path(variable.lower()), data)
                tool = "/nonexistent/" + variable.lower()
                status, lines = self.check(path, **{variable: tool})
                self.assertEqual(status, 1)
                self.assertEqual(len(lines), 1, lines)
                self.assertRegex(lines[0], r"^%s: error: cannot run %s: " % (re.escape(path), re.escape(tool)))

    def test_usage_without_arguments(self):
        p = subprocess.run([sys.executable, SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=script_env())
        self.assertEqual((p.returncode, p.stdout), (2, ""))
        self.assertEqual(p.stderr, "usage: security-check.py <executable>...\n")


# PE

PE_TOOLS = ("x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-objdump")
# The release build's compile and link flags for Windows: libssp and the
# runtime libraries linked statically.
PE_RELEASE = ["-O2", "-D_FORTIFY_SOURCE=2", "-static", "-Wl,--dynamicbase", "-Wl,--nxcompat", "-Wl,--high-entropy-va"]
PE_HARDENED = PE_RELEASE + ["-fstack-protector-all"]
PE_OPTIONS = ("-x", "-h", "-t")


class PeTests(CheckTestCase):
    def setUp(self):
        super().setUp()
        need(self, "PE", *PE_TOOLS)
        self.objdump = PE_TOOLS[1]

    def build_pe(self, name, flags):
        return self.build(PE_TOOLS[0], name + ".exe", flags, ["-lssp"])

    def check_pe(self, prog, findings, **tools):
        tools.setdefault("OBJDUMP", self.objdump)
        if findings:
            self.assertFails(prog, findings, **tools)
        else:
            self.assertPasses(prog, **tools)

    def test_hardened_program_passes(self):
        self.check_pe(self.build_pe("hardened", PE_HARDENED), [])

    def test_variants_fail_the_properties_they_remove(self):
        # Without a dynamic base the linker also clears HIGH_ENTROPY_VA, and
        # without a .reloc section it also clears DYNAMIC_BASE.
        dynamic_base = ("DYNAMIC_BASE", "DllCharacteristics bit 0x0040 not set")
        high_entropy_va = ("HIGH_ENTROPY_VA", "DllCharacteristics bit 0x0020 not set")
        variants = [
            ("nodynamicbase", ["-Wl,--disable-dynamicbase"], [dynamic_base, high_entropy_va]),
            ("nohighentropyva", ["-Wl,--disable-high-entropy-va"], [high_entropy_va]),
            ("nonxcompat", ["-Wl,--disable-nxcompat"], [("NX", "DllCharacteristics bit 0x0100 not set")]),
            ("noreloc", ["-Wl,--disable-reloc-section"],
             [dynamic_base, high_entropy_va, ("RELOC_SECTION", "no .reloc section")]),
        ]
        for name, flags, findings in variants:
            with self.subTest(variant=name):
                self.check_pe(self.build_pe(name, PE_HARDENED + flags), findings)

    def test_program_without_stack_protector_fails_canary(self):
        # _FORTIFY_SOURCE links libssp's __stack_chk_fail on its own.
        prog = self.build_pe("nocanary", PE_RELEASE + ["-fno-stack-protector"])
        self.check_pe(prog, [("Canary", "no symbol .refptr.__stack_chk_guard")])
        prog = self.build_pe("nocanary-nofortify", ["-O2", "-static", "-fno-stack-protector"])
        self.check_pe(prog, [("Canary", "no symbol __stack_chk_fail; no symbol .refptr.__stack_chk_guard")])

    def test_changed_output(self):
        prog = self.build_pe("hardened", PE_HARDENED)
        cases = [
            ("-x", sub(r"^(DllCharacteristics\s+)00000160$", r"\g<1>00000120"),
             [("DYNAMIC_BASE", "DllCharacteristics bit 0x0040 not set")]),
            ("-h", sub(r"^\s*\d+ \.reloc .*\n.*\n", ""), [("RELOC_SECTION", "no .reloc section")]),
            ("-t", sub(r"^.* 0x[0-9a-f]+ \.refptr\.__stack_chk_guard\n", ""),
             [("Canary", "no symbol .refptr.__stack_chk_guard")]),
            ("-t", sub(r"^.* 0x[0-9a-f]+ __stack_chk_fail\n", ""), [("Canary", "no symbol __stack_chk_fail")]),
        ]
        for option, change, findings in cases:
            with self.subTest(option=option, findings=findings):
                self.check_pe(prog, findings, OBJDUMP=self.stub_tool(self.objdump, PE_OPTIONS, prog, change, option))

    def test_output_that_cannot_be_read(self):
        prog = self.build_pe("hardened", PE_HARDENED)
        cases = [
            ("-x", lambda text: "garbage\n"),
            ("-h", sub(r"file format pei-x86-64$", "file format pe-x86-64")),
            ("-x", sub(r"^(DllCharacteristics\s+00000160)$", r"\1\n\1")),
            ("-h", sub(r"^Idx Name ", "Index Name ")),
            ("-t", sub(r"^SYMBOL TABLE:$", "SYMBOLS:")),
        ]
        for option, change in cases:
            with self.subTest(option=option):
                self.assertError(prog, OBJDUMP=self.stub_tool(self.objdump, PE_OPTIONS, prog, change, option))

    def test_truncated_program_is_an_error(self):
        prog = self.build_pe("hardened", PE_HARDENED)
        with open(prog, "rb") as f:
            data = f.read()
        truncated = write(prog + ".truncated", data[:2000])
        self.assertError(truncated, r"%s exited with status 1: " % re.escape(self.objdump), OBJDUMP=self.objdump)


# Mach-O

MACHO_TOOLS = ("clang", "ld64.lld", "llvm-otool")
MACHO_HARDENED = ["-fPIE", "-pie", "-fstack-protector-all", "-Wl,-fixup_chains"]
MACHO_OPTIONS = ("-vh", "-l", "-Iv")
NO_FIXUP_CHAINS = [("LAZY_BINDINGS", "lazy binding information in LC_DYLD_INFO_ONLY"),
                   ("FIXUP_CHAINS", "no LC_DYLD_CHAINED_FIXUPS load command")]


class MachoTests(CheckTestCase):
    ARCHS = ("x86_64", "aarch64")

    def setUp(self):
        super().setUp()
        need(self, "MACHO", *MACHO_TOOLS)
        self.sdk = os.environ["MACOS_SDK"]

    def build_macho(self, arch, name, flags):
        target = ["--target=%s-apple-darwin" % arch, "-mmacosx-version-min=11.0", "-isysroot" + self.sdk,
                  "-nostdlibinc", "-iwithsysroot/usr/include", "-fuse-ld=lld"]
        return self.build("clang", "%s-%s" % (arch, name), target + flags)

    def check_macho(self, prog, findings, **tools):
        tools.setdefault("OTOOL", "llvm-otool")
        if findings:
            self.assertFails(prog, findings, **tools)
        else:
            self.assertPasses(prog, **tools)

    def test_hardened_program_passes(self):
        for arch in self.ARCHS:
            with self.subTest(arch=arch):
                self.check_macho(self.build_macho(arch, "hardened", MACHO_HARDENED), [])

    def test_variants_fail_the_properties_they_remove(self):
        variants = [
            ("flat", MACHO_HARDENED + ["-Wl,-flat_namespace"], [("NOUNDEFS", "no header flag NOUNDEFS")]),
            ("nofixupchains", ["-fPIE", "-pie", "-fstack-protector-all"], NO_FIXUP_CHAINS),
            ("nocanary", ["-fPIE", "-pie", "-fno-stack-protector", "-Wl,-fixup_chains"],
             [("Canary", "no indirect symbol ___stack_chk_fail")]),
        ]
        for arch in self.ARCHS:
            for name, flags, findings in variants:
                with self.subTest(arch=arch, variant=name):
                    self.check_macho(self.build_macho(arch, name, flags), findings)

    def test_x86_64_program_without_pie_fails_pie(self):
        # The linker takes -no_pie only without chained fixups.
        prog = self.build_macho("x86_64", "nopie", ["-fPIE", "-fstack-protector-all", "-Wl,-no_pie"])
        self.check_macho(prog, [("PIE", "no header flag PIE")] + NO_FIXUP_CHAINS)

    def test_changed_output(self):
        cases = [
            ("-vh", sub(r"^(MH_MAGIC_64 .*) PIE$", r"\1"), [("PIE", "no header flag PIE")]),
            ("-vh", sub(r"^(MH_MAGIC_64 .*)$", r"\1 ALLOW_STACK_EXECUTION"), [("NX", "has header flag ALLOW_STACK_EXECUTION")]),
            ("-l", sub(r"^(\s+cmd) LC_DYLD_CHAINED_FIXUPS$", r"\1 LC_DYLD_EXPORTS_TRIE"),
             [("FIXUP_CHAINS", "no LC_DYLD_CHAINED_FIXUPS load command")]),
            ("-Iv", sub(r"^(0x[0-9a-f]+\s+\d+) ___stack_chk_fail$", r"\1 ___stack_chk_other", count=0),
             [("Canary", "no indirect symbol ___stack_chk_fail")]),
        ]
        for arch in self.ARCHS:
            prog = self.build_macho(arch, "hardened", MACHO_HARDENED)
            for option, change, findings in cases:
                with self.subTest(arch=arch, option=option, findings=findings):
                    self.check_macho(prog, findings, OTOOL=self.stub_tool("llvm-otool", MACHO_OPTIONS, prog, change, option))

    def test_output_that_cannot_be_read(self):
        prog = self.build_macho("x86_64", "hardened", MACHO_HARDENED)
        lazy = self.build_macho("x86_64", "nofixupchains", ["-fPIE", "-pie", "-fstack-protector-all"])
        cases = [
            (prog, "-vh", lambda text: "garbage\n"),
            (prog, "-vh", sub(r"^Mach header$", "Mach-O header")),
            (prog, "-l", sub(r"^Load command 3\n", "")),
            (prog, "-Iv", sub(r"^Indirect symbols for ", "Indirect entries for ", count=0)),
            (lazy, "-l", sub(r"^\s*lazy_bind_size \d+\n", "")),
            (lazy, "-l", sub(r"^\s*cmd LC_DYLD_INFO_ONLY\n", "")),
        ]
        for path, option, change in cases:
            with self.subTest(option=option, change=change):
                self.assertError(path, OTOOL=self.stub_tool("llvm-otool", MACHO_OPTIONS, path, change, option))

    def test_lazy_binding_information_of_size_zero_passes(self):
        lazy = self.build_macho("x86_64", "nofixupchains", ["-fPIE", "-pie", "-fstack-protector-all"])
        stub = self.stub_tool("llvm-otool", MACHO_OPTIONS, lazy, sub(r"^(\s*lazy_bind_size) \d+$", r"\1 0"), "-l")
        self.check_macho(lazy, [NO_FIXUP_CHAINS[1]], OTOOL=stub)

    def test_truncated_program_is_an_error(self):
        prog = self.build_macho("x86_64", "hardened", MACHO_HARDENED)
        with open(prog, "rb") as f:
            data = f.read()
        truncated = write(prog + ".truncated", data[:3000])
        self.assertError(truncated, r"llvm-otool exited with status 1: ", OTOOL="llvm-otool")


# SECURITY_CHECK_TESTS_REQUIRE

class RequireTests(unittest.TestCase):
    """A required format fails its cases without its tools, and the variable
    names only formats."""

    def run_module(self, case, require, **env):
        environ = {k: v for k, v in os.environ.items() if k not in ("SECURITY_CHECK_TESTS_REQUIRE", "MACOS_SDK")}
        environ.update(env, SECURITY_CHECK_TESTS_REQUIRE=require)
        return subprocess.run([sys.executable, "-I", "-B", os.path.abspath(__file__), case],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, env=environ)

    def test_required_formats_without_their_tools_fail(self):
        for case, require in (("PeTests", "PE"), ("MachoTests", "MACHO"), ("ElfTests", "ELF")):
            with self.subTest(require=require):
                p = self.run_module(case, require, PATH="")
                self.assertNotEqual(p.returncode, 0, p.stdout)
                self.assertRegex(p.stdout, r"FAILED \(failures=\d+\)\n")
                self.assertNotIn("skipped", p.stdout)
                self.assertIn("%s cases need " % require, p.stdout)

    def test_a_name_that_is_no_format_fails(self):
        p = self.run_module("PeTests", "PE nosuchformat")
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("SECURITY_CHECK_TESTS_REQUIRE names no format: nosuchformat", p.stdout)
        self.assertNotIn("skipped", p.stdout)

    def test_names_of_this_run_are_formats(self):
        self.assertEqual(required_formats()[1], [])


# The make rule

@unittest.skipUnless(shutil.which("make"), "needs make")
class MakeRuleTests(unittest.TestCase):
    """The check-security rule of src/Makefile.am, its conditional resolved as
    automake does, run by make with a recorder in place of Python."""

    CLEARED_ENV = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "RECORDER_STATUS") + TOOL_VARIABLES

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test_security_check.")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.calls = os.path.join(self.dir, "calls")
        self.recorder = os.path.join(self.dir, "recorder")
        with open(self.recorder, "w", encoding="utf8") as f:
            f.write('#!/bin/sh\necho "READELF=$READELF OBJDUMP=$OBJDUMP OTOOL=$OTOOL $*" >> "%s"\n'
                    'exit ${RECORDER_STATUS:-0}\n' % self.calls)
        os.chmod(self.recorder, 0o755)

    def rule(self, harden):
        """The rule's lines with the HARDEN conditional resolved."""
        with open(MAKEFILE_AM, encoding="utf8") as f:
            lines = f.read().splitlines()
        start = lines.index("check-security: $(bin_PROGRAMS)")
        end = lines.index("", start)
        kept, keep = [], True
        for line in lines[start:end]:
            if line == "if HARDEN":
                keep = harden
            elif line == "else":
                keep = not harden
            elif line == "endif":
                keep = True
            else:
                self.assertNotRegex(line, r"^(if|else|endif)\b")
                if keep:
                    kept.append(line)
        return kept

    def make(self, programs, harden, *args, env=None):
        """Runs make check-security with programs as the only part of
        bin_PROGRAMS (automake's form); returns the completed process."""
        makefile = [
            "am__EXEEXT_1 = " + " ".join(programs),
            "am__EXEEXT_2 =",
            "bin_PROGRAMS = $(am__EXEEXT_1) $(am__EXEEXT_2)",
            "READELF = readelf",
            "OBJDUMP = objdump",
            "OTOOL = otool",
            "PYTHON = " + self.recorder,
            "top_srcdir = /s",
            "AM_V_at = @",
            "all:",
            "\t@:",
        ]
        if programs:
            makefile += [" ".join(programs) + ":", "\t@:"]
        with open(os.path.join(self.dir, "Makefile"), "w", encoding="utf8") as f:
            f.write("\n".join(makefile + self.rule(harden)) + "\n")
        environ = {k: v for k, v in os.environ.items() if k not in self.CLEARED_ENV}
        environ.update(env or {})
        return subprocess.run(["make", "-s", "-C", self.dir] + list(args) + ["check-security"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=environ)

    def recorded(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls, encoding="utf8") as f:
            return f.read().splitlines()

    def test_every_program_is_an_argument_of_one_call(self):
        for programs in (["yacoind"], ["yacoind", "yacoin-cli"], ["yacoind", "yacoin-cli", "qt/yacoin-qt"]):
            with self.subTest(programs=programs):
                if os.path.exists(self.calls):
                    os.remove(self.calls)
                p = self.make(programs, True)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(self.recorded(), [
                    "READELF=readelf OBJDUMP=objdump OTOOL=otool /s/contrib/devtools/security-check.py " + " ".join(programs),
                ])
                self.assertEqual(p.stdout, "Checking binary security...\n")
                dry = self.make(programs, True, "-n")
                calls = [line for line in dry.stdout.splitlines() if "security-check.py" in line]
                self.assertEqual(len(calls), 1, dry.stdout)
                self.assertNotIn("<", calls[0])

    def test_tool_variables_from_the_make_command_line(self):
        p = self.make(["yacoind"], True, "OTOOL=llvm-otool", "OBJDUMP=x86_64-w64-mingw32-objdump")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.recorded(), [
            "READELF=readelf OBJDUMP=x86_64-w64-mingw32-objdump OTOOL=llvm-otool /s/contrib/devtools/security-check.py yacoind",
        ])

    def test_without_programs_nothing_is_called(self):
        p = self.make([], True)
        self.assertEqual((p.returncode, p.stdout), (0, ""), p.stderr)
        self.assertEqual(self.recorded(), [])

    def test_failing_check_fails_make(self):
        p = self.make(["yacoind"], True, env={"RECORDER_STATUS": "1"})
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.recorded()), 1)

    def test_without_hardening_nothing_is_checked(self):
        p = self.make(["yacoind", "yacoin-cli"], False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, "check-security checks hardened builds only\n")
        self.assertEqual(self.recorded(), [])


if __name__ == "__main__":
    unittest.main()
