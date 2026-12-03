#!/usr/bin/env python3
# Copyright (c) 2014 Wladimir J. van der Laan
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
A script to check that Linux release executables need no glibc or gcc
runtime symbol versions newer than the supported ones and are only linked
against allowed libraries.

Each ELF executable given as an argument is checked for:

- ARCHITECTURE: a 64-bit little-endian x86-64 or AArch64 executable (if not,
  the other checks are skipped);
- IMPORTED_SYMBOLS: every versioned symbol the program takes from a shared
  library (undefined in the program, or defined there by a copy relocation)
  has a GLIBC version of at most 2.35 or a GCC version of at most 4.3.0. Any
  other version name fails, GLIBCXX and CXXABI among them: libstdc++ is
  linked statically;
- EXPORTED_SYMBOLS: the program exports no dynamic symbol, except the names
  every executable has;
- LIBRARY_DEPENDENCIES: every NEEDED library is an allowed one;
- INTERPRETER: the program's interpreter is the glibc dynamic loader of its
  architecture.

The ELF data is read with readelf and C++ names are demangled with c++filt
(READELF and CPPFILT from the environment when set and not empty). Output
of readelf the script cannot read, or a message of readelf on stderr, fails
the file.

For a file that passes, the script prints "<file>: OK"; otherwise a line per
failure and "<file>: failed <checks>". Exit status: 0 when every file
passes, 1 when a file fails or cannot be read, 2 without arguments.

Example usage:

    make -C src check-symbols
    contrib/devtools/symbol-check.py src/yacoind src/yacoin-cli
'''
import collections
import os
import re
import subprocess
import sys

# Ubuntu 22.04 (glibc 2.35) is the oldest supported distribution. GCC is the
# version of the gcc runtime library (libgcc_s), see
# https://gcc.gnu.org/onlinedocs/libstdc++/manual/abi.html
MAX_VERSIONS = {
    'GCC': (4, 3, 0),
    'GLIBC': {
        'x86-64': (2, 35),
        'aarch64': (2, 35),
    },
}

# Ignore symbols that are exported as part of every executable
IGNORE_EXPORTS = {
    '_edata', '_end', '__end__', '_init', '__bss_start', '__bss_start__', '_bss_end__', '__bss_end__', '_fini',
    '_IO_stdin_used', 'stdin', 'stdout', 'stderr', 'environ', '_environ', '__environ',
}

# Allowed NEEDED libraries
ELF_ALLOWED_LIBRARIES = {
    # every program
    'libgcc_s.so.1',  # GCC base support
    'libc.so.6',  # C library
    'libpthread.so.0',  # threading
    'libm.so.6',  # math library
    'librt.so.1',  # real-time (clock)
    'libdl.so.2',  # programming interface to dynamic linker
    'ld-linux-x86-64.so.2',  # 64-bit dynamic linker
    'ld-linux-aarch64.so.1',  # 64-bit ARM dynamic linker
    # yacoin-qt only
    'libX11.so.6',  # part of X11
    'libX11-xcb.so.1',  # part of X11
    'libxcb.so.1',  # part of X11
    'libfontconfig.so.1',  # font support
    'libfreetype.so.6',  # font parsing
}

# The supported architectures, by the Class, Data and Machine lines of
# "readelf -h".
ARCHITECTURES = {
    ('ELF64', "2's complement, little endian", 'Advanced Micro Devices X86-64'): 'x86-64',
    ('ELF64', "2's complement, little endian", 'AArch64'): 'aarch64',
}

# Expected linker-loader names can be found here:
# https://sourceware.org/glibc/wiki/ABIList?action=recall&rev=16
ELF_INTERPRETER_NAMES = {
    'x86-64': '/lib64/ld-linux-x86-64.so.2',
    'aarch64': '/lib/ld-linux-aarch64.so.1',
}

# What the checks need of an executable: its architecture as readelf names
# it, its interpreter (None without one), its NEEDED libraries, and its
# dynamic symbols split into imports (name, version or None) and exports
# (names).
Executable = collections.namedtuple('Executable', 'architecture interpreter libraries imports exports')


class ReadError(Exception):
    '''A tool cannot run or fails, or its output cannot be read.'''


def run_tool(variable, default, args, stdin=None):
    '''Runs the tool named by the environment variable (default when unset or
    empty) with args in the C locale; returns its standard output.'''
    command = os.environ.get(variable) or default
    env = dict(os.environ, LC_ALL='C')
    try:
        p = subprocess.run([command] + args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=env)
    except OSError as e:
        raise ReadError('cannot run {}: {}'.format(command, e.strerror or e))
    message = p.stderr.strip().splitlines()
    if p.returncode:
        raise ReadError('{} exited with status {}{}'.format(command, p.returncode,
                                                           ': ' + message[0] if message else ''))
    # readelf reports errors and warnings about a file it cannot read fully
    # on stderr, and may still exit 0.
    if message:
        raise ReadError('{} printed: {}'.format(command, message[0]))
    return p.stdout


def readelf(option, filename):
    return run_tool('READELF', 'readelf', [option, '-W', filename]).splitlines()


def unexpected(option, line):
    return ReadError('unexpected line in readelf {}: {!r}'.format(option, line))


def demangle(names):
    '''The C++ names of the symbol names, with one c++filt run.'''
    if not names:
        return []
    out = run_tool('CPPFILT', 'c++filt', [], stdin=''.join(name + '\n' for name in names)).splitlines()
    if len(out) != len(names):
        raise ReadError('c++filt printed {} lines for {} names'.format(len(out), len(names)))
    return out


def read_architecture(filename):
    '''The Class, Data and Machine lines of the ELF header.'''
    fields = {}
    for line in readelf('-h', filename):
        key, _, value = line.strip().partition(':')
        if key in ('Class', 'Data', 'Machine'):
            if key in fields:
                raise unexpected('-h', line)
            fields[key] = value.strip()
    if len(fields) != 3:
        raise ReadError('readelf -h printed no Class, Data or Machine line')
    return (fields['Class'], fields['Data'], fields['Machine'])


INTERPRETER_LINE = re.compile(r'^\s*\[Requesting program interpreter: (.*)\]$')
DYNAMIC_SEGMENT = re.compile(r'^\s+DYNAMIC\s+0x')


def read_program_headers(filename):
    '''The program interpreter, or None, and whether there is a DYNAMIC
    program header.'''
    lines = readelf('-l', filename)
    found = [m.group(1) for m in map(INTERPRETER_LINE.match, lines) if m]
    if len(found) > 1:
        raise ReadError('readelf -l printed more than one interpreter')
    return (found[0] if found else None), any(DYNAMIC_SEGMENT.match(line) for line in lines)


NO_DYNAMIC_SECTION = 'There is no dynamic section in this file.'
DYNAMIC_HEADER = re.compile(r'^Dynamic section at offset 0x[0-9a-f]+ contains \d+ entr(?:y|ies):$')
NEEDED_LINE = re.compile(r'^\s*0x[0-9a-f]+ \(NEEDED\)\s+Shared library: \[(.*)\]$')


def read_libraries(filename):
    '''Whether the file has a dynamic section, and its NEEDED libraries.'''
    headers = 0
    libraries = []
    for line in readelf('-d', filename):
        if line == NO_DYNAMIC_SECTION or DYNAMIC_HEADER.match(line):
            headers += 1
            dynamic = line != NO_DYNAMIC_SECTION
        tokens = line.split()
        if len(tokens) > 1 and tokens[1] == '(NEEDED)':
            m = NEEDED_LINE.match(line)
            if not m:
                raise unexpected('-d', line)
            libraries.append(m.group(1))
    if headers != 1 or (libraries and not dynamic):
        raise ReadError('readelf -d printed no dynamic section header, or more than one')
    return dynamic, libraries


NEEDS_HEADER = re.compile(r"^Version needs section '[^']*' contains (\d+) entr(?:y|ies):$")
NEEDS_ADDRESS = re.compile(r'^ Addr: 0x[0-9a-f]+\s+Offset: 0x[0-9a-f]+\s+Link: \d+ \(.*\)$')
NEEDS_FILE = re.compile(r'^\s*(?:0x)?[0-9a-f]+: Version: \d+\s+File: (\S+)\s+Cnt: (\d+)$')
NEEDS_VERSION = re.compile(r'^\s*(?:0x)?[0-9a-f]+:\s+Name: (\S+)\s+Flags: .*\s+Version: (\d+)$')


def read_version_needs(filename):
    '''The version needs: {index: (library, version name)}.'''
    needs = {}
    sections = 0
    files = None  # [library, versions announced, versions read] per file, in the section
    for line in readelf('-V', filename) + ['']:
        m = NEEDS_HEADER.match(line)
        if m:
            sections += 1
            entries = int(m.group(1))
            files = []
            continue
        if files is None:
            continue
        if not line.strip():
            if len(files) != entries or any(f[1] != f[2] for f in files):
                raise ReadError('readelf -V printed a version needs section whose counts do not match')
            files = None
            continue
        if NEEDS_ADDRESS.match(line):
            continue
        m = NEEDS_FILE.match(line)
        if m:
            files.append([m.group(1), int(m.group(2)), 0])
            continue
        m = NEEDS_VERSION.match(line)
        if not m or not files or int(m.group(2)) in needs:
            raise unexpected('-V', line)
        files[-1][2] += 1
        needs[int(m.group(2))] = (files[-1][0], m.group(1))
    if sections > 1:
        raise ReadError('readelf -V printed more than one version needs section')
    return needs


SYMBOLS_HEADER = re.compile(r"^Symbol table '\.dynsym' contains (\d+) entr(?:y|ies):$")
SYMBOLS_COLUMNS = re.compile(r'^\s+Num:\s+Value\s+Size Type\s+Bind\s+Vis\s+Ndx Name$')
# Num: Value Size Type Bind Vis [st_other] Ndx Name. readelf shows some
# st_other bits after Vis: [VARIANT_PCS] (AArch64), or [<other>: <hex>].
SYMBOL_LINE = re.compile(r'^\s*(\d+): [0-9a-f]+\s+(?:\d+|0x[0-9a-f]+)\s+\S+\s+(\S+)\s+\S+'
                         r'(?:\s+\[(?:VARIANT_PCS|<other>: [0-9a-f]+)\])?'
                         r'\s+(UND|ABS|COM|LARGE_COM|\d+)(?: (.*))?$')
# name, then @version (hidden or from a needed library) or @@version (the
# default version of a definition), then " (<index>)" for a needed version.
SYMBOL_NAME = re.compile(r'^([^@\s]+)(?:@@?([^@\s()]+))?(?: \((\d+)\))?$')


def read_symbols(filename):
    '''The dynamic symbols but entry 0, as (name, binding, defined, version,
    index), with version and index None when readelf shows none; None when
    the file has no dynamic symbol table.'''
    symbols = None
    entries = 0
    for line in readelf('--dyn-syms', filename):
        m = SYMBOLS_HEADER.match(line)
        if m:
            if symbols is not None:
                raise ReadError('readelf --dyn-syms printed more than one table')
            symbols, entries = [], int(m.group(1))
            count = 0
            continue
        if not re.match(r'^\s*\d+:', line):
            if line.strip() and not SYMBOLS_COLUMNS.match(line):
                raise unexpected('--dyn-syms', line)
            continue
        m = SYMBOL_LINE.match(line)
        if symbols is None or not m or int(m.group(1)) != count:
            raise unexpected('--dyn-syms', line)
        count += 1
        name_field = m.group(4) or ''
        if count == 1:
            if name_field:
                raise unexpected('--dyn-syms', line)
            continue
        n = SYMBOL_NAME.match(name_field)
        if not n or (n.group(3) is not None and n.group(2) is None):
            raise unexpected('--dyn-syms', line)
        defined = m.group(3) != 'UND'
        index = int(n.group(3)) if n.group(3) is not None else None
        if not defined and n.group(2) is not None and index is None:
            raise unexpected('--dyn-syms', line)
        symbols.append((n.group(1), m.group(2), defined, n.group(2), index))
    if symbols is not None and count != entries:
        raise ReadError('readelf --dyn-syms printed {} of {} entries'.format(count, entries))
    return symbols


def read_executable(filename):
    '''Reads what the checks need; raises ReadError.'''
    architecture = read_architecture(filename)
    interpreter, dynamic_segment = read_program_headers(filename)
    dynamic, libraries = read_libraries(filename)
    if dynamic != dynamic_segment:
        raise ReadError('readelf -l and readelf -d disagree on whether there is a dynamic section')
    needs = read_version_needs(filename)
    symbols = read_symbols(filename)
    if symbols is None:
        if dynamic:
            raise ReadError('readelf --dyn-syms printed no dynamic symbol table')
        symbols = []
    imports = []
    exports = []
    for name, binding, defined, version, index in symbols:
        if index is not None:
            # A version of a needed library: an import, also when it is
            # defined in the program (a copy relocation of a data object).
            if needs.get(index, (None, None))[1] != version:
                raise ReadError('symbol {}@{} has version index {}, which is not a version need'.format(
                    name, version, index))
            imports.append((name, version))
        elif not defined:
            imports.append((name, None))
        elif binding in ('GLOBAL', 'WEAK', 'UNIQUE'):
            # Unversioned, or a version the program defines itself. Local
            # entries (such as section symbols) are not visible to others.
            exports.append(name)
    return Executable(architecture, interpreter, libraries, imports, exports)


def check_version(max_versions, version, arch):
    (lib, _, ver) = version.rpartition('_')
    if not lib or not re.match(r'^\d+(\.\d+)*$', ver) or lib not in max_versions:
        return False
    limit = max_versions[lib]
    if isinstance(limit, dict):
        limit = limit[arch]
    return tuple(int(x) for x in ver.split('.')) <= limit


def check_imported_symbols(executable, arch):
    failing = [(sym, version) for sym, version in executable.imports
               if version and not check_version(MAX_VERSIONS, version, arch)]
    names = demangle([sym for sym, _ in failing])
    return ['symbol {} from unsupported version {}'.format(name, version)
            for name, (_, version) in zip(names, failing)]


def check_exported_symbols(executable, arch):
    names = demangle([sym for sym in executable.exports if sym not in IGNORE_EXPORTS])
    return ['export of symbol {} not allowed'.format(name) for name in names]


def check_ELF_libraries(executable, arch):
    return ['NEEDED library {} is not allowed'.format(library)
            for library in executable.libraries if library not in ELF_ALLOWED_LIBRARIES]


def check_ELF_interpreter(executable, arch):
    expected = ELF_INTERPRETER_NAMES[arch]
    if executable.interpreter is None:
        return ['no interpreter, expected {}'.format(expected)]
    if executable.interpreter != expected:
        return ['interpreter {} is not allowed, expected {}'.format(executable.interpreter, expected)]
    return []


CHECKS = [
    ('IMPORTED_SYMBOLS', check_imported_symbols),
    ('EXPORTED_SYMBOLS', check_exported_symbols),
    ('LIBRARY_DEPENDENCIES', check_ELF_libraries),
    ('INTERPRETER', check_ELF_interpreter),
]


def identify_executable(filename):
    with open(filename, 'rb') as f:
        magic = f.read(4)
    if magic.startswith(b'\x7fELF'):
        return 'ELF'
    return None


def check_file(filename):
    '''The lines to print for filename, and whether it passed.'''
    try:
        if identify_executable(filename) is None:
            return ['{}: unknown format'.format(filename)], False
    except OSError:
        return ['{}: cannot open'.format(filename)], False
    try:
        executable = read_executable(filename)
        arch = ARCHITECTURES.get(executable.architecture)
        if arch is None:
            (elf_class, data, machine) = executable.architecture
            messages = ['architecture {} {} {} is not supported'.format(elf_class, data.rpartition(', ')[2], machine)]
            failed = ['ARCHITECTURE']
        else:
            messages, failed = [], []
            for (name, func) in CHECKS:
                result = func(executable, arch)
                if result:
                    messages += result
                    failed.append(name)
    except ReadError as e:
        return ['{}: error: {}'.format(filename, e)], False
    lines = ['{}: {}'.format(filename, message) for message in messages]
    if failed:
        return lines + ['{}: failed {}'.format(filename, ' '.join(failed))], False
    return ['{}: OK'.format(filename)], True


def main(args):
    if not args:
        print('usage: symbol-check.py <executable>...', file=sys.stderr)
        return 2
    retval = 0
    for filename in args:
        lines, ok = check_file(filename)
        for line in lines:
            print(line)
        if not ok:
            retval = 1
    return retval


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
