#!/usr/bin/env python3
# Copyright (c) 2015-2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
A script to check executables and static libraries for security properties of
their format.

Each file given as an argument is checked by its format:

- 64-bit little-endian ELF, read with readelf: PIE (ELF type DYN); NX (a
  GNU_STACK program header, and no program header that is both writable and
  executable); RELRO (a GNU_RELRO program header and the BIND_NOW flag);
  Canary (__stack_chk_fail among the dynamic symbols).
- PE32+, read with objdump: DYNAMIC_BASE, HIGH_ENTROPY_VA and NX (their
  DllCharacteristics bits); RELOC_SECTION (a .reloc section); Canary
  (__stack_chk_fail and .refptr.__stack_chk_guard in the symbol table).
- 64-bit little-endian Mach-O, read with otool: PIE and NOUNDEFS (header
  flags); NX (no ALLOW_STACK_EXECUTION header flag); LAZY_BINDINGS (no lazy
  binding information); Canary (___stack_chk_fail among the indirect
  symbols); FIXUP_CHAINS (an LC_DYLD_CHAINED_FIXUPS load command).
- Static libraries, read with nm: Canary (an undefined __stack_chk_fail,
  ___stack_chk_fail in Mach-O, in every object that defines a C++ function).
  A library in which no object defines a C++ function fails.

Any other file fails as an unknown format. The tools are READELF, OBJDUMP,
OTOOL and NM from the environment when set and not empty (readelf, objdump,
otool and nm otherwise); NM can hold options. A tool that cannot run or fails,
a message of the tool on stderr other than nm's "no symbols", or output the
script cannot read fails the file.

For a file that passes, the script prints "<file>: OK"; otherwise a line per
failing property and "<file>: failed <properties>", or one error line.
Exit status: 0 when every file passes, 1 when a file fails or cannot be
read, 2 without arguments.

Example usage:

    make -C src check-security
    contrib/devtools/security-check.py src/yacoind src/yacoin-cli
'''
import os
import re
import struct
import subprocess
import sys


class ReadError(Exception):
    '''A tool cannot run or fails, or its output cannot be read.'''


def run_tool(variable, default, args, allowed=None):
    '''Runs the tool named by the environment variable (default when unset or
    empty) with args in the C locale; returns its standard output lines. Lines
    on stderr that match the pattern allowed are ignored.'''
    command = os.environ.get(variable) or default
    # libtool sets NM to a command with an option ("nm -B").
    words = command.split() if variable == 'NM' else [command]
    try:
        p = subprocess.run(words + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=dict(os.environ, LC_ALL='C'))
    except OSError as e:
        raise ReadError('cannot run {}: {}'.format(command, e.strerror or e))
    message = [line for line in p.stderr.strip().splitlines() if not (allowed and re.match(allowed, line))]
    if p.returncode:
        raise ReadError('{} exited with status {}{}'.format(command, p.returncode,
                                                           ': ' + message[0] if message else ''))
    # The tools report some problems with a file on stderr and still exit 0.
    if message:
        raise ReadError('{} printed: {}'.format(command, message[0]))
    return p.stdout.splitlines()


def one(tool, pattern, lines):
    '''The match of the only line of the tool's output that matches pattern.'''
    found = [m for m in map(re.compile(pattern).match, lines) if m]
    if len(found) != 1:
        raise ReadError('{} printed {} lines matching {!r}, not one'.format(tool, len(found), pattern))
    return found[0]


def names(pattern, lines):
    '''The first group of every line that matches pattern.'''
    return [m.group(1) for m in map(re.compile(pattern).match, lines) if m]


# ELF

def readelf(option, filename):
    return run_tool('READELF', 'readelf', [option, '-W', filename])


PROGRAM_HEADER_COUNT = r'^There are (\d+) program headers, starting at offset \d+$'
PROGRAM_HEADER = re.compile(r'^\s+(\S+)\s+(?:0x[0-9a-f]+\s+){5}([R ][W ][E ])\s*0x[0-9a-f]+$')


def elf_program_headers(filename):
    '''(type, flags) of every program header; a line of the table that is
    not one makes the count differ.'''
    lines = readelf('-l', filename)
    count = int(one('readelf -l', PROGRAM_HEADER_COUNT, lines).group(1))
    if 'Program Headers:' not in lines:
        raise ReadError('readelf -l printed no program header table')
    # The table follows its title and column line and ends at an empty line.
    table = lines[lines.index('Program Headers:') + 2:]
    table = table[:table.index('')] if '' in table else table
    headers = [m.groups() for m in map(PROGRAM_HEADER.match, table) if m]
    if len(headers) != count:
        raise ReadError('readelf -l printed {} of {} program headers'.format(len(headers), count))
    return headers


def check_ELF_PIE(filename):
    elf_type = one('readelf -h', r'^\s+Type:\s+(\S+)', readelf('-h', filename)).group(1)
    return [] if elf_type == 'DYN' else ['ELF type is {}, not DYN'.format(elf_type)]


def check_ELF_NX(filename):
    headers = elf_program_headers(filename)
    findings = [] if any(t == 'GNU_STACK' for t, _ in headers) else ['no GNU_STACK program header']
    return findings + ['{} program header is writable and executable'.format(t)
                       for t, flags in headers if 'W' in flags and 'E' in flags]


def check_ELF_RELRO(filename):
    findings = [] if any(t == 'GNU_RELRO' for t, _ in elf_program_headers(filename)) else ['no GNU_RELRO program header']
    lines = readelf('-d', filename)
    one('readelf -d', r'^(?:Dynamic section at offset 0x[0-9a-f]+ contains \d+ entr(?:y|ies):'
                      r'|There is no dynamic section in this file\.)$', lines)
    tags = [m.groups() for m in map(re.compile(r'^\s*0x[0-9a-f]+ \((\w+)\)\s+(.*)$').match, lines) if m]
    if not any(t == 'BIND_NOW' or (t == 'FLAGS' and 'BIND_NOW' in value.split()) for t, value in tags):
        findings.append('no BIND_NOW flag')
    return findings


def check_ELF_Canary(filename):
    lines = readelf('--dyn-syms', filename)
    one('readelf --dyn-syms', r"^Symbol table '\.dynsym' contains \d+ entr(?:y|ies):$", lines)
    # Num: Value Size Type Bind Vis [st_other] Ndx Name[@version]
    symbols = names(r'^\s*\d+: [0-9a-f]+\s+(?:\d+|0x[0-9a-f]+)\s+\S+\s+\S+\s+\S+(?:\s+\[[^]]*\])?\s+\S+\s+([^@\s]+)', lines)
    return [] if '__stack_chk_fail' in symbols else ['no dynamic symbol __stack_chk_fail']


# PE

def objdump(option, filename):
    lines = run_tool('OBJDUMP', 'objdump', [option, filename])
    one('objdump ' + option, r'^\S.*:\s+file format pei-', lines)
    return lines


def check_PE_bit(bit):
    def check(filename):
        lines = objdump('-x', filename)
        bits = int(one('objdump -x', r'^DllCharacteristics\s+([0-9a-f]{8})$', lines).group(1), 16)
        return [] if bits & bit else ['DllCharacteristics bit 0x{:04x} not set'.format(bit)]
    return check


def check_PE_RELOC_SECTION(filename):
    lines = objdump('-h', filename)
    one('objdump -h', r'^Idx Name\s+Size\s+VMA\s+LMA\s+File off\s+Algn$', lines)
    return [] if '.reloc' in names(r'^\s*\d+ (\S+)\s+[0-9a-f]+\s', lines) else ['no .reloc section']


def check_PE_Canary(filename):
    lines = objdump('-t', filename)
    one('objdump -t', r'^SYMBOL TABLE:$', lines)
    symbols = names(r'^\[\s*\d+\]\(sec\s+-?\d+\).* 0x[0-9a-f]+ (\S+)$', lines)
    return ['no symbol ' + name for name in ('__stack_chk_fail', '.refptr.__stack_chk_guard') if name not in symbols]


# Mach-O

def otool(option, filename):
    return run_tool('OTOOL', 'otool', [option, filename])


MACHO_HEADER = r'^\s*(?:MH_MAGIC_64|0xfeedfacf)\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+\d+\s+(.*)$'


def macho_flags(filename):
    lines = otool('-vh', filename)
    if len(lines) != 3 or lines[0] != 'Mach header' or not re.match(MACHO_HEADER, lines[2]):
        raise ReadError('otool -vh printed no Mach header')
    return re.match(MACHO_HEADER, lines[2]).group(2).split()


def check_MACHO_flag(flag, wanted):
    def check(filename):
        if (flag in macho_flags(filename)) == wanted:
            return []
        return ['{} header flag {}'.format('no' if wanted else 'has', flag)]
    return check


def macho_load_commands(filename):
    '''The load commands as (cmd, {field: value}).'''
    lines = otool('-l', filename)
    count = int(one('otool -l', MACHO_HEADER, lines).group(1))
    commands = []
    for line in lines:
        if re.match(r'^Load command \d+$', line):
            commands.append((None, {}))
        elif commands:
            tokens = line.split()
            if len(tokens) >= 2:
                cmd, fields = commands[-1]
                if tokens[0] == 'cmd' and cmd is None:
                    commands[-1] = (tokens[1], fields)
                fields.setdefault(tokens[0], tokens[1])
    if len(commands) != count or any(cmd is None for cmd, _ in commands):
        raise ReadError('otool -l printed {} of {} load commands'.format(len(commands), count))
    return commands


def check_MACHO_LAZY_BINDINGS(filename):
    for cmd, fields in macho_load_commands(filename):
        if cmd in ('LC_DYLD_INFO', 'LC_DYLD_INFO_ONLY'):
            if 'lazy_bind_size' not in fields:
                raise ReadError('otool -l printed {} without lazy_bind_size'.format(cmd))
            if fields['lazy_bind_size'] != '0':
                return ['lazy binding information in {}'.format(cmd)]
    return []


def check_MACHO_FIXUP_CHAINS(filename):
    if any(cmd == 'LC_DYLD_CHAINED_FIXUPS' for cmd, _ in macho_load_commands(filename)):
        return []
    return ['no LC_DYLD_CHAINED_FIXUPS load command']


def check_MACHO_Canary(filename):
    lines = otool('-Iv', filename)
    if not any(re.match(r'^Indirect symbols for \(\S+,\S+\) \d+ entr(?:y|ies)$', line) for line in lines):
        raise ReadError('otool -Iv printed no indirect symbol table')
    symbols = names(r'^0x[0-9a-f]+\s+\d+ (\S+)$', lines)
    return [] if '___stack_chk_fail' in symbols else ['no indirect symbol ___stack_chk_fail']


# Static libraries

# The line above the symbols of an object: "<library>[<object>]:" (GNU nm) or
# "<object>:" (llvm-nm).
NM_OBJECT = re.compile(r'^(?:.*\[)?([^][]+)\]?:$')
# Name, type and a space; then value and size when the symbol has them.
NM_SYMBOL = re.compile(r'^(.+) ([A-Za-z?]) [0-9a-f ]*$')


def library_objects(filename):
    '''(name, [(symbol, type)]) of every object of a static library, in its
    order; two objects can have the same name.'''
    objects = []
    for line in run_tool('NM', 'nm', ['-P', filename], allowed=r'.*: no symbols$'):
        symbol = NM_SYMBOL.match(line)
        name = NM_OBJECT.match(line)
        if symbol and objects:
            objects[-1][1].append(symbol.groups())
        elif name and not symbol:
            objects.append((name.group(1), []))
        elif line:
            raise ReadError('nm -P printed {!r}'.format(line))
    return objects


def check_LIBRARY_Canary(filename):
    checked, missing = 0, []
    for name, symbols in library_objects(filename):
        # The mangled names of the functions the object defines; Mach-O puts
        # an underscore before every name. W: a weak function in ELF.
        functions = [s for s, symbol_type in symbols if symbol_type in 'TtW' and re.match(r'_?_Z', s)]
        if functions:
            checked += 1
            prefix = '_' if functions[0].startswith('__Z') else ''
            if (prefix + '__stack_chk_fail', 'U') not in symbols:
                missing.append(name)
    if not checked:
        raise ReadError('no object defines a C++ function')
    return ['no undefined __stack_chk_fail in ' + ' '.join(missing)] if missing else []


CHECKS = {
    'ELF': [
        ('PIE', check_ELF_PIE),
        ('NX', check_ELF_NX),
        ('RELRO', check_ELF_RELRO),
        ('Canary', check_ELF_Canary),
    ],
    'PE': [
        ('DYNAMIC_BASE', check_PE_bit(0x0040)),
        ('HIGH_ENTROPY_VA', check_PE_bit(0x0020)),
        ('NX', check_PE_bit(0x0100)),
        ('RELOC_SECTION', check_PE_RELOC_SECTION),
        ('Canary', check_PE_Canary),
    ],
    'MACHO': [
        ('PIE', check_MACHO_flag('PIE', True)),
        ('NOUNDEFS', check_MACHO_flag('NOUNDEFS', True)),
        ('NX', check_MACHO_flag('ALLOW_STACK_EXECUTION', False)),
        ('LAZY_BINDINGS', check_MACHO_LAZY_BINDINGS),
        ('Canary', check_MACHO_Canary),
        ('FIXUP_CHAINS', check_MACHO_FIXUP_CHAINS),
    ],
    'LIBRARY': [
        ('Canary', check_LIBRARY_Canary),
    ],
}


def identify_file(filename):
    '''ELF, PE or MACHO for a 64-bit little-endian ELF, a PE32+ or a 64-bit
    little-endian Mach-O file, LIBRARY for a static library; None for any
    other.'''
    with open(filename, 'rb') as f:
        head = f.read(4096)
    if head[:6] == b'\x7fELF\x02\x01':
        return 'ELF'
    if head[:4] == b'\xcf\xfa\xed\xfe':
        return 'MACHO'
    if head[:8] == b'!<arch>\n':
        return 'LIBRARY'
    if head[:2] == b'MZ' and len(head) >= 0x40:
        pe = struct.unpack_from('<I', head, 0x3c)[0]
        # The PE signature, the COFF header and the optional header's magic.
        if head[pe:pe + 4] == b'PE\0\0' and head[pe + 24:pe + 26] == b'\x0b\x02':
            return 'PE'
    return None


def check_file(filename):
    '''The lines to print for filename, and whether it passed.'''
    try:
        etype = identify_file(filename)
    except OSError:
        return ['{}: cannot open'.format(filename)], False
    if etype is None:
        return ['{}: unknown format'.format(filename)], False
    lines, failed = [], []
    try:
        for (name, func) in CHECKS[etype]:
            findings = func(filename)
            if findings:
                lines.append('{}: {}: {}'.format(filename, name, '; '.join(findings)))
                failed.append(name)
    except ReadError as e:
        return ['{}: error: {}'.format(filename, e)], False
    if failed:
        return lines + ['{}: failed {}'.format(filename, ' '.join(failed))], False
    return ['{}: OK'.format(filename)], True


def main(args):
    if not args:
        print('usage: security-check.py <file>...', file=sys.stderr)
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
