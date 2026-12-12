#!/usr/bin/env python3
"""
fix_ppma.py - перенастраивает адреса внутри .ppma с раскладки нашей
сборки прошивки на раскладку "чистой" (официальной) сборки.

Идея: в обеих сборках (наша и чистая от того же тега) есть
application.elf. Для каждого символа, который есть в обеих, мы знаем
адрес "у нас" и адрес "в официальной". Любое слово в .ppma, равное
адресу символа у нас, заменяется на адрес в официальной сборке
(бит Thumb сохраняется). Контрольная сумма файла пересчитывается:
сумма всех 32-битных слов файла должна быть равна 0 (mod 2^32).
"""
import argparse
import hashlib
import os
import struct
import sys

HEADER_SKIP = 0x50  # заголовок application_information_t не трогаем


def load_syms(path):
    from elftools.elf.elffile import ELFFile
    syms = {}
    with open(path, 'rb') as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name('.symtab')
        if symtab is None:
            sys.exit('no .symtab in ' + path)
        for s in symtab.iter_symbols():
            if not s.name:
                continue
            if s['st_info']['type'] not in ('STT_FUNC', 'STT_OBJECT'):
                continue
            if s['st_shndx'] == 'SHN_UNDEF':
                continue
            syms.setdefault(s.name, set()).add(s['st_value'] & ~1)
    return syms


def build_map(ours, clean):
    mapping = {}
    conflict = set()
    ambiguous = 0
    for name, oa in ours.items():
        ca = clean.get(name)
        if ca is None:
            continue
        if len(oa) != 1 or len(ca) != 1:
            ambiguous += 1
            continue
        o = next(iter(oa))
        c = next(iter(ca))
        if o in mapping and mapping[o] != c:
            conflict.add(o)
        mapping[o] = c
    for o in conflict:
        mapping.pop(o, None)
    return mapping, ambiguous, len(conflict)


def patch_bytes(data, mapping):
    if len(data) % 4:
        raise ValueError('file size is not a multiple of 4')
    n = len(data) // 4
    words = list(struct.unpack('<%dI' % n, data))
    changed = []
    for i in range(HEADER_SKIP // 4, n - 1):
        v = words[i]
        a = v & ~1
        new = mapping.get(a)
        if new is not None and new != a:
            words[i] = (new | (v & 1)) & 0xFFFFFFFF
            changed.append(i * 4)
    total = sum(words[:-1]) & 0xFFFFFFFF
    words[-1] = (-total) & 0xFFFFFFFF
    return struct.pack('<%dI' % n, *words), changed


def md5(b):
    return hashlib.md5(b).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ours-elf', required=True)
    ap.add_argument('--clean-elf', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--selftest', nargs=2, metavar=('OURS_CALC', 'CLEAN_CALC'))
    ap.add_argument('files', nargs='*')
    args = ap.parse_args()

    ours = load_syms(args.ours_elf)
    clean = load_syms(args.clean_elf)
    mapping, amb, conf = build_map(ours, clean)
    shifted = sum(1 for k, v in mapping.items() if k != v)
    print('symbols: ours=%d clean=%d mapped=%d shifted=%d ambiguous=%d conflicts=%d'
          % (len(ours), len(clean), len(mapping), shifted, amb, conf))

    os.makedirs(args.out, exist_ok=True)
    ok = True

    if args.selftest:
        oc, cc = args.selftest
        for p in (oc, cc):
            if not p or not os.path.isfile(p):
                print('ERROR: selftest file not found: %r' % p, file=sys.stderr)
                return 2
        pdata, ch = patch_bytes(open(oc, 'rb').read(), mapping)
        cdata = open(cc, 'rb').read()
        res = 'PASS' if pdata == cdata else 'FAIL'
        print('SELFTEST %s: patched(ours calculator)=%s clean calculator=%s changed words=%d'
              % (res, md5(pdata), md5(cdata), len(ch)))
        ok = (res == 'PASS')

    for path in args.files:
        if not path or not os.path.isfile(path):
            print('ERROR: input file not found: %r' % path, file=sys.stderr)
            return 2
        data = open(path, 'rb').read()
        pdata, ch = patch_bytes(data, mapping)
        out = os.path.join(args.out, os.path.basename(path))
        open(out, 'wb').write(pdata)
        print('patched %s: %d pointers changed -> %s (md5 %s)'
              % (os.path.basename(path), len(ch), out, md5(pdata)))
        print('  changed offsets:', ' '.join(hex(x) for x in ch[:60]))

    if not ok:
        print('ERROR: selftest failed, patched files are NOT trustworthy',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
