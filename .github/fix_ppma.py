#!/usr/bin/env python3
"""
fix_ppma.py - переносит адреса внутри .ppma с раскладки нашей сборки
прошивки на раскладку "чистой" (официальной) сборки того же тега.

Для каждого символа, который есть в обеих application.elf, известны
адрес "у нас" и "в чистой". Слово в .ppma заменяется, если оно:
  * равно адресу символа (бит Thumb сохраняется), или
  * указывает ВНУТРЬ объекта/функции того же размера в обеих сборках
    (например vtable+8): тогда сохраняется смещение внутри.
Символы с одинаковыми именами сопоставляются по порядку адресов, если
их число в обеих сборках совпадает.
Контрольная сумма: сумма всех 32-битных слов файла == 0 (mod 2^32).
"""
import argparse
import bisect
import hashlib
import os
import struct
import sys

HEADER_SKIP = 0x50  # заголовок application_information_t не трогаем


def load_syms(path):
    """-> список (name, addr_without_thumb_bit, size)"""
    from elftools.elf.elffile import ELFFile
    out = []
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
            out.append((s.name, s['st_value'] & ~1, s['st_size']))
    return out


class Mapper:
    def __init__(self, ours, clean):
        og, cg = {}, {}
        for n, a, sz in ours:
            og.setdefault(n, []).append((a, sz))
        for n, a, sz in clean:
            cg.setdefault(n, []).append((a, sz))
        self.exact = {}
        conflict = set()
        self.skipped_names = 0
        self.paired_dups = 0
        entries = {}  # oaddr -> (osize, caddr, csize)
        for name, ol in og.items():
            cl = cg.get(name)
            if not cl:
                continue
            ol = sorted(set(ol))
            cl = sorted(set(cl))
            if len(ol) != len(cl):
                self.skipped_names += 1
                continue
            if len(ol) > 1:
                self.paired_dups += 1
            for (oa, osz), (ca, csz) in zip(ol, cl):
                if oa in self.exact and self.exact[oa] != ca:
                    conflict.add(oa)
                self.exact[oa] = ca
                entries[oa] = (osz, ca, csz)
        for oa in conflict:
            self.exact.pop(oa, None)
            entries.pop(oa, None)
        self.conflicts = len(conflict)
        # диапазоны для указателей внутрь объектов (только если размер не менялся)
        rng = sorted((oa, osz, ca) for oa, (osz, ca, csz) in entries.items()
                     if osz > 0 and osz == csz)
        self.starts = [r[0] for r in rng]
        self.rng = rng
        self.ours_sorted = sorted((a, sz, n) for n, a, sz in ours)
        self.ours_starts = [x[0] for x in self.ours_sorted]

    def translate(self, a):
        """a - адрес без thumb-бита. -> новый адрес или None"""
        if a in self.exact:
            return self.exact[a]
        i = bisect.bisect_right(self.starts, a) - 1
        # смотрим несколько предыдущих записей: объекты могут вкладываться
        for j in range(i, max(i - 16, -1), -1):
            oa, osz, ca = self.rng[j]
            if oa <= a < oa + osz:
                return ca + (a - oa)
        return None

    def name_of(self, a):
        i = bisect.bisect_right(self.ours_starts, a) - 1
        if i >= 0:
            sa, sz, n = self.ours_sorted[i]
            return '%s+0x%x' % (n, a - sa)
        return '?'


def patch_bytes(data, tr):
    if len(data) % 4:
        raise ValueError('file size is not a multiple of 4')
    n = len(data) // 4
    words = list(struct.unpack('<%dI' % n, data))
    changed = []
    for i in range(HEADER_SKIP // 4, n - 1):
        v = words[i]
        a = v & ~1
        new = tr(a)
        if new is not None and new != a:
            words[i] = (new | (v & 1)) & 0xFFFFFFFF
            changed.append(i * 4)
    total = sum(words[:-1]) & 0xFFFFFFFF
    words[-1] = (-total) & 0xFFFFFFFF
    return struct.pack('<%dI' % n, *words), changed


def md5(b):
    return hashlib.md5(b).hexdigest()


def explain_diff(orig, patched, expected, mapper, limit=60):
    n = min(len(orig), len(patched), len(expected)) // 4
    wo = struct.unpack('<%dI' % n, orig[:n * 4])
    wp = struct.unpack('<%dI' % n, patched[:n * 4])
    we = struct.unpack('<%dI' % n, expected[:n * 4])
    shown = 0
    print('--- words where patched != clean (offset: ours -> patched, expected) ---')
    for i in range(n - 1):
        if wp[i] != we[i]:
            tag = mapper.name_of(wo[i] & ~1) if 0x1000 <= wo[i] < 0x20000000 else ''
            print('  0x%04x: ours=0x%08x patched=0x%08x expected=0x%08x  %s'
                  % (i * 4, wo[i], wp[i], we[i], tag))
            shown += 1
            if shown >= limit:
                print('  ...')
                break
    if shown == 0:
        print('  (only checksum differs)')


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
    m = Mapper(ours, clean)
    shifted = sum(1 for k, v in m.exact.items() if k != v)
    print('symbols: ours=%d clean=%d exact=%d shifted=%d dup-names-paired=%d '
          'skipped-names=%d conflicts=%d'
          % (len(ours), len(clean), len(m.exact), shifted,
             m.paired_dups, m.skipped_names, m.conflicts))

    os.makedirs(args.out, exist_ok=True)
    ok = True

    if args.selftest:
        oc, cc = args.selftest
        for p in (oc, cc):
            if not p or not os.path.isfile(p):
                print('ERROR: selftest file not found: %r' % p, file=sys.stderr)
                return 2
        odata = open(oc, 'rb').read()
        cdata = open(cc, 'rb').read()
        pdata, ch = patch_bytes(odata, m.translate)
        res = 'PASS' if pdata == cdata else 'FAIL'
        print('SELFTEST %s: patched(ours calculator)=%s clean calculator=%s changed words=%d'
              % (res, md5(pdata), md5(cdata), len(ch)))
        if res == 'FAIL':
            explain_diff(odata, pdata, cdata, m)
        ok = (res == 'PASS')

    for path in args.files:
        if not path or not os.path.isfile(path):
            print('ERROR: input file not found: %r' % path, file=sys.stderr)
            return 2
        data = open(path, 'rb').read()
        pdata, ch = patch_bytes(data, m.translate)
        out = os.path.join(args.out, os.path.basename(path))
        open(out, 'wb').write(pdata)
        print('patched %s: %d pointers changed -> %s (md5 %s)'
              % (os.path.basename(path), len(ch), out, md5(pdata)))
        print('  changed offsets:', ' '.join(hex(x) for x in ch[:80]))

    if not ok:
        print('ERROR: selftest failed, patched files are NOT trustworthy',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
