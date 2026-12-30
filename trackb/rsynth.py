#!/usr/bin/env python3
"""rsynth.py — synthesize the missing R class family for a repaired APK.

The B1 tosks verdict (2026-12-30): R classes are compile-time constants —
the runtime never loads them, so NO dump ever carries them, and the shell's
rebuilt dex drops them for having zero references. Library code compiled
against them (androidx.startup.AppInitializer reading R.string.androidx_startup)
then dies with NoClassDefFoundError at the first live reference. The only
source of truth for the field values is the packed APK's own resources.arsc.

Flow (invoked from repair_all after every shippable dex is final):
  1. scan every shipped dex's FIELD references for R-family declarations
     (`<pkg>.R` / `<pkg>.R$<type>`) that are NOT defined in the union of all
     shipped dexes — those are the missing R classes;
  2. resolve each referenced field against resources.arsc (resource name ==
     the field name, resource type == the R sub-class name);
  3. emit smali text and assemble with the smali jar under EXUVIA_DEXLIB.

Honest limits: R$styleable is an int[] family (jumbo fields) — loudly skipped;
an unresolved field (name not in arsc) is loudly reported and skipped. The
synthesized class carries public static final I fields, byte-equivalent to
what aapt2 emits for a resource-only library."""
import os
import struct
import subprocess
import sys
import zipfile


def _uleb128(d, p):
    r = 0
    s = 0
    while True:
        b = d[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            return r, p


def _dex_strings(d):
    """The full string pool of a dex (repair.dex_classes_set's sibling —
    this one keeps every string, not only class descriptors)."""
    n, off = struct.unpack_from('<II', d, 56)
    out = []
    for i in range(n):
        so = struct.unpack_from('<I', d, off + i * 4)[0]
        _, p = _uleb128(d, so)
        e = d.index(b'\x00', p)
        out.append(d[p:e].decode('utf-8', errors='replace'))
    return out


def _dex_types(d):
    """type_ids -> descriptors, via the string pool."""
    strings = _dex_strings(d)
    n, off = struct.unpack_from('<II', d, 64)
    return [strings[struct.unpack_from('<I', d, off + i * 4)[0]] for i in range(n)]


def scan_r_refs(dexes):
    """Every R-family FIELD reference across the dexes:
    {(class_dotted, inner): set(field_names)} — inner is '' for the outer R,
    the resource-type name for R$<type>. Duplicate references across dexes
    merge naturally (sets)."""
    refs = {}
    for d in dexes:
        if len(d) < 112 or d[:4] != b'dex\n':
            continue
        strings = _dex_strings(d)
        types = _dex_types(d)
        n, off = struct.unpack_from('<II', d, 80)  # field_ids
        for i in range(n):
            cls_idx, type_idx, name_idx = struct.unpack_from('<HHI', d, off + i * 8)
            desc = types[cls_idx] if cls_idx < len(types) else ''
            # R family: L<pkg>/R; or L<pkg>/R$<type>;
            if not (desc.startswith('L') and desc.endswith(';')):
                continue
            body = desc[1:-1]
            last = body.rsplit('/', 1)[-1]
            inner = ''
            if last == 'R':
                pass
            elif last.startswith('R$'):
                inner = last[2:]
            else:
                continue
            pkg = body.rsplit('/', 1)[0].replace('/', '.')
            name = strings[name_idx] if name_idx < len(strings) else ''
            if not name:
                continue
            refs.setdefault((pkg, inner), set()).add(name)
    return refs


def shipped_r_classes(dexes):
    """R-family classes that ARE defined somewhere in the shipped set —
    their references need no synthesis. Dotted class names like
    'androidx.startup.R' / 'androidx.startup.R$string'."""
    defined = set()
    for d in dexes:
        if len(d) < 112 or d[:4] != b'dex\n':
            continue
        types = _dex_types(d)
        n, off = struct.unpack_from('<II', d, 96)  # class_defs
        for i in range(n):
            cls_idx = struct.unpack_from('<I', d, off + i * 32)[0]
            desc = types[cls_idx] if cls_idx < len(types) else ''
            if not (desc.startswith('L') and desc.endswith(';')):
                continue
            body = desc[1:-1]
            last = body.rsplit('/', 1)[-1]
            if last == 'R' or last.startswith('R$'):
                defined.add(body.replace('/', '.'))
    return defined


# ---------- resources.arsc mini-walker (B1 lab verdict, productized) ----------

def _pool_u8len(d, p):
    n = d[p]
    p += 1
    if n & 0x80:
        n = ((n & 0x7F) << 8) | d[p]
        p += 1
    return n, p


def _arsc_pool(d, off):
    """A RES_STRING_POOL at chunk offset `off` — same encoding family as the
    AXML pools (repair._pool_u8len shares the escape-length rule)."""
    sc, _styles, flags, data_start, _ = struct.unpack_from('<IIIII', d, off + 8)
    hsize = struct.unpack_from('<H', d, off + 2)[0]
    offsets = struct.unpack_from('<%dI' % sc, d, off + hsize)
    utf8 = bool(flags & 0x100)
    out = []
    for so in offsets:
        p = off + data_start + so
        if utf8:
            _clen, p = _pool_u8len(d, p)
            blen, p = _pool_u8len(d, p)
            out.append(d[p:p + blen].decode('utf-8', errors='replace'))
        else:
            n = struct.unpack_from('<H', d, p)[0]
            out.append(d[p + 2:p + 2 + n * 2].decode('utf-16-le', errors='replace'))
    return out


def arsc_lookup(arsc, resource_type, resource_name):
    """Find the numeric ID of `<type>/<name>` across every package chunk.
    Returns the ID or None. Field offsets are DEVICE-VERIFIED (the B1 live
    target's arsc, 2026-12-30): a GLOBAL value-string pool follows the 12-byte
    table header BEFORE the first package chunk — the package must be found
    by walking, never assumed at +12; inside ResTable_package, name[128]
    ends at +268 and the field at +268 IS typeStrings (pool sits at
    headerSize, typically 288), +276 is keyStrings."""
    if arsc[:2] != struct.pack('<H', 2):
        raise ValueError('not an arsc (header type != 0x02)')
    hdr_size = struct.unpack_from('<H', arsc, 2)[0]
    off = hdr_size
    found = None
    while off < len(arsc) - 8:
        ctype, hsize, csize = struct.unpack_from('<HHI', arsc, off)
        if csize < hsize or off + csize > len(arsc):
            break
        if ctype == 0x0200:  # RES_TABLE_PACKAGE_TYPE (skip value pools)
            pid = struct.unpack_from('<I', arsc, off + 8)[0]
            type_str = struct.unpack_from('<I', arsc, off + 268)[0]
            key_str = struct.unpack_from('<I', arsc, off + 276)[0]
            types = _arsc_pool(arsc, off + type_str)
            keys = _arsc_pool(arsc, off + key_str)
            sub = off + hsize
            end = off + csize
            while sub < end - 8:
                st, sh, ss = struct.unpack_from('<HHI', arsc, sub)
                if ss < sh or sub + ss > end:
                    break
                if st == 0x0201:  # RES_TABLE_TYPE_TYPE
                    tid = arsc[sub + 8]
                    tname = types[tid - 1] if 0 < tid <= len(types) else ''
                    if tname != resource_type:
                        sub += ss
                        continue
                    entry_count, entries_start = struct.unpack_from('<II', arsc, sub + 12)
                    for i in range(entry_count):
                        eo = struct.unpack_from('<I', arsc, sub + sh + i * 4)[0]
                        if eo == 0xFFFFFFFF:
                            continue
                        e = sub + entries_start + eo
                        esize, _ef, ekey = struct.unpack_from('<HHI', arsc, e)
                        if ekey < len(keys) and keys[ekey] == resource_name:
                            return 0x7F000000 | (pid << 24) | (tid << 16) | i
                sub += ss
        off += csize
    return found


# ---------- synthesis ----------

SCALAR_TYPES = {
    'anim', 'animator', 'array', 'bool', 'color', 'dimen', 'drawable',
    'font', 'fraction', 'id', 'integer', 'interpolator', 'layout',
    'menu', 'mipmap', 'plurals', 'raw', 'string', 'transition', 'xml',
}


def emit_smali(missing, arsc, smali_dir):
    """The pure-Python half of synthesis: resolve every missing R field
    against the arsc and write the smali sources. Returns (written, skipped)
    report lines; assembling is the caller's step (test-anchored here,
    environment-dependent there)."""
    written, skipped = [], []
    have_outer = set()
    for (pkg, inner), names in sorted(missing.items()):
        if inner == '':
            continue  # the outer R class has no fields; written only when a sub lands
        if inner not in SCALAR_TYPES:
            skipped.append('skip R$%s (%s.%s): non-scalar type not supported'
                           % (inner, pkg, ','.join(sorted(names))))
            continue
        pkg_path = pkg.replace('.', '/')
        sub_dir = os.path.join(smali_dir, pkg_path)
        os.makedirs(sub_dir, exist_ok=True)
        fields = []
        for name in sorted(names):
            rid = arsc_lookup(arsc, inner, name)
            if rid is None:
                skipped.append('skip field %s.R$%s.%s: not found in resources.arsc'
                              % (pkg, inner, name))
                continue
            fields.append('.field public static final %s:I = 0x%x' % (name, rid))
        if not fields:
            continue
        open(os.path.join(sub_dir, 'R%s.smali' % ('' if not inner else '$' + inner)),
             'w', encoding='utf-8').write(
            '.class public final L%s/R$%s;\n' % (pkg_path, inner)
            + '.super Ljava/lang/Object;\n.source "R.java"\n\n'
            + '\n'.join(fields) + '\n')
        if pkg not in have_outer:
            open(os.path.join(sub_dir, 'R.smali'), 'w', encoding='utf-8').write(
                '.class public final L%s/R;\n' % pkg_path
                + '.super Ljava/lang/Object;\n.source "R.java"\n')
            have_outer.add(pkg)
        written.append('%s.R$%s (%d fields)' % (pkg, inner, len(fields)))
    return written, skipped


def synth_r(missing, arsc, smali_dir, out_dex, smali_jar, cwd):
    """missing: {(pkg, inner): set(names)} for classes absent from the ship
    set. Emits smali, assembles with the smali jar. Returns (written, skipped)
    report lines. R$styleable (int[] jumbo family) is loudly skipped."""
    written, skipped = emit_smali(missing, arsc, smali_dir)
    if not written:
        return written, skipped
    r = subprocess.run(['java', '-cp', smali_jar, 'org.jf.smali.Main',
                        'assemble', smali_dir, '-o', out_dex],
                       cwd=cwd, capture_output=True, text=True,
                       errors='replace', timeout=600)
    if r.returncode != 0 or not os.path.exists(out_dex):
        raise RuntimeError('smali assemble failed: %s%s' % (r.stdout, r.stderr))
    return written, skipped


def run(arsc_path, dex_paths, out_dex, smali_dir, smali_jar, cwd='.'):
    """The repair_all entry point: full scan -> missing-only synthesis."""
    arsc = open(arsc_path, 'rb').read()
    dexes = [open(p, 'rb').read() for p in dex_paths]
    refs = scan_r_refs(dexes)
    shipped = shipped_r_classes(dexes)
    missing = {}
    for (pkg, inner), names in refs.items():
        dotted = pkg + '.R' + ('$' + inner if inner else '')
        if dotted in shipped:
            continue
        missing[(pkg, inner)] = names
    if not missing:
        return [], []
    # the outer R referenced-but-undefined case alone (no fields to synthesize)
    # still gets a bare class so the R$X classes have a lexical parent — but a
    # bare outer class with no inner never crashes, so only sub-classes matter
    return synth_r(missing, arsc, smali_dir, out_dex, smali_jar, cwd)
