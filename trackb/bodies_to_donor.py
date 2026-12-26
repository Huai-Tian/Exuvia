#!/usr/bin/env python3
"""bodies_to_donor.py — P5-2: ArtMethod 收割体库 → 修复线 donor dex 重建器。

  bodies_to_donor.py <skeleton.dex> <bodies.jsonl> -o <donor.dex>

The repair line's restore stage eats DEX sources (dump-source-agnostic by
doctrine); the harvest probe hands us raw code_item bytes keyed by the
SKELETON's method_idx. This tool binds them back into a donor dex the
existing pipeline consumes — zero protocol change, zero new restore
semantics.

  layout: original skeleton bytes kept verbatim (pools/class_defs/strings
  stay at their offsets — insns reference the SAME pool indexes, so the
  harvested bodies' references stay valid) + appended segments, IN THIS
  ORDER (body segment first kills the circular dependency — code_off
  references point INTO the body segment, whose offsets are fixed before
  any class_data block is written, so uleb widths are final on first
  write; zero iteration):
    [harvested code_items (4-aligned)][new class_data blocks (4-aligned)]
  class_defs' class_data_off (@+24, u4 fixed-width — no uleb trouble) is
  repointed to the new blocks; methods with a harvested body get the new
  code_off (native bit cleared), wall methods keep theirs (a wall without
  a harvested body stays a wall — honesty).

  sums (sha1/adler/file_size/map) are NOT fixed here — dexdoctor --fix owns
  that downstream (same contract as every dump the repair line eats).
  class_data re-encoding uses per-sub-list idx-diff chains (fidelity-
  verified semantics, 2026-12-25).
"""
import argparse
import json
import struct
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexclean import Dex, uleb128


def uleb(v):
    out = b''
    while True:
        b = v & 0x7F
        v >>= 7
        out += bytes([b | (0x80 if v else 0)])
        if not v:
            return out


def sleb128(d, p):
    r = 0
    s = 0
    while True:
        b = d[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            if s <= 32 and (b & 0x40):
                r |= (-1 << s)
            return r, p


def _first_insn_reads_uninit(b):
    """首指令读未初始化寄存器 → 废体(壳物化残废指令流)。
    方法入口仅参数寄存器 v[regs-ins..regs) 有定义;首指令读任何本地寄存器
    = 指令流废(2026-12-26 真机判例:y8.u 首指令 iget-object 读非参数区 →
    VerifyError [0x0] Undefined)。
    opcode 表按 dalvik 规范逐族核对——手滚表曾两处写错(sget 0x60 族被误判
    为读指令;invoke 35c 把 method 索引字节当寄存器),造成 1608 误杀。
    未覆盖族(nop/const/new-instance/goto/...)保守放行——真机 verify 反馈环
    (autoheal) 兜底。"""
    if len(b) < 18:
        return False
    regs, ins = struct.unpack_from('<HH', b, 0)
    param_base = regs - ins
    if param_base <= 0:
        return False  # 全参数帧(无本地)——首指令读任何寄存器都合法
    op = b[16]
    # 半字节序:双半字节格式(12x/22c/22s/22t/22b)编码为 `B|A|op` —— A=低半字节
    # (目标),B=高半字节(源/对象)。曾两轮写反(A/B 互换 + 22s/22b 误读立即数),
    # 造成 1253-1608 批量误杀(真机判例:dm0.getValue 的 iget-object v0,p0
    # 是合法 prologue,9 会话稳定真体全被杀 → 装机 NPE)。
    A4 = b[17] & 0xF
    B4 = b[17] >> 4
    A8 = b[17]
    reads = None
    if op in (0x01, 0x04, 0x07):          # move 12x: 读 B
        reads = [B4]
    elif op in (0x02, 0x05, 0x08):        # move/from16 22x: 读 B(u16 @18)
        reads = [b[18] | (b[19] << 8)]
    elif 0x0f <= op <= 0x11:              # return 11x: 读 vAA
        reads = [A8]
    elif op in (0x1d, 0x1e, 0x27):        # monitor-enter/exit, throw 11x
        reads = [A8]
    elif op == 0x1f:                      # check-cast 21c: 读 vAA
        reads = [A8]
    elif op == 0x20:                      # instance-of 22c: 读 B
        reads = [B4]
    elif op == 0x21:                      # array-length 12x: 读 B
        reads = [B4]
    elif op == 0x23:                      # new-array 22c: 读 B(size)
        reads = [B4]
    elif op == 0x26:                      # fill-array-data 31t: 读 vAA
        reads = [A8]
    elif op in (0x2b, 0x2c):              # packed/sparse-switch 31t: 读 vAA
        reads = [A8]
    elif 0x2d <= op <= 0x31:             # cmp 族 23x: 读 B,C
        reads = [b[18], b[19]]
    elif 0x32 <= op <= 0x37:             # if-test 22t: 读 A,B
        reads = [A4, B4]
    elif 0x38 <= op <= 0x3d:             # if-test-zero 22t: 读 A
        reads = [A4]
    elif 0x44 <= op <= 0x4a:             # aget 族 23x: 读 B(数组),C(下标)
        reads = [b[18], b[19]]
    elif 0x4b <= op <= 0x51:             # aput 族 23x: 读 A(值),B,C
        reads = [A8, b[18], b[19]]
    elif 0x52 <= op <= 0x58:             # iget 族 22c: 读 B(对象)
        reads = [B4]
    elif 0x59 <= op <= 0x5f:             # iput 族 22c: 读 A(值),B(对象)
        reads = [A4, B4]
    elif 0x60 <= op <= 0x66:             # sget 族 21c: 只写
        reads = []
    elif 0x67 <= op <= 0x6d:             # sput 族 21c: 读 A(值)
        reads = [A8]
    elif op in (0x24,) or 0x6e <= op <= 0x72:  # 35c: 读 C,D,E,F,G 前 count 个
        cnt = b[17] >> 4
        regs5 = [b[20] & 0xF, b[20] >> 4, b[21] & 0xF, b[21] >> 4, b[17] & 0xF]
        reads = regs5[:cnt]
    elif op == 0x25 or 0x74 <= op <= 0x78:    # 3rc: 读 [C, C+count)
        first = b[20] | (b[21] << 8)
        reads = list(range(first, first + b[17]))
    elif 0x90 <= op <= 0xaf:             # binop 23x: 读 B,C
        reads = [b[18], b[19]]
    elif 0xb0 <= op <= 0xcf:             # binop/2addr 12x: 读 A,B
        reads = [A4, B4]
    elif 0xd0 <= op <= 0xd7:             # binop/lit16 22s: 读 B(高半字节)
        reads = [B4]
    elif 0xd8 <= op <= 0xda:             # binop/lit8 22b: 读 B(高半字节)
        reads = [B4]
    if reads is None:
        return False  # 未覆盖族保守放行(真机 verify 反馈环兜底)
    return any(r < param_base for r in reads)


def _str_at(d, dx, sidx):
    off = struct.unpack_from('<I', d, dx.string_ids_off + sidx * 4)[0]
    _, p = uleb128(d, off)
    e = d.index(0, p)
    return bytes(d[p:e]).decode('utf-8', 'replace')


def _sig_ins_words(d, dx, mid, flags):
    """骨架方法签名占用的 ins words(this + 参数,宽类型×2;static 无 this)。
    池引用越界返回 None(无法判定,不拦)。"""
    if mid >= dx.method_ids_size:
        return None
    m = dx.method_ids_off + mid * 8
    _cls, proto_idx = struct.unpack_from('<HH', d, m)
    if proto_idx >= dx.proto_ids_size:
        return None
    pr = dx.proto_ids_off + proto_idx * 12
    params_off = struct.unpack_from('<I', d, pr + 8)[0]
    w = 0
    if params_off:
        cnt = struct.unpack_from('<I', d, params_off)[0]
        for k in range(cnt):
            t = struct.unpack_from('<H', d, params_off + 4 + k * 2)[0]
            if t >= dx.type_ids_size:
                return None
            sidx = struct.unpack_from('<I', d, dx.type_ids_off + t * 4)[0]
            w += 2 if _str_at(d, dx, sidx) in ('J', 'D') else 1
    if not (flags & 0x8):  # non-static: this slot
        w += 1
    return w


def _handlers_ok(b, tids_size):
    """收割体 try/handler 域门(防御纵深:收割侧已精确解析,此处对绑定体独立把关)。
    encoded_catch_handler_list:uleb list_size;每 handler sleb size(|size| 对
    uleb type_idx+uleb addr;size≤0 → catch-all addr)。越界/超域/type_idx 越池
    → False(体坏,拒绑保持墙——带病体进 donor 会在下游重序列化炸)。"""
    tries = struct.unpack_from('<H', b, 6)[0]
    insns = struct.unpack_from('<I', b, 12)[0]
    try:
        p = 16 + insns * 2
        if tries:
            p = (p + 3) & ~3
            p += tries * 8
            ls, p = uleb128(b, p)
            if ls == 0 or ls > tries:
                return False
            for _ in range(ls):
                size, p = sleb128(b, p)
                if abs(size) > 32:
                    return False
                for _ in range(abs(size)):
                    t, p = uleb128(b, p)
                    if t >= tids_size:
                        return False
                    _a, p = uleb128(b, p)
                if size < 0:
                    _a, p = uleb128(b, p)
    except IndexError:
        return False
    return True


def read_class_data(d, off):
    """(counts, entries) — per-sub-list idx-diff chains."""
    p = off
    nsf, p = uleb128(d, p)
    nif, p = uleb128(d, p)
    ndm, p = uleb128(d, p)
    nvm, p = uleb128(d, p)
    entries = []
    for sub, cnt in (('sf', nsf), ('if', nif)):
        for _ in range(cnt):
            delta, p = uleb128(d, p)
            flags, p = uleb128(d, p)
            entries.append((sub, delta, flags, 0))
    for sub, cnt in (('dm', ndm), ('vm', nvm)):
        for _ in range(cnt):
            delta, p = uleb128(d, p)
            flags, p = uleb128(d, p)
            code, p = uleb128(d, p)
            entries.append((sub, delta, flags, code))
    return (nsf, nif, ndm, nvm), entries


def write_class_data(counts, entries):
    nsf, nif, ndm, nvm = counts
    out = uleb(nsf) + uleb(nif) + uleb(ndm) + uleb(nvm)
    for sub, delta, flags, code in entries:
        if sub in ('dm', 'vm'):
            out += uleb(delta) + uleb(flags) + uleb(code)
        else:
            out += uleb(delta) + uleb(flags)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('skeleton')
    ap.add_argument('bodies')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--reject-class', action='append', default=[],
                    help='该类(描述符 Ly8; 或 ART 美化名 androidx.foo.Bar)的收割体全部拒绑'
                         '——装机 verify 失败自动回流(autoheal)的拒绝名单;可重复')
    args = ap.parse_args()

    d = bytearray(open(args.skeleton, 'rb').read())
    dx = Dex(bytes(d))
    raw = {}  # idx -> [(code_item, flags or None)] — 全量 dup 候选(首者未必真,
    #  壳双 classloader 可产同 idx 双份 ArtMethod;绑定门逐候选仲裁)
    for line in open(args.bodies, encoding='utf-8'):
        e = json.loads(line)
        if e.get('k') == 'method_body':
            fl = e.get('flags')
            if isinstance(fl, str):
                fl = int(fl, 16)
            raw.setdefault(e['idx'], []).append((bytes.fromhex(e['code_item']), fl))
        # method_body_reject 事件是诊断流(read/head/cap/handlers 拒因)——
        # 区分"未物化"(无事件)与"物化后头坏"(run-then-wipe 判型),不参与绑定
    if not raw:
        sys.exit('[bodies_to_donor] no method_body events in %s' % args.bodies)

    # ── 收割体修整门 ──
    # ① debug_info_off 是进程内存值(非文件偏移;收割体无配套 debug 数据)——
    #   清零:诚实语义,ART/dexlib2 侧 Invalid debug offset 警告随之消失
    # ② 域门(对齐 ART DexFileVerifier):ins/outs ≤ regs + try/handler 域
    #   校验(type_idx < 骨架 type_ids_size):坏体拒绑保持墙
    dropped = 0
    fixed = {}
    for idx, cands in raw.items():
        for (body, fl) in cands:
            b = bytearray(body)
            struct.pack_into('<I', b, 8, 0)  # debug_info_off:进程内存值 → 0
            regs, ins, outs = struct.unpack_from('<HHH', b, 0)
            if (ins > regs or outs > regs or ((b[6] or b[7]) and not _handlers_ok(bytes(b), dx.type_ids_size))
                    or _first_insn_reads_uninit(bytes(b))):
                continue  # 该 dup 候选坏——试下一个(仲裁)
            fixed[idx] = (bytes(b), fl)
            break
        if idx not in fixed:
            dropped += 1

    # ── 指纹重对位 ──
    # 壳运行态 ArtMethod.idx 的池与骨架 method_ids 池可能区间性错位(2026-12-26
    # 真机判例:y8.i 绑上 ins=1 无参体 → VerifyError 拒类;而 MainActivity 邻域
    # 对位正确——错位非全局恒等)。收割侧 declaring_class 是 GcRoot 压缩堆指针
    # (非 type_idx),不可直接对位——改用签名指纹重对位:
    #   指纹 = (access_flags&0xFFFF, ins words)
    #   骨架指纹表 → 同指纹 mid 候选 → idx 邻域(±512)唯一者绑;
    #   邻域歧义/零 → 全局唯一者绑;仍歧义 → 拒绑(墙,StubSafe 兜底)。
    NEIGHBOR = 512
    skel_fp = {}  # fingerprint -> [mids]
    mid_cls = {}  # mid -> class descriptor
    for ci in range(dx.class_defs_size):
        off = dx.class_defs_off + 32 * ci
        cdo = struct.unpack_from('<I', d, off + 24)[0]
        if cdo == 0:
            continue
        class_idx = struct.unpack_from('<I', d, off)[0]
        if class_idx >= dx.type_ids_size:
            continue
        cls_desc = _str_at(d, dx, struct.unpack_from('<I', d, dx.type_ids_off + class_idx * 4)[0])
        counts, entries = read_class_data(d, cdo)
        mid_dm = mid_vm = 0
        for (sub, delta, flags, _c) in entries:
            if sub == 'dm':
                mid_dm += delta
                mid = mid_dm
            elif sub == 'vm':
                mid_vm += delta
                mid = mid_vm
            else:
                continue
            want = _sig_ins_words(d, dx, mid, flags)
            if want is None:
                continue
            skel_fp.setdefault((flags & 0xFFFF, want), []).append(mid)
            mid_cls[mid] = cls_desc

    bodies = {}      # mid -> code_item (re-aligned binding)
    realigned = kept = ambiguous = nofp = 0
    for idx in list(fixed):
        b, hflags = fixed[idx]
        ins = struct.unpack_from('<H', b, 2)[0]
        if hflags is None:
            # legacy harvest format: ins-only fingerprint (weaker match)
            fp_ins = ins
            cands = [m for (f, w), ms in skel_fp.items() if w == fp_ins for m in ms]
        else:
            fp = (hflags & 0xFFFF, ins)
            cands = skel_fp.get(fp, [])
        if not cands:
            nofp += 1
            continue
        near = [m for m in cands if abs(m - idx) <= NEIGHBOR]
        pick = None
        if len(near) == 1:
            pick = near[0]
        elif len(near) > 1:
            # prefer the identity mapping if it is among the candidates
            if idx in near:
                pick = idx
        if pick is None:
            if len(cands) == 1:
                pick = cands[0]
        if pick is None:
            ambiguous += 1
            continue
        if pick == idx:
            kept += 1
        else:
            realigned += 1
        if pick in bodies:
            ambiguous += 1  # two bodies claim one mid — drop the later
            continue
        bodies[pick] = b
    print('[bodies_to_donor] realigned %d + identity %d (ambiguous %d, no-fingerprint %d, dropped-bad %d)'
          % (realigned, kept, ambiguous, nofp, dropped))
    if not bodies:
        sys.exit('[bodies_to_donor] no body could be aligned to a skeleton method — nothing to bind')

    # ── verify 失败回流拒名单 ──
    # 装机 ART verifier 拒类(VerifyError: Verifier rejected class X)→ 该类收割体
    # 全部拒绑保持墙(壳物化残废指令流桌面不可完全预判,设备是最终 oracle);
    # 名单单调增长,autoheal 循环收敛到进程存活。匹配:描述符或 ART 美化名。
    if args.reject_class:
        rej_desc = {r for r in args.reject_class if r.startswith('L') and r.endswith(';')}
        rej_pretty = {r for r in args.reject_class if not (r.startswith('L') and r.endswith(';'))}
        nrej = 0
        for mid in list(bodies):
            desc = mid_cls.get(mid)
            if desc is None:
                continue
            if desc in rej_desc or desc[1:-1].replace('/', '.').replace('$', '.') in rej_pretty:
                nrej += 1
                del bodies[mid]
        if nrej:
            print('[bodies_to_donor] rejected %d bodies of %d verifier-rejected class(es)' % (nrej, len(args.reject_class)))
        if not bodies:
            sys.exit('[bodies_to_donor] every aligned body belongs to a rejected class — nothing to bind')

    # classes carrying harvested methods (skeleton method_idx = running sum
    # per dm/vm sub-list); signature gate stays as defense-in-depth (the
    # realignment above already guarantees the ins match)
    work = []  # (class_def_index, counts, entries)
    sig_dropped = 0
    for ci in range(dx.class_defs_size):
        off = dx.class_defs_off + 32 * ci
        cdo = struct.unpack_from('<I', d, off + 24)[0]
        if cdo == 0:
            continue
        counts, entries = read_class_data(d, cdo)
        mid_dm = mid_vm = 0
        n_bodied = 0
        for (sub, delta, flags, _c) in entries:
            if sub == 'dm':
                mid_dm += delta
                mid = mid_dm
            elif sub == 'vm':
                mid_vm += delta
                mid = mid_vm
            else:
                continue
            if mid not in bodies:
                continue
            want = _sig_ins_words(d, dx, mid, flags)
            got = struct.unpack_from('<H', bodies[mid], 2)[0]
            if want is not None and got != want:
                sig_dropped += 1
                del bodies[mid]
                continue
            n_bodied += 1
        if n_bodied:
            work.append((ci, counts, entries))
    if not work:
        sys.exit('[bodies_to_donor] no class carries a harvested method — nothing to bind')

    tail = (len(d) + 3) & ~3
    d += b'\x00' * (tail - len(d))

    # ── body segment first: offsets fixed now, never revisited ──
    ci_offs = {}
    out = bytearray()
    for idx in sorted(bodies):
        pad = (-(len(out))) % 4
        out += b'\x00' * pad
        ci_offs[idx] = tail + len(out)
        out += bodies[idx]
    while len(out) % 4 != 0:
        out += b'\x00'

    # ── class_data segment: written once with final code_offs ──
    new_entries_list = []
    offs_cd = []
    for ci, counts, entries in work:
        pad = (-(len(out))) % 4
        out += b'\x00' * pad
        offs_cd.append(tail + len(out))
        ne = list(entries)
        mid_dm = mid_vm = 0
        for i, (sub, delta, flags, code) in enumerate(entries):
            if sub == 'dm':
                mid_dm += delta
                idx = mid_dm
            elif sub == 'vm':
                mid_vm += delta
                idx = mid_vm
            else:
                continue
            if idx in ci_offs:
                # 绑定体 = 方法不再 native/abstract(2026-12-26 v19 判例:
                # 骨架 abstract 墙 0x401 + 绑体 → ART DexFileVerifier 拒载
                # "has code, but is marked native or abstract"——abstract
                # 位与 native 位同属"有体即非法"标志,一并清除)
                ne[i] = (sub, delta, flags & ~0x500, ci_offs[idx])
        new_entries_list.append(ne)
        out += write_class_data(counts, ne)
    d += out

    # repoint class_defs' class_data_off (u4 in place)
    for (ci, _c, _e), new_off in zip(work, offs_cd):
        struct.pack_into('<I', d, dx.class_defs_off + 32 * ci + 24, new_off)
    struct.pack_into('<I', d, 32, len(d))

    # relocate map_list to the file tail (entries verbatim, self-entry repointed):
    # P7's "bytes past map_end = shell workspace" trim would amputate the appended
    # segments — moving the map to the tail makes map_end == file end (nothing to
    # trim); dexlib2's DexBacked reads via the class_def→class_data→code_off
    # direct chain (map-independent — baksmali-on-raw-donor verified 2026-12-26),
    # and the ART-facing dex is the repair pipeline's StubSafe re-serialization,
    # whose own map is canonical. The donor only needs to survive dexdoctor +
    # DexBacked — this relocation gives it both.
    orig_map_off = struct.unpack_from('<I', d, 0x34)[0]
    cnt = struct.unpack_from('<I', d, orig_map_off)[0]
    entries = bytearray(d[orig_map_off + 4: orig_map_off + 4 + cnt * 12])
    while len(d) % 4 != 0:
        d.append(0)
    new_map_off = len(d)
    for i in range(cnt):
        etype = struct.unpack_from('<H', d, orig_map_off + 4 + 12 * i)[0]
        if etype == 0x1000:  # TYPE_MAP_LIST — self reference
            struct.pack_into('<I', entries, 12 * i + 4, new_map_off)
    d += struct.pack('<I', cnt) + bytes(entries)
    struct.pack_into('<I', d, 0x34, new_map_off)          # header: map_off
    struct.pack_into('<I', d, 32, len(d))                # header: file_size
    data_off = struct.unpack_from('<I', d, 0x6C)[0]
    struct.pack_into('<I', d, 0x68, len(d) - data_off)   # header: data_size

    open(args.out, 'wb').write(bytes(d))
    n_bound = sum(1 for ne in new_entries_list for (s, _dl, _f, c) in ne if s in ('dm', 'vm') and c >= tail)
    print('[bodies_to_donor] bound %d bodies into %d classes (dropped %d bad-handler + %d signature-misaligned bodies; debug_info_off zeroed) -> %s (%d bytes, map_list relocated @0x%x)'
          % (n_bound, len(work), dropped, sig_dropped, args.out, len(d), new_map_off))


if __name__ == '__main__':
    main()
