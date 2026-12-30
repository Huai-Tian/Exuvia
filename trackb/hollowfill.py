#!/usr/bin/env python3
"""Exuvia Track B: hollow native-stub auto-fill orchestrator (dex2c family).

A dex recovered from a shell container can still carry `native` hollow stubs —
the bodies live in the shell's .so as translated JNI C++, and repair surgery
removes that .so, so shipping the dex as-is dies with UnsatisfiedLinkError on
the first call (tosks device crash, 2026-10-22). This orchestrator refills
every native stub it can locate, one hollow dex in -> one all-Dalvik dex out:

  locate    static scan of the shell .so for the JNINativeMethod-like table:
            find the method-name string's VA reference at X, then validate
            content-wise (zero hardcoded layout): a pointer X+d1 whose target
            parses as the method's descriptor, and a pointer X+d2 landing in
            an executable PT_LOAD. Two layouts on record: (name,sig,fn) plain
            triple (stride 8) and the (ptr,aux,tag) row form (stride 0x18).
  trace     jnitrace.py per located function (--init --seed-dex --arms)
  synth     trace2smali.py per hollow class (--sigs-dex imports protos)
  assemble  baksmali the hollow dex, splice synthesized .method blocks over
            the native stubs (match on name+descriptor, extras appended),
            smali reassemble

Deps stay user-side (README_AGENT heavy-deps rule): unicorn for jnitrace;
baksmali/smali + dexlib2 jars under EXUVIA_DEXLIB (default
/workspace/tools/dexlib), invoked as plain -cp org.jf.* entrypoints.

Usage:
  python3 hollowfill.py hollow.dex --so shell_arm64.so --out filled.dex \
      [--seed-dex any_dump.dex] [--workdir /tmp/hf]

Stdout: one JSON report {filled, classes, located:{name+sig: va},
unlocated:[...], placeholders, notes}. Exit: 0 filled (unlocated may be
non-empty — caller decides); 2 dependency missing; 3 locate produced zero
entries; 4 assembly failed.
"""

import argparse
import glob
import json
import os
import re
import shutil
import struct
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# E5 规模参数：单批 jnitrace 的函数数与超时预算。批大小取 24——真实 App
# 单 dex 440+ native（census 2026-12-29），单调用既撞 Windows 命令行长度
# 上限又撞 _run 默认 1800s 超时（每函数一次 --init 重放 + --arms 派生轨迹）。
TRACE_CHUNK = 24
TRACE_TIMEOUT = 3600


def _sigkey(sig):
    """(name, sig) -> 签名短键：trace 文件名/标签的重载区分位。与
    trace2smali._sigkey 同构（md5 前 8 位）——两处必须一致，改则同改
    （hollowfill 写 trace_{name}__{sigkey}.txt，trace2smali 按同名解析；
    独立两份因跨进程文件耦合，绑定点在此注释）。"""
    import hashlib
    return hashlib.md5(sig.encode('utf-8')).hexdigest()[:8]


def _mods_str(flags):
    """access_flags -> smali 头修饰串（剔 ACC_NATIVE——零体是普通体）。
    与 trace2smali._acc_str 同构（canonical 顺序）。"""
    out = []
    if flags & 0x1:
        out.append('public')
    elif flags & 0x2:
        out.append('private')
    elif flags & 0x4:
        out.append('protected')
    if flags & 0x8:
        out.append('static')
    if flags & 0x10:
        out.append('final')
    if flags & 0x40:
        out.append('bridge')
    if flags & 0x80:
        out.append('varargs')
    if flags & 0x1000:
        out.append('synthetic')
    return ' '.join(out) or 'public'


def _dead_stub_block(name, sig, flags):
    """死桩零体（E5 判例：壳未注册的 native 桩——R8 内联残留或同名异类
    注册。真机上调用即 UnsatisfiedLinkError，零体 = 验证安全 + 默认返回）。
    头修饰从桩 flags 重建（static 位必需——invoke-static 打实例方法即
    VerifyError）。"""
    ret = sig[sig.rindex(')') + 1:]
    if ret == 'V':
        body = ['    .locals 0', '    return-void']
    elif ret in ('J', 'D'):
        body = ['    .locals 2', '    const-wide/16 v0, 0x0', '    return-wide v0']
    elif ret.startswith(('L', '[')):
        body = ['    .locals 1', '    const/4 v0, 0x0', '    return-object v0']
    else:
        body = ['    .locals 1', '    const/4 v0, 0x0', '    return v0']
    return '\n'.join([f'.method {_mods_str(flags)} {name}{sig}'] + body
                     + ['.end method'])


# ---------------------------------------------------------------- dex parse

def _uleb(b, p):
    r = s = 0
    while True:
        v = b[p]; p += 1
        r |= (v & 0x7f) << s
        if not (v & 0x80):
            return r, p
        s += 7


def parse_dex_classes(dex):
    """DEX bytes -> {class_desc: {'super': desc, 'natives': [(name, sig, flags), ...]}}.

    Only classes carrying at least one native method are kept — those are the
    hollow classes this tool exists for. natives 是 (name, sig, flags) 三元组
    ——E5 判例两条：①类内同名重载（lambda 的主方法 + bridge 同名 invoke 两
    签名）按名折叠会静默丢一个重载（残留 native 桩 = UnsatisfiedLinkError），
    归属、标签、trace 文件名全链路按 (name, sig) 唯一化；②flags 供死桩零体
    的头修饰重建（static 位丢失 = 调用方 invoke-static 打在实例方法上 =
    VerifyError）。"""
    if dex[:4] != b'dex\n':
        raise ValueError('not a dex')
    string_ids_off = struct.unpack_from('<I', dex, 0x3c)[0]
    type_ids_off = struct.unpack_from('<I', dex, 0x44)[0]
    proto_ids_off = struct.unpack_from('<I', dex, 0x4c)[0]
    method_ids_off = struct.unpack_from('<I', dex, 0x5c)[0]
    class_defs_size, class_defs_off = struct.unpack_from('<II', dex, 0x60)

    def sget(i):
        p = struct.unpack_from('<I', dex, string_ids_off + i * 4)[0]
        while dex[p] & 0x80:
            p += 1
        p += 1
        return dex[p:dex.index(b'\x00', p)].decode('utf-8', 'replace')

    def tget(i):
        return sget(struct.unpack_from('<I', dex, type_ids_off + i * 4)[0])

    def sig_of(proto_idx):
        _shorty, ret, params_off = struct.unpack_from(
            '<III', dex, proto_ids_off + proto_idx * 12)
        params = ''
        if params_off:
            n = struct.unpack_from('<I', dex, params_off)[0]
            params = ''.join(tget(struct.unpack_from('<H', dex, params_off + 4 + 2 * k)[0])
                             for k in range(n))
        return '(' + params + ')' + tget(ret)

    out = {}
    for ci in range(class_defs_size):
        (class_idx, _acc, super_idx, _if, _src, _ann,
         class_data_off, _sv) = struct.unpack_from('<8I', dex, class_defs_off + ci * 32)
        cls = tget(class_idx)
        sup = tget(super_idx) if super_idx != 0xffffffff else 'Ljava/lang/Object;'
        natives = []
        if class_data_off:
            p = class_data_off
            sf, p = _uleb(dex, p); inf, p = _uleb(dex, p)
            dm, p = _uleb(dex, p); vm, p = _uleb(dex, p)
            for _ in range(sf + inf):
                _, p = _uleb(dex, p); _, p = _uleb(dex, p)
            # method_idx_diff 按表重启：direct/virtual 两列表各自首项为绝对索引
            # （dex 格式事实——跨表累积会把 virtual 表索引全部带偏）
            for n_list in (dm, vm):
                prev = 0
                for _ in range(n_list):
                    diff, p = _uleb(dex, p); acc, p = _uleb(dex, p); _, p = _uleb(dex, p)
                    prev += diff
                    if acc & 0x100:  # ACC_NATIVE
                        _c, proto, name_i = struct.unpack_from('<HHI', dex, method_ids_off + prev * 8)
                        natives.append((sget(name_i), sig_of(proto), acc & ~0x100))
        if natives:
            out[cls] = {'super': sup, 'natives': natives}
    return out


def scan_interfaces(dex):
    """DEX bytes -> {ACC_INTERFACE class descriptor set}.

    E5 判例（真机 2026-12-30，第二十三轮）：kotlin.Lazy 不在 trace2smali
    静态表 → 合成体 invoke-virtual 误派接口 → Compose 渲染链静默 catch =
    白屏 + 转屏 onStop 链 IncompatibleClassChangeError FATAL（同根因两形
    态）。接口判别的权威来源是 dex 本身（class_def access_flags & 0x200），
    hollowfill 对全部发货 dex 普查一次写清单文件喂 trace2smali
    --interfaces（trace2smali 每类一个子进程，重复扫全部 dex 不可承受）。
    sget/tget 两跳与 parse_dex_classes 同构（改则同改）。"""
    if dex[:4] != b'dex\n':
        raise ValueError('not a dex')
    string_ids_off = struct.unpack_from('<I', dex, 0x3c)[0]
    type_ids_off = struct.unpack_from('<I', dex, 0x44)[0]
    class_defs_size, class_defs_off = struct.unpack_from('<II', dex, 0x60)

    def sget(i):
        p = struct.unpack_from('<I', dex, string_ids_off + i * 4)[0]
        while dex[p] & 0x80:
            p += 1
        p += 1
        return dex[p:dex.index(b'\x00', p)].decode('utf-8', 'replace')

    def tget(i):
        return sget(struct.unpack_from('<I', dex, type_ids_off + i * 4)[0])

    out = set()
    for ci in range(class_defs_size):
        class_idx, acc = struct.unpack_from('<II', dex, class_defs_off + ci * 32)
        if acc & 0x200:  # ACC_INTERFACE
            out.add(tget(class_idx))
    return out


# ---------------------------------------------------------------- locate

def _loads(so):
    if so[:4] != b'\x7fELF' or so[4] != 2:
        raise ValueError('not an ELF64')
    phoff = struct.unpack_from('<Q', so, 0x20)[0]
    pnum = struct.unpack_from('<H', so, 0x38)[0]
    out = []
    for i in range(pnum):
        t, fl, o, v, _, fs, _, _ = struct.unpack_from('<IIQQQQQQ', so, phoff + i * 56)
        if t == 1:
            out.append((o, v, fs, fl))
    return out


def locate_table(so, wanted):
    """JNINativeMethod-like table scan. wanted: iterable of (name, sig)
    （重载感知——E5 判例：同名两签名各占一条表行）。
    Returns ({(name,sig): fn_va}, [unlocated names]).

    Zero hardcoded layout: a candidate is a file offset X holding the name
    string's VA; it validates iff within the next 0x40 bytes there is (i) a
    pointer to a string that parses as THIS method's descriptor and (ii) a
    pointer into an executable PT_LOAD. On record: plain (name,sig,fn) triple
    (+8/+0x10) and the (ptr,aux,tag) row form (+0x18/+0x30)."""
    loads = _loads(so)

    def off2va(off):
        for o, v, s, _ in loads:
            if o <= off < o + s:
                return v + (off - o)
        return None

    def va2off(va):
        for o, v, s, _ in loads:
            if v <= va < v + s:
                return o + (va - v)
        return None

    def cstr(va):
        off = va2off(va)
        if off is None or off >= len(so):
            return None
        end = so.find(b'\x00', off)
        if end < 0 or end - off > 200:
            return None
        try:
            return so[off:end].decode()
        except UnicodeDecodeError:
            return None

    execs = [(v, v + s) for o, v, s, f in loads if f & 1]

    def plaus_fn(va):
        # ARM64 函数指针机械判据：落在可执行 PT_LOAD、4B 对齐、越过文件头区
        # （段标志挡不住行结构里的 tag 小常量——本样本首段 R+X 覆盖表区，
        #   0x403 之类的行标签靠对齐+下限两条件排除）
        return (va >= 0x1000 and va & 3 == 0
                and any(a <= va < b for a, b in execs))

    def str_va(text):
        i = so.find(text.encode() + b'\x00')
        return off2va(i) if i >= 0 else None

    located, unlocated = {}, []
    # wanted 迭代产出 (name, sig) 对——E5 判例：类内同名重载两签名都必须
    # 定位（旧 name 键输入每名只持一签名，第二个重载静默漏定位）
    for name, sig in wanted:
        nva = str_va(name)
        if nva is None:
            unlocated.append(name)
            continue
        pat = struct.pack('<Q', nva)
        fn = None
        i = so.find(pat)
        while i >= 0 and fn is None:
            # 窗口内找 (sig 指针, exec 指针) 对——descriptor 形态校验兜底
            for d1 in range(8, 0x41, 8):
                cand = struct.unpack_from('<Q', so, i + d1)[0] if i + d1 + 8 <= len(so) else 0
                if cstr(cand) != sig:
                    continue
                for d2 in range(d1 + 8, 0x49, 8):
                    f = struct.unpack_from('<Q', so, i + d2)[0] if i + d2 + 8 <= len(so) else 0
                    if plaus_fn(f):
                        fn = f
                        break
                if fn is not None:
                    break
            i = so.find(pat, i + 1)
        if fn is None:
            unlocated.append(name)
        else:
            located[(name, sig)] = fn
    return located, unlocated


# ---------------------------------------------------------------- subprocess

def _run(cmd, what, timeout=1800):
    # errors='replace' — Windows 中文环境 java 子进程输出 GBK，裸 utf-8 decode
    # 炸 reader 线程（E1 Chrysalis 靶场判例 2026-12-29 第四处漏网：repair_all
    # 三处已修，本处同族）
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace',
                       timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError('%s failed (rc=%d): %s' % (what, r.returncode,
                                                      (r.stderr or r.stdout)[-400:]))
    return r


def _dexlib_dir():
    d = os.environ.get('EXUVIA_DEXLIB', '/workspace/tools/dexlib')
    jars = sorted(glob.glob(os.path.join(d, '*.jar')))
    if not any('baksmali' in j for j in jars) or not any('smali' in j for j in jars):
        raise FileNotFoundError(
            'baksmali/smali jars not found under %s (EXUVIA_DEXLIB)' % d)
    # pathsep not ':' — Windows java classpath 分隔符是 ';'（E1 判例同族第五处：
    # repair_all classpath 已修，本处漏网）
    return d, os.pathsep.join(jars)


# ---------------------------------------------------------------- splice

_METHOD_HEAD = re.compile(r'^\.method\s+.*?\s*(<?[\w$-]+>?)(\([^)]*\)\S+)\s*$')


def _blocks(lines):
    """split a smali file into (pre, [(head_line, block_lines)], post)."""
    pre, methods, post = [], [], []
    i = 0
    while i < len(lines) and not lines[i].startswith('.method'):
        pre.append(lines[i]); i += 1
    while i < len(lines):
        if lines[i].startswith('.method'):
            blk = [lines[i]]; i += 1
            while i < len(lines) and lines[i].strip() != '.end method':
                blk.append(lines[i]); i += 1
            blk.append(lines[i]); i += 1
            methods.append(blk)
        else:
            post.append(lines[i]); i += 1
    return pre, methods, post


def splice(class_smali, synth_inc):
    """Replace native stubs in class_smali with synthesized bodies.
    Match on (name, descriptor) — overload-safe. Synthesized methods with no
    stub counterpart are appended. Returns (text, replaced, added)."""
    with open(synth_inc) as f:
        synth = f.read()
    syn_blocks = [b.strip('\n') for b in synth.split('\n\n') if b.strip().startswith('.method')]
    by_key = {}
    for b in syn_blocks:
        m = _METHOD_HEAD.match(b.splitlines()[0])
        if not m:
            raise ValueError('synthesized block head unparsable: %r' % b.splitlines()[0])
        by_key[(m.group(1), m.group(2))] = b

    with open(class_smali) as f:
        lines = f.read().splitlines()
    pre, methods, post = _blocks(lines)
    replaced, added, used = 0, 0, set()
    out = list(pre)
    for blk in methods:
        m = _METHOD_HEAD.match(blk[0])
        key = (m.group(1), m.group(2)) if m else None
        if key in by_key:
            out.extend(by_key[key].splitlines())
            used.add(key)
            replaced += 1
        else:
            out.extend(blk)
    for key, b in by_key.items():
        if key not in used:
            out.append('')
            out.extend(b.splitlines())
            added += 1
    out.extend(post)
    return '\n'.join(out) + '\n', replaced, added


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('hollow', help='dex carrying native hollow stubs')
    ap.add_argument('--so', required=True, help='shell .so (arm64) holding the translated bodies')
    ap.add_argument('--out', required=True, help='filled dex output path')
    ap.add_argument('--seed-dex', action='append', default=[], metavar='DEX',
                    help='any dump for jnitrace --seed-dex (clinit statics)')
    ap.add_argument('--workdir', help='scratch dir (default: <out>.hf)')
    ap.add_argument('--no-arms', action='store_true', help='skip null-guard arm enumeration')
    ap.add_argument('--trigger', metavar='CLS[,CLS...]',
                    help='trigger class descriptors (L...; comma-separated). '
                         'Given, the fill set narrows to these classes\' full '
                         'native sets (lifecycle-hit classes = packer-translated '
                         'by evidence; their whole class was translated); natives '
                         'of other classes are the app\'s own legal JNI (their '
                         'implementing .so still ships) — kept, never reported '
                         'as remaining. Absent, historical behavior: every '
                         'native method of the dex.')
    args = ap.parse_args()

    report = {'filled': None, 'classes': {}, 'located': {}, 'unlocated': [],
              'notes': []}
    try:
        import unicorn  # noqa: F401 — jnitrace 的前置依赖，早报错
    except ImportError:
        print(json.dumps({'error': 'unavailable',
                          'detail': 'unicorn not installed (user-side dependency: pip install unicorn)'}))
        sys.exit(2)
    try:
        _, cp = _dexlib_dir()
    except FileNotFoundError as e:
        print(json.dumps({'error': 'unavailable', 'detail': str(e)}))
        sys.exit(2)

    dex = open(args.hollow, 'rb').read()
    so = open(args.so, 'rb').read()
    classes = parse_dex_classes(dex)
    if args.trigger:
        # E2 Chrysalis 判例：触发类级扩展。fill set = 触发类的全部 native；
        # 其余类的 native = App 合法 JNI（实现库随包发货），保留不报残留
        wanted_classes = {c.strip() for c in args.trigger.split(',') if c.strip()}
        dropped = [c for c in classes if c not in wanted_classes]
        classes = {c: i for c, i in classes.items() if c in wanted_classes}
        if dropped:
            report['notes'].append(
                'legal-JNI kept (not trigger classes): %s' % ', '.join(dropped))
    if not classes:
        print(json.dumps({'error': 'no-hollow',
                          'detail': 'no native methods found — nothing to fill'}))
        sys.exit(3)

    work = args.workdir or args.out + '.hf'
    os.makedirs(work, exist_ok=True)
    smali_root = os.path.join(work, 'smali')
    traces = os.path.join(work, 'traces')
    os.makedirs(traces, exist_ok=True)

    # 0. interface census（E5 判例 2026-12-30，第二十三轮）：全部发货 dex
    # 普查 ACC_INTERFACE → 清单喂 trace2smali --interfaces（invoke-interface
    # 判别的权威数据源；kotlin.Lazy 静态表缺席教训）。本 dex + 全部
    # seed-dex（pipeline 传 ship_all——原生 extra-dex 里的 kotlin.Lazy
    # 正在此列）。坏 seed 只跳过并记 note（普查是辅助数据源，不阻塞填体）。
    iface_file = os.path.join(work, 'interfaces.txt')
    iface_set = set()
    for p in [args.hollow] + args.seed_dex:
        try:
            iface_set |= scan_interfaces(open(p, 'rb').read())
        except (OSError, ValueError) as e:
            report['notes'].append('iface census skip %s: %s' % (p, e))
    with open(iface_file, 'w') as f:
        f.write('\n'.join(sorted(iface_set)))
    report['interfaces'] = len(iface_set)

    # 1. locate：全类 native 集合一次静态表扫（供探针燃料 + 无碰撞回退）
    wanted = {}
    per_class = {}      # cls -> [(name, sig), ...]
    name_classes = {}   # name -> set(cls) —— 跨类同名即标签碰撞风险
    for cls, info in classes.items():
        per_class[cls] = list(info['natives'])
        for n, s, _fl in per_class[cls]:
            name_classes.setdefault(n, set()).add(cls)
            wanted.setdefault((n, s), s)
    located, unlocated = locate_table(so, wanted)
    report['unlocated'] = unlocated
    report['located'] = {'%s%s' % k: hex(v) for k, v in located.items()}
    if not located:
        print(json.dumps({'error': 'locate-failed',
                          'detail': 'no JNINativeMethod-like table entries matched',
                          'unlocated': unlocated}))
        sys.exit(3)

    # 1.5 E5 判例：RegisterNatives 地面真值（--init 探针一次）。静态表扫描
    # 无类概念——跨类同名同签名条目（MainActivity.onDestroy 与
    # Accessibility.onDestroy）无法归属；旧流程 name 键 first-wins 导致
    # 第二类嫁接第一类的 trace 体（iget A->f on B receiver = VerifyError，
    # 或静默错体）。FindClass+[RegisterNatives] 序列是注册期类归因铁证。
    first_cls = next(iter(classes))
    ground = {}   # (cls_desc, name, sig) -> fn
    probe_dir = os.path.join(work, 'probe')
    try:
        _run([sys.executable, os.path.join(_HERE, 'jnitrace.py'), args.so,
              '--fn', hex(min(located.values())), '--label', 'probe',
              '--this', first_cls, '--init', '--out', probe_dir], 'jnitrace(probe)')
        ptxt = open(os.path.join(probe_dir, 'trace_probe.txt'),
                    encoding='utf-8', errors='replace').read()
        cur = None
        for line in ptxt.splitlines():
            mf = re.match(r'^FindClass\([^)]*\) "([^"]+)"', line)
            if mf:
                cur = 'L' + mf.group(1).replace('.', '/') + ';'
                continue
            mr = re.search(r'\[RegisterNatives\] (\S+) (\([^)]*\)\S+) -> (0x[0-9a-f]+)',
                           line)
            if mr and cur:
                ground[(cur, mr.group(1), mr.group(2))] = int(mr.group(3), 16)
        report['notes'].append(
            'RegisterNatives ground truth: %d entries%s'
            % (len(ground), '' if ground else ' (empty — name-keyed fallback)'))
    except Exception as e:
        report['notes'].append('probe failed (%s) — name-keyed fallback' % e)

    # 2. trace：逐 (类, 方法) 归属 fn + 唯一标签（类名.方法名）——分批
    # jnitrace（单次调用的实参上限与超时边界：E5 真实 App 4 dex 873 native，
    # 单调用既超 Windows 命令行长度又超 _run 的 1800s 超时；每批独立超时
    # 预算），每类一个 trace 子目录（trace2smali 按目录全读，平铺目录会把
    # 别类的体合成进本类）
    def san(c):
        return re.sub(r'[^\w]+', '_', c)

    trace_jobs = []   # (cls, name, sig, fn)
    misses = []
    dead_stubs = []   # (cls, name, sig, flags) —— 壳未注册的死桩
    for cls in classes:
        for n, s, fl in per_class[cls]:
            fn = ground.get((cls, n, s))
            if fn is None and len(name_classes.get(n, ())) == 1 and (n, s) in located:
                fn = located[(n, s)]   # 唯一类持有该名——静态表单命中即归属
            if fn is None:
                if ground:
                    # E5 判例：ground 探针在手（注册表非空）而本方法无注册
                    # 记录 = 壳从未注册这个桩（R8 内联残留——真逻辑在
                    # access$ 桥；或同名方法只在别类注册）。死桩在真机上
                    # 同样抛 UnsatisfiedLinkError（若有调用方），零体是最
                    # 安全处置（验证通过、调用即默认返回）。
                    dead_stubs.append((cls, n, s, fl))
                else:
                    misses.append('%s->%s%s' % (cls, n, s))
            else:
                trace_jobs.append((cls, n, s, fn))
    if dead_stubs:
        report['notes'].append('unregistered dead stubs (zero-body): %s'
                               % ', '.join('%s->%s%s' % d[:3] for d in dead_stubs))
    if misses:
        report['notes'].append('unattributed (no trace): %s' % ', '.join(misses))
    if not trace_jobs and not dead_stubs:
        print(json.dumps({'error': 'locate-failed',
                          'detail': 'no (class, name, sig) could be attributed a fn',
                          'unlocated': unlocated, 'misses': misses}))
        sys.exit(3)
    job_label = {}
    for cls, n, s, fn in sorted(trace_jobs, key=lambda t: t[3]):
        # 标签唯一化到 (类, 名, 签名)——E5 判例：类内同名重载（invoke 主
        # 方法 + bridge）共享标签 = trace 文件互相覆盖，第二个重载的体
        # 被第一个的体冒名。sigkey 与 trace2smali._sigkey 同构（绑定点
        # 见该函数注释）。
        job_label[(cls, n, s)] = '%s.%s.%s' % (san(cls), n, _sigkey(s))
    ordered = sorted(trace_jobs, key=lambda t: t[3])
    for i in range(0, len(ordered), TRACE_CHUNK):
        batch = ordered[i:i + TRACE_CHUNK]
        fns, labels = [], []
        for cls, n, s, fn in batch:
            lab = job_label[(cls, n, s)]
            fns += ['--fn', hex(fn)]
            labels += ['--label', lab]
        cmd = [sys.executable, os.path.join(_HERE, 'jnitrace.py'), args.so] + fns + labels + \
            ['--init', '--out', traces]
        if not args.no_arms:
            cmd.append('--arms')
        for sd in args.seed_dex:
            cmd += ['--seed-dex', sd]
        # --this 取第一个 hollow 类（jnitrace 单 --this 契约）
        cmd += ['--this', first_cls]
        _run(cmd, 'jnitrace(batch %d, %d fns)' % (i // TRACE_CHUNK, len(batch)),
             timeout=TRACE_TIMEOUT)
    # 全批次完成后统一归位：平铺 trace_{label}.txt(.nullN) → 每类子目录
    # trace_{name}__{sigkey}.txt（分批间顺序无涉——标签全任务唯一；文件名
    # 带签名键 = 类内同名重载不互相覆盖）
    for cls in classes:
        os.makedirs(os.path.join(traces, san(cls)), exist_ok=True)
    for cls, n, s, fn in trace_jobs:
        lab = job_label[(cls, n, s)]
        dst_dir = os.path.join(traces, san(cls))
        for fnfile in sorted(os.listdir(traces)):
            if fnfile.startswith('trace_%s' % lab) and os.path.isfile(
                    os.path.join(traces, fnfile)):
                tail = fnfile[len('trace_%s' % lab):]   # '' 或 '.nullN'
                os.replace(os.path.join(traces, fnfile),
                           os.path.join(dst_dir, 'trace_%s__%s%s' % (n, _sigkey(s), tail)))

    # 3. synth：逐 hollow 类 trace2smali（各读各的子目录）
    dead_by_class = {}
    for cls, n, s, fl in dead_stubs:
        dead_by_class.setdefault(cls, []).append((n, s, fl))
    per_class_inc = {}
    for cls, info in classes.items():
        inc = os.path.join(work, 'synth_%s.inc' % san(cls))
        cmd = [sys.executable, os.path.join(_HERE, 'trace2smali.py'),
               os.path.join(traces, san(cls)),
               '--class', cls, '--super', info['super'],
               '--sigs-dex', args.hollow, '--interfaces', iface_file,
               '--out', inc]
        r = _run(cmd, 'trace2smali')
        per_class_inc[cls] = inc
        # E5：该类死桩零体追加进 inc（splice 按 name+sig 替换 native 桩）
        for n, s, fl in dead_by_class.get(cls, []):
            with open(inc, 'a') as f:
                f.write('\n\n' + _dead_stub_block(n, s, fl) + '\n')
        for line in (r.stderr or '').splitlines():
            if line.startswith('[note]'):
                report['notes'].append('%s %s' % (cls, line))

    # 4. assemble：baksmali → splice → smali
    # E6 判例（跨 repair 污染，真机实证 2026-12-30）：pipeline 的 workdir
    # （tools/hollowfill-work，embed.rs 工具链 hash 目录）同版本幂等——
    # E5-23/E2-mini/E6 三次 repair 共享同一 Temp 空间；smali_root 若含前次
    # 残留（makedirs exist_ok 不清空），smali a 会把全目录编进产物——E6 的
    # filled_0.dex 曾混入前次 2292 个类，含一个重复 MainActivity 定义，
    # ART 按 dex 序先解析污染版（tosks 混淆父类），顶替真类 → 探针静默无
    # 输出而 UI 照常（假类同为 ScreenshotDetector 旧修复版）。assemble 的
    # 输入必须严格 = 本次 baksmali+splice 产物：baksmali 前先清空 smali_root。
    if os.path.exists(smali_root):
        shutil.rmtree(smali_root)
    os.makedirs(smali_root)
    _run(['java', '-cp', cp, 'org.jf.baksmali.Main', 'd', args.hollow,
          '-o', smali_root], 'baksmali')
    total_rep = total_add = 0
    for cls, inc in per_class_inc.items():
        rel = cls[1:-1] + '.smali'
        target = os.path.join(smali_root, rel)
        if not os.path.exists(target):
            print(json.dumps({'error': 'assemble-failed',
                              'detail': 'baksmali output misses %s' % rel}))
            sys.exit(4)
        text, rep, add = splice(target, inc)
        with open(target, 'w') as f:
            f.write(text)
        total_rep += rep; total_add += add
    r_asm = _run(['java', '-cp', cp, 'org.jf.smali.Main', 'a', smali_root,
                  '-o', args.out], 'smali')
    # smali 2.5.2 判例（E5 真机战役 2026-12-29）：解析错误全走 stderr 且
    # 退出码 0、零产物——silent no-output。_run 的 rc 检查拦不住，下游
    # open() 撞 FileNotFoundError 才暴露（错误形态失真）。产物存在性是唯一
    # 可信成功判据；缺席 = 诚实结构化错误（4）带 stderr 尾巴。
    if not os.path.exists(args.out):
        print(json.dumps({'error': 'assemble-failed',
                          'detail': 'smali exited 0 without writing output '
                                     '(parse errors on stderr): %s'
                                     % ((r_asm.stderr or '')[-300:])}))
        sys.exit(4)

    # 完整性回读：填后产物里 hollow 类不应再有 native 残留（同触发口径：
    # 只查本次负责的类——非触发类的 native 是合法 JNI，不在本步责任面）
    remaining = parse_dex_classes(open(args.out, 'rb').read())
    if args.trigger:
        wanted_classes = {c.strip() for c in args.trigger.split(',') if c.strip()}
        remaining = {c: i for c, i in remaining.items() if c in wanted_classes}
    if remaining:
        report['remaining_hollow'] = {c: sorted(i['natives']) for c, i in remaining.items()}

    for cls in classes:
        report['classes'][cls] = len(classes[cls]['natives'])
    report['filled'] = args.out
    report['spliced'] = {'replaced': total_rep, 'added': total_add}
    print(json.dumps(report, ensure_ascii=False))


if __name__ == '__main__':
    main()
