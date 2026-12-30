#!/usr/bin/env python3
"""Exuvia Track B: JNI-trace -> smali body synthesizer (de-native-ization).

jnitrace.py turns a native-ized method back into its behavioral skeleton (a
JNI call sequence with owners, signatures and argument values). This module
compiles that sequence into a straight-line Dalvik body in smali text form:

  AllocObject + <init>              -> new-instance + invoke-direct
  CallNonvirtual* on this           -> invoke-super {p0, params}
  CallObject/Int/Boolean/...Method* -> invoke-virtual + move-result
  CallStatic*                       -> invoke-static + move-result
  GetStatic*/SetStatic*Field        -> sget/sput
  Get*/Set*Field                    -> iget/iput
  NewStringUTF                      -> const-string
  numeric jvalues                   -> const/const4

Scope & honesty boundaries (format facts, not aspirations):
  - STRAIGHT-LINE bodies only: one emulation run walks one path; branches the
    trace never took are absent. Lifecycle/UI-boot methods are overwhelmingly
    straight-line — the class of methods this exists for.
  - Runtime-built strings the emulator could not materialize (encrypted config
    needing device state) surface as const-string "" — flagged in the report.
  - Return type V assumed unless the trace proves otherwise; wide returns
    rejected with a note.
  - A trace whose only substantive op is "ThrowNew NullPointerException" is a
    Kotlin Intrinsics null-check artifact of the emulator's null arguments —
    the synthesizer emits the contract body (super-call) instead.

Usage:
  python3 trace2smali.py traces_dir/ --class Ldetect/screenshot/MainActivity; \
      --super Lyg; --out synthesized.smali.inc
  python3 trace2smali.py traces_dir/ --class Lx; --super Ly; \
      --sigs-dex hollow.dex --out synthesized.smali.inc   # sigs from stubs
Output: one '.method' block per traced method, splice-ready over baksmali
hollow stubs (same name+signature).
"""

import argparse
import os
import re
import struct
import sys

WIDE = ('J', 'D')

# invoke-virtual on an interface method fails ART verification — JNI traces
# don't distinguish (CallBooleanMethodA works for both). JNI-level format fact:
# dispatch kind must come from the owner's flags. E5 判例（真机 2026-12-30，
# 战役第二十三轮）：kotlin.Lazy 不在本表 → invoke-virtual 误派 → Compose 渲
# 染链静默 catch = 白屏、转屏 onStop 生命周期链无 catch = 真机
# IncompatibleClassChangeError FATAL——同一根因两形态。根治 = hollowfill 对
# 全部发货 dex 普查 ACC_INTERFACE，经 --interfaces 清单运行时并入本表；本表
# 退守框架接口兜底（框架类不在 App dex，普查不可达）。
KNOWN_INTERFACES = {
    'Landroid/content/SharedPreferences;', 'Landroid/content/SharedPreferences$Editor;',
    'Ljava/lang/Runnable;', 'Ljava/lang/Iterable;', 'Ljava/lang/Comparable;',
    'Ljava/lang/CharSequence;', 'Ljava/util/List;', 'Ljava/util/Map;',
    'Ljava/util/Set;', 'Ljava/util/Collection;', 'Ljava/util/Iterator;',
    'Ljava/util/Map$Entry;', 'Ljava/util/concurrent/Executor;',
    # E5 判例（真机 IncompatibleClassChangeError）：Compose 运行时接口族——
    # 接口 receiver 的 invoke-virtual 即拒（须 invoke-interface）。零样本
    # 边界已被 --interfaces 全 dex 普查根治（见模块头），此表 = 框架接口
    # 兜底（SharedPreferences 等定义在 framework，不在 App dex）。
    'Landroidx/compose/runtime/MutableState;', 'Landroidx/compose/runtime/State;',
    'Landroidx/compose/runtime/Composer;', 'Landroidx/compose/runtime/Composer$',
    'Lkotlin/jvm/functions/Function0;', 'Lkotlin/jvm/functions/Function1;',
    'Lkotlin/jvm/functions/Function2;', 'Lkotlin/jvm/functions/Function3;',
    'Lkotlinx/coroutines/Job;',
}

# Name(0xADDR) [mid-text] -> 0xRET [desc]   (mid-text may be empty; the arrow
# split is greedy-safe because ret is a fixed-shape hex/0 group)
LINE_RE = re.compile(r'^(\w+)\((0x[0-9a-f]+)\)\s+(.*)\s*->\s+(0x[0-9a-f]+|0)(?:\s+(.*))?$')
ARGS_RE = re.compile(r'args=\[(.*?)\]')
REF_RE = re.compile(r'(mid|fid|smid|sfid):class:(.*?)->(.*)$')


def parse_sig(sig):
    """'(IILmw;)V' -> (['I','I','Lmw;'], 'V')"""
    inner = sig[sig.index('(') + 1:sig.index(')')]
    ret = sig[sig.index(')') + 1:]
    out, i = [], 0
    while i < len(inner):
        c = inner[i]
        if c == 'L':
            j = inner.index(';', i); out.append(inner[i:j + 1]); i = j + 1
        elif c == '[':
            j = i
            while inner[j] == '[':
                j += 1
            if inner[j] == 'L':
                j = inner.index(';', j)
            out.append(inner[i:j + 1]); i = j + 1
        else:
            out.append(c); i += 1
    return out, ret


def parse_ref(tokdesc):
    """'class:sn->D()V' / 'class:sn->TZ' -> ('Lsn;', 'D', '()V') / ('Lsn;', 'T', 'Z').
    Field form: name and single-letter type are concatenated after '->'."""
    m = REF_RE.match(tokdesc)
    if not m:
        return None
    _kind, owner, rest = m.groups()
    owner = owner if owner.startswith('L') else 'L' + owner + ';'
    if '(' in rest:  # method
        name = rest[:rest.index('(')]
        sig = rest[rest.index('('):]
        return owner, name, sig
    # 字段形式：名称+类型在 '->' 后直接拼接（无分隔符）。切分以双约束唯一
    # 化（E5 判例：纯正则偏好两边各翻一次车——惰性名在 `L$0Ljava/lang/
    # Object;` 截成空名；贪婪名在 `$VALUES[Ldetect/…;` 把 '[' 吃进名里）：
    # 名 = 合法 Java 标识符 ∧ 尾 = 完整单类型（[\[]* 前缀 + L…; / 单字母
    # 原始类型）。长名优先（= 最短类型后缀）。
    for k in range(len(rest) - 1, 0, -1):
        nm, ty = rest[:k], rest[k:]
        if (re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', nm)
                and re.fullmatch(r'(?:\[+)?(?:L[^;]*;|[ZBCSIJFD])', ty)):
            return owner, nm, ty
    return None


class RegFile:
    def __init__(self):
        self.next = 0
        self.map = {}       # key -> vN (int)
        self.reg_ty = {}

    def alloc(self, key, ty=None):
        if key in self.map:
            return self.map[key]
        r = self.next
        self.next += 1
        self.map[key] = r
        if ty:
            self.reg_ty[r] = ty
        return r

    def alloc_wide(self, key, ty=None):
        """E5 wide 支持：J/D 值占连续寄存器对 (r, r+1)（dalvik 宽值两槽，
        奇偶起点皆合法）。key 命中时直接复用既有对。"""
        if key in self.map:
            return self.map[key]
        r = self.next
        self.next += 2
        self.map[key] = r
        if ty:
            self.reg_ty[r] = ty
        return r

    def get(self, key):
        return self.map.get(key)


def split_args(s):
    if not s or not s.strip():
        return []
    out, cur = [], ''
    for ch in s:
        if ch == ',':
            out.append(cur.strip()); cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _ppairs(params):
    """形参表 -> [(pN, ty), ...]，槽位感知（wide 形参占两槽）。"""
    out = []
    slot = 1
    for ty in params:
        out.append((f'p{slot}', ty))
        slot += 2 if ty in WIDE else 1
    return out


def synth(trace_path, mname, msig, super_cls, cls=None, static=False):
    lines = [l.rstrip('\n') for l in open(trace_path)]
    ops = []
    for l in lines:
        m = LINE_RE.match(l)
        if m:
            ops.append(m)
    # E2 Chrysalis 判例：jnitrace 头部直供 this token（干净翻译形态无
    # NewLocalRef(this) 行——this 识别三源之首选；老 trace 无头行 = None，
    # 行为不变）
    this_hint = None
    hm = re.search(r'^this = (0x[0-9a-f]+)\s*$', '\n'.join(lines), re.M)
    if hm:
        this_hint = hm.group(1)

    substantive = [m for m in ops if m.group(1) not in
                   ('NewLocalRef', 'NewGlobalRef', 'DeleteLocalRef', 'DeleteGlobalRef',
                    'ExceptionCheck', 'FindClass', 'GetMethodID', 'GetFieldID',
                    'GetStaticMethodID', 'GetStaticFieldID', 'IsInstanceOf')]
    if (any('ThrowNew' in m.group(1) for m in substantive) and
            not any(m.group(1).startswith('Call') for m in substantive)):
        return {'contract_only': True, 'notes': ['kotlin null-check artifact -> contract body']}

    params, ret_ty = parse_sig(msig)
    # Dalvik 35c (invoke list) and 22c (iget/iput) forms carry registers in
    # 4-bit nibbles — v0-v15 only. Reserve a low scratch band v0..v{SCRATCH-1};
    # every invoke/iget/iput copies operands there via move*/from16, leaving
    # token registers free to grow past v15. invoke*/range kicks in at arity>5.
    # E5：wide iget/iput 的 scratch 布局用到 v2（值对 v0-v1 + 对象 v2），
    # 基线从 2 抬到 3（多留 scratch 无害，只多耗一个寄存器）
    max_arity = 3
    for m0 in ops:
        nm0 = m0.group(1)
        if nm0.startswith('Call'):
            am0 = ARGS_RE.search(m0.group(3))
            na0 = len(split_args(am0.group(1))) if am0 else 0
            if nm0.startswith('CallStatic'):
                ar0 = na0
            elif nm0.startswith('CallNonvirtual'):
                # E2 Chrysalis 判例：mid= 行是 ctor/direct 调用（obj+args
                # 个 scratch），不再是被合成方法自己的 super（params+1）——
                # 按 params+1 估会低估 cr ctor 的 6 寄存器需求，scratch band
                # 与常量/token 槽重叠 → 对象搬进 v4 后 'c0:I' 常量又分配 v4
                # → "copy1 v2<-v4 type=Precise Reference"（int 读对象寄存器）
                if 'mid=' in m0.group(3):
                    ar0 = na0 + 1
                else:
                    ar0 = len(params) + 1
            else:
                ar0 = na0 + 1
            max_arity = max(max_arity, ar0)
    SCRATCH = max_arity
    rf = RegFile()
    rf.next = SCRATCH
    body = []
    notes = []
    this_addr = this_hint
    if this_addr:
        rf.alloc('a' + this_addr)  # reserve identity (mapped to p0 via reg_label)
    alloc_ty = {}    # ret-addr -> class type (AllocObject awaiting <init>)
    cls_tokens = {}  # ret-addr -> class desc（FindClass 产物 = 类字面量，E5）
    ns_ctr = [0]         # null-static-read counter (fresh register keys)
    nullstatic = [None]  # (vreg, field type) of the last null static read
    ret_reg_holder = [None]  # E5：new-array 生产的返回寄存器（数组返回链）
    # E5 判例（真机 NPE at Composer.sourceInformation）：Compose 的
    # Composer/受框架注入的实参在假世界里是 null（模拟器不可能生产
    # 它），null 字面量被烧进合成体 = 真机 NPE。同类型形参透传表：null
    # 实参的类型命中本方法形参类型时绑到形参寄存器 pN（真机调用时框架
    # 注入真值）。槽位感知；静态方法参数窗从 p0 起，实例方法从 p1 起
    #（p0 = this）。同型多形参取首（Composer 型槽唯一，保守够用）。
    param_by_ty = {}
    _slot0 = 0 if static else 1
    _sl = _slot0
    for _pty in params:
        if _pty.startswith(('L', '[')) and _pty not in param_by_ty:
            param_by_ty[_pty] = f'p{_sl}'
        _sl += 2 if _pty in WIDE else 1

    def preg(k):
        return f'p{k}'

    def vreg_of(addr, ty=None):
        # E5 判例：wide 与非 wide 分键（aw 前缀）——trace 里 wide/窄返回的
        # retaddr 同为 '0'（假世界 jvalue 打 0），同键跨宽度复用会让单槽
        # 持有者（getBoolean 的 Z）先占 v17，alloc_wide 复用同一键返回单
        # 槽起点 v17 只占一槽，随后 new-instance v18 正常分配——wide 对
        # (17,18) 第二槽与对象寄存器冲突 = VerifyError。
        if ty in WIDE:
            return rf.alloc_wide('aw' + addr, ty)
        if rf.get('a' + addr) is None and addr in cls_tokens:
            # E5 判例：FindClass token（Kotlin 类引用）的消费——const-class
            # 产出（.class.java 字面量，真机语义保真；22c 寄存器域 8 位
            # 内安全）
            r = rf.next
            body.append(f'    const-class v{r}, {cls_tokens[addr]}')
            rf.alloc('a' + addr, 'Ljava/lang/Class;')
            return r
        return rf.alloc('a' + addr, ty)

    def reg_label(addr, ty=None):
        # E5：静态方法无 p0 接收者（帧内 p0 即首个参数）——this 令牌只对
        # 实例方法映射 p0，静态下落普通 v 寄存器（其本质是 jclass 令牌）
        if not static and this_addr and addr == this_addr:
            return 'p0'
        return f'v{vreg_of(addr, ty)}'

    def emit_value(tok, ty, argaddr=None, pos=None):
        """tok: an args[] element — number / null / token-desc. Returns reg label."""
        if tok in ('null', '0', '0x0'):
            # A static object field the tracer never saw written reads back
            # null in the trace; downstream uses of that value ALSO print as
            # null. Rebind them to the field's sget register — but only when
            # the parameter type matches the field type exactly (obfuscated
            # dexes pass the field itself). The type gate is what tells this
            # zero from a genuine null literal, and it keeps the verifier
            # safe by construction (a bound register always satisfies the
            # parameter type).
            if nullstatic[0] and ty.startswith(('L', '[')) and nullstatic[0][1] == ty:
                return f'v{nullstatic[0][0]}'
            # E5 判例：null 实参类型命中本方法形参类型 → 形参透传
            #（Composer/框架注入实参——假世界 null 是模拟器局限，真机
            # 调用时形参带着真值；透传是唯一语义保真路径）。
            # E5 判例（真机 VerifyError at 桥）：'0' 同在 null 元组——int
            # 字面量 0 被对象透传劫持（Object 形参 p2 搬进 int 槽）——
            # 透传仅对象类型。
            if not ty.startswith(('L', '[')):
                pass
            elif ty in param_by_ty:
                return param_by_ty[ty]
            elif pos is not None and 0 <= pos < len(params):
                psl = (0 if static else 1) + sum(
                    2 if t in WIDE else 1 for t in params[:pos])
                pty = params[pos]
                # E6 判例（真机 NPE at AgreementCompose, 2026-12-30）：调用点
                # 参数类型是 Object 宽化载体（Intrinsics.checkNotNullParameter
                # (Object,String) 对 onAgree 形参的判 null 序言）——ty=Object
                # ≠ pty=Function0，E5 的精确匹配两通道全落空 → null 字面量
                # 烧进合成体 → checkNotNullParameter(null,"onAgree") 启动即
                # 崩。位置严格对位 + ty 是 Object + 形参对象族 = 宽化透传
                # 放行（真值在真机形参里，透传永远比 null 字面量保真）。
                if pty == ty or pty == 'Ljava/lang/Object;' or \
                        (ty == 'Ljava/lang/Object;' and pty.startswith(('L', '['))):
                    return f'p{psl}'
            # E5 判例（真机 NPE at Arrays.asList）：数组形参的 null =
            # 字面量数组烧在翻译体里未被 JNI 生产（arrayOf("L") 类常量）。
            # null 喂消费方（Arrays.asList/varargs）即 NPE——合成同类型
            # 空数组（类型正确 + 空集合语义安全 + 数组类型就是真类型）。
            if ty.startswith('['):
                key = 'ez:' + ty
                r = rf.get(key)
                if r is None:
                    r = rf.alloc(key, ty)
                    body.append(f'    const/4 v0, 0x0')
                    body.append(f'    new-array v1, v0, {ty}')
                    body.append(f'    move-object/from16 v{r}, v1')
                return f'v{r}'
            if ty in WIDE:
                # E5：wide 零值 = 位模式全零（0L / 0.0）——寄存器对
                key = 'zero:w'
                r = rf.get(key)
                if r is None:
                    r = rf.alloc_wide(key)
                    body.append(f'    const-wide/16 v{r}, 0x0')
                return f'v{r}'
            key = 'zero:' + ('Z' if ty == 'Z' else 'o')
            r = rf.get(key)
            if r is None:
                r = rf.alloc(key)
                body.append(f"    {'const/4' if r <= 15 else 'const'} v{r}, 0x0")
            return f'v{r}'
        # hex/decimal literal — jvalue ints print as-is (e.g. '0x1'); they are
        # NOT addresses. Addresses in the fake world are >= 0x100000 (heap
        # 0x5000_0000_0000, sentinels 0x51E0_0000) and always trace-produced.
        mnum = re.fullmatch(r'-?(0x[0-9a-fA-F]+|\d+)', tok)
        # E5：wide ty 的字面量是位模式（jnitrace 对 J 打十进制全量、D 打
        # 位模式十六进制）——位即数据，无"地址 vs 字面量"之分，一律接受
        if mnum and (ty in WIDE or tok.lstrip('-').isdigit() or int(tok, 0) < 0x100000):
            v = int(tok, 0)
            if ty in WIDE:
                # E5 判例：负 wide jvalue 打成 64 位无符号补码位串
                # （Math.max(J,J) 的 -15 = 0xfffffffffffffff1）——直接
                # 十进制出稿溢出 long，smali 拒收。按位模式还原符号。
                if v > 0x7FFFFFFFFFFFFFFF:
                    v -= 1 << 64
                key = f'cw{v}:{ty}'
                r = rf.get(key)
                if r is None:
                    r = rf.alloc_wide(key, ty)
                    if -32768 <= v <= 32767:
                        body.append(f'    const-wide/16 v{r}, {v}')
                    elif -0x80000000 <= v <= 0x7FFFFFFF:
                        body.append(f'    const-wide/32 v{r}, {v}')
                    else:
                        body.append(f'    const-wide v{r}, {v}')
                return f'v{r}'
            if ty == 'Z':
                v &= 1
            key = f'c{v}:{ty if ty in "ZBCSIJ" else "I"}'
            r = rf.get(key)
            if r is None:
                r = rf.alloc(key, ty)
                lit = hex(v) if v >= 0 else '-0x%x' % -v
                if -8 <= v <= 7 and r <= 15:
                    body.append(f'    const/4 v{r}, {lit}')
                elif -32768 <= v <= 32767 and r <= 15:
                    body.append(f'    const/16 v{r}, {lit}')
                elif ty == 'Z' and -32768 <= v <= 32767:
                    # E5 判例（真机 [0x77] register v1 has type Reference…
                    # expected Boolean）：Z 字面量寄存器越过 v15 时裸 const
                    # 渲染把寄存器定为 Integer——Boolean.valueOf(Z) 的调用
                    # 槽拒收。落 scratch 带内搬 v16+：const/4 定 Boolean。
                    body.append(f'    const/4 v0, {lit}')
                    body.append(f'    move/from16 v{r}, v0')
                else:
                    body.append(f'    const v{r}, {lit}')
            return f'v{r}'
        # object token '0xADDR=desc' or bare '0xADDR' — key on the address
        maddr = re.match(r'(0x[0-9a-f]+)(?:=(.*))?$', tok)
        if maddr:
            addr = maddr.group(1)
            if addr == '0x0':
                key = 'zero:o'
                r = rf.get(key)
                if r is None:
                    r = rf.alloc(key)
                    body.append(f"    {'const/4' if r <= 15 else 'const'} v{r}, 0x0")
                return f'v{r}'
            if this_addr and addr == this_addr:
                return 'p0'
            r = rf.get('a' + addr)
            if r is not None:
                return f'v{r}'
            # fallthrough: token referenced but never produced in this trace —
            # emitting a bare register reference here synthesizes an UNDEFINED
            # register and ART rejects the class (VerifyError copy1 vN<-vM).
            # E5 判例：数组类型（NewObjectArray token 跨 trace 边界不可见）
            # 兜底 = 同类型空数组（null 会 NPE 在 Arrays.asList/varargs；
            # 空集合语义安全 + 类型正确）。
            if ty.startswith('['):
                key = 'ez:' + ty
                r2 = rf.get(key)
                if r2 is None:
                    r2 = rf.alloc(key, ty)
                    body.append(f'    const/4 v0, 0x0')
                    body.append(f'    new-array v1, v0, {ty}')
                    body.append(f'    move-object/from16 v{r2}, v1')
                return f'v{r2}'
            notes.append(f'untracked token {tok!r} ({ty}) -> null')
        else:
            notes.append(f'unresolved value token {tok!r} ({ty}) -> null')
        key = 'zero:o'
        r = rf.get(key)
        if r is None:
            r = rf.alloc(key)
            body.append(f"    {'const/4' if r <= 15 else 'const/16'} v{r}, 0x0")
        return f'v{r}'

    def emit_invoke(kind, pairs, target, this_cast=None, arg_casts=None):
        """this_cast: receiver 声明类型不符时的 check-cast（GetMethodID 成功
        = 运行期类型正确）。arg_casts: {pair 索引 -> 目标类型}——E5 判例：
        调用方参数声明类型与实参寄存器已有类型不符（getSystemService():Object
        喂 AppOpsManager 参数、Arrays.copyOf():Object[] 喂 Class[] 参数），
        搬移后补 check-cast（sound 同上）。"""
        slots = []
        s = 0
        for _lab, ty in pairs:
            slots.append(s)
            s += 2 if ty in WIDE else 1
        total = s
        if total == 0:
            body.append(f'    {kind} {{}}, {target}')
            return
        for (lab, ty), sl in zip(pairs, slots):
            mv = ('move-object/from16' if ty.startswith(('L', '['))
                  else 'move-wide/from16' if ty in WIDE else 'move/from16')
            body.append(f'    {mv} v{sl}, {lab}')
            if sl == 0 and this_cast and ty.startswith('L') and ty != this_cast:
                body.append(f'    check-cast v{sl}, {this_cast}')
        # E5 判例（真机 [0x77]/[0x1D]）：对象参数一律 check-cast 到调用方
        # 声明类型——实参寄存器的已有类型来自其生产者（getSystemService()
        # 声明 Object、Arrays.copyOf() 声明 Object[]），与调用方参数声明
        # （AppOpsManager / Class[]）不符即拒。GetMethodID 成功 = 运行期
        # 类型兼容，cast 恒 sound；类型一致时是合法 no-op。槽 0 的 receiver
        # 已由 this_cast 处理，跳过。
        for (lab, ty), sl in zip(pairs, slots):
            if sl == 0 or not ty.startswith(('L', '[')):
                continue
            body.append(f'    check-cast v{sl}, {ty}')
        if total <= 5:
            # E5 判例（真机 [0x78] Rejecting invocation, expected 2 argument
            # registers, method signature has 3）：invoke 列表必须展开 wide
            # 参数的两个槽名——`append(J)` 的 receiver+v1-v2 对 = 3 槽，
            # 只列 {v0, v1} 即被拒。宽名占两个连续名字位（35c 上限按名字
            # 数，total 槽位数 ≥ 名字数，槽 ≤5 时名必 ≤5 安全）。
            regs = []
            for (_lab, ty), sl in zip(pairs, slots):
                regs.append(f'v{sl}')
                if ty in WIDE:
                    regs.append(f'v{sl + 1}')
            body.append(f'    {kind} {{{", ".join(regs)}}}, {target}')
        else:
            body.append(f'    {kind}/range {{v0 .. v{total - 1}}}, {target}')

    def emit_iget(op, dest_r, obj_lab, fieldref, fty):
        # E5 wide：值对占 v0-v1，对象挪 v2（22c 8 位寄存器域，低带内安全）
        wide = fty in WIDE
        obj_r = 2 if wide else 1
        body.append(f'    move-object/from16 v{obj_r}, {obj_lab}')
        body.append(f'    {op} v0, v{obj_r}, {fieldref}')
        mv = ('move-object/from16' if fty.startswith(('L', '['))
              else 'move-wide/from16' if wide else 'move/from16')
        body.append(f'    {mv} v{dest_r}, v0')

    def emit_iput(op, val_lab, val_ty, obj_lab, fieldref):
        # E5 wide：值对占 v0-v1，对象挪 v2
        wide = val_ty in WIDE
        mv = ('move-object/from16' if val_ty.startswith(('L', '['))
              else 'move-wide/from16' if wide else 'move/from16')
        obj_r = 2 if wide else 1
        body.append(f'    {mv} v0, {val_lab}')
        body.append(f'    move-object/from16 v{obj_r}, {obj_lab}')
        body.append(f'    {op} v0, v{obj_r}, {fieldref}')

    for m in ops:
        name, x1, midtxt, retaddr, retdesc = m.groups()
        reftok = midtxt.split(' args=')[0].strip()
        am = ARGS_RE.search(midtxt)
        argstr = am.group(1) if am else None

        if name == 'NewLocalRef' and retdesc and not retdesc.startswith(('0x', 'class:')) and retdesc.startswith('L'):
            # the first NewLocalRef carrying a 'L...;' desc is `this`
            if this_addr is None and retdesc.endswith(';'):
                this_addr = retaddr
                rf.alloc('a' + retaddr)  # reserve identity (mapped to p0 via reg_label)
            continue
        if name == 'FindClass' and retdesc and retdesc.startswith('class:'):
            # E5 判例：Kotlin 类引用（AppOpsManager::class.java）在翻译体里
            # 走 FindClass——token 被下游当 receiver/参数消费（如
            # Class.getMethod 的 receiver）。记录 addr→类名，消费点
            # vreg_of 未分配时落 const-class（真机语义保真——.class.java
            # 字面量）。
            cls_tokens[retaddr] = 'L' + retdesc[len('class:'):] + ';'
            continue
        if name in ('NewLocalRef', 'NewGlobalRef', 'DeleteLocalRef', 'DeleteGlobalRef',
                    'ExceptionCheck', 'FindClass', 'GetMethodID', 'GetFieldID',
                    'GetStaticMethodID', 'GetStaticFieldID', 'IsInstanceOf', 'GetObjectClass'):
            continue

        if name == 'AllocObject':
            if retdesc and retdesc.startswith('alloc:class:'):
                ty = 'L' + retdesc[len('alloc:class:'):] + ';'
                alloc_ty[retaddr] = ty
                rf.alloc('a' + retaddr, ty)
            continue

        if name == 'NewObjectArray':
            # E5 判例（Kotlin 枚举 $values 形态）：返回类型是数组时元素
            # 类型可从方法签名推导（去一层 '['），长度 = x1 字面量（JNI
            # 的 jsize len 位）。new-array 是 22c（4 位寄存器域）——经
            # scratch v0/v1 中转，产物搬回 token 寄存器。
            if ret_ty.startswith('['):
                len_lab = emit_value(x1, 'I')
                r = vreg_of(retaddr, ret_ty)
                body.append(f'    move/from16 v0, {len_lab}')
                body.append(f'    new-array v1, v0, {ret_ty}')
                body.append(f'    move-object/from16 v{r}, v1')
                ret_reg_holder[0] = r
            else:
                notes.append('NewObjectArray with non-array return type -> '
                             'skipped (element type not derivable)')
            continue

        if name == 'SetObjectArrayElement':
            # jnitrace 未打 index/value 参数（只 x1=数组 token）——精确
            # aput 不可合成；数组保持 new-array 初值（元素 null）。
            # 顺序填值是启发（trace 顺序≠index），错填比空填更糟（假语
            # 义 vs 诚实零值），跳过只记一次。
            if not any('array-write' in n for n in notes):
                notes.append('array-write (SetObjectArrayElement) not '
                             'synthesizable — index/value not traced; '
                             'elements stay null')
            continue

        if name == 'NewStringUTF':
            sm = re.search(r'"(.*?)"', midtxt)
            content = sm.group(1) if sm else ''
            if content == '':
                notes.append('runtime-string not materialized -> const-string ""')
            r = vreg_of(retaddr, 'Ljava/lang/String;')
            esc = content.replace('\\', '\\\\').replace('"', '\\"')
            body.append(f'    const-string v{r}, "{esc}"')
            continue

        if name.startswith('GetStatic') and 'Field' in name:
            ref = parse_ref(reftok)
            if not ref:
                continue
            owner, fname, fsig = ref
            if retaddr in ('0', '0x0'):
                # Null in the fake world (static object field never written in
                # this run). Keep the sget — it carries the class-init side
                # effect and yields the register that type-matched downstream
                # nulls rebind to. A FRESH key is mandatory: the shared 'a0'
                # key would alias every null static read to one register and
                # silently drop later sgets.
                # E5 判例（真机 copy1 vN<-vM type=Undefined）：retaddr 为 0 的
                # 静态读 ALSO 要绑地址键——消费方（receiver/参数）按地址令牌
                # reg_label 查寄存器，ns 键不绑地址 = 未定义寄存器引用
                # （VerifyError）。'0' 地址键与真零值共享无害——两者产物
                # 都是 null/零。
                ns_ctr[0] += 1
                if fsig in WIDE:
                    r = rf.alloc_wide('ns%d' % ns_ctr[0], fsig)
                else:
                    r = rf.alloc('ns%d' % ns_ctr[0], fsig)
                rf.map['a' + retaddr] = r
                nullstatic[0] = (r, fsig) if fsig.startswith(('L', '[')) else None
                notes.append(f'static field {owner}->{fname}:{fsig} null in trace '
                             f'(never written in run) — sget kept, type-gated binding armed')
            else:
                r = vreg_of(retaddr, fsig)
            op = ('sget-object' if fsig.startswith(('L', '['))
                  else 'sget-wide' if fsig in WIDE
                  else 'sget-boolean' if fsig == 'Z'
                  else 'sget-byte' if fsig == 'B'
                  else 'sget-char' if fsig == 'C'
                  else 'sget-short' if fsig == 'S'
                  else 'sget')
            body.append(f'    {op} v{r}, {owner}->{fname}:{fsig}')
            # E5 判例（真机 Unit lambda 返回 null）：sget 生产者与返回类型
            # 匹配时进返回链（Unit.INSTANCE 的 sget 在场、返回却是 null
            # 兜底——sget 分支此前不记 ret_reg）
            if fsig == ret_ty:
                ret_reg_holder[0] = r
            continue

        if name.startswith('Get') and 'Field' in name and not name.startswith('GetStatic'):
            ref = parse_ref(reftok)
            if not ref:
                continue
            owner, fname, fsig = ref
            r = vreg_of(retaddr, fsig)
            # E6 判例（真机 VerifyError 2026-12-30）：jnitrace 假世界 Throw
            # 不置 pending 异常（ExceptionCheck 恒 0）→ 翻译体继续执行真机
            # 不可达的死路径，死路径里字段访问的 receiver 是 Throw 后的垃
            # 圾寄存器态（实证：IllegalStateException 对象读 SuspendLambda
            # 的 L$6 状态字段）。receiver 静态类型与字段宿主跨"顶层包家族"
            # （Ljava/… 异常 vs Ldetect/… App 类）= 死路径铁证 → 本条 iget
            # 诚实跳过（寄存器留零值；真机永不执行此路径，跳过即保真）。
            # 同家族放行——子类实例读父类声明字段是合法形态，不误伤。
            _rty = alloc_ty.get(x1) or rf.reg_ty.get(rf.map.get('a' + x1))
            if _rty and _rty != owner and _rty != 'Ljava/lang/Object;' \
                    and _rty.split('/', 1)[0] != owner.split('/', 1)[0]:
                notes.append(f'GetField receiver {_rty} foreign to owner {owner} '
                             f'(post-Throw dead path) — skipped')
                # E6 续判例（[0x37] copy1 vN<-vM type=Undefined）：iget 跳过但
                # 产物寄存器已被 vreg_of 绑址（下游死路径消费点按地址查它）
                # ——未生产寄存器 = verifier 的 definite-assignment 拒绝。
                # emit 零值生产（const/4 位域纪律同 E5：r>15 升 const），
                # 死路径不可达，值永不真消费。
                if fsig in WIDE:
                    body.append(f'    const-wide/16 v{r}, 0x0')
                elif r > 15:
                    body.append(f'    const v{r}, 0x0')
                else:
                    body.append(f'    const/4 v{r}, 0x0')
                continue
            op = ('iget-object' if fsig.startswith(('L', '['))
                  else 'iget-wide' if fsig in WIDE
                  else 'iget-boolean' if fsig == 'Z'
                  else 'iget-byte' if fsig == 'B'
                  else 'iget-char' if fsig == 'C'
                  else 'iget-short' if fsig == 'S'
                  else 'iget')
            emit_iget(op, r, reg_label(x1), f'{owner}->{fname}:{fsig}', fsig)
            continue

        if name.startswith('SetStatic') and 'Field' in name:
            # Static writes have NO object register — the instance iput path
            # would burn the class token as the object. sput is 22c: one
            # 4-bit value register + 16-bit field ref, so the value goes
            # through the v0 scratch slot like iget/iput operands do.
            vm = re.search(r'\s=\s(0x[0-9a-f]+|\d+)(?:=\S*)?\s*$', midtxt)
            val = vm.group(1) if vm else '0'
            reftok2 = midtxt[:vm.start()] if vm else reftok
            ref = parse_ref(reftok2.strip())
            if not ref:
                continue
            owner, fname, fsig = ref
            rv = emit_value(val, fsig)
            op = ('sput-object' if fsig.startswith(('L', '['))
                  else 'sput-wide' if fsig in WIDE
                  else 'sput-boolean' if fsig == 'Z'
                  else 'sput-byte' if fsig == 'B'
                  else 'sput-char' if fsig == 'C'
                  else 'sput-short' if fsig == 'S'
                  else 'sput')
            mv = ('move-object/from16' if fsig.startswith(('L', '['))
                  else 'move-wide/from16' if fsig in WIDE else 'move/from16')
            body.append(f'    {mv} v0, {rv}')
            body.append(f'    {op} v0, {owner}->{fname}:{fsig}')
            continue

        if name.startswith('Set') and 'Field' in name:
            vm = re.search(r'\s=\s(0x[0-9a-f]+|\d+)(?:=\S*)?\s*$', midtxt)
            val = vm.group(1) if vm else '0'
            reftok2 = midtxt[:vm.start()] if vm else reftok
            ref = parse_ref(reftok2.strip())
            if not ref:
                continue
            owner, fname, fsig = ref
            # E6 判例对称防御：SetField 死路径 receiver 同样错乱（Throw 后
            # iput 到异常对象上）——跨家族判定同 Get 分支，见上注释。
            _rty = alloc_ty.get(x1) or rf.reg_ty.get(rf.map.get('a' + x1))
            if _rty and _rty != owner and _rty != 'Ljava/lang/Object;' \
                    and _rty.split('/', 1)[0] != owner.split('/', 1)[0]:
                notes.append(f'SetField receiver {_rty} foreign to owner {owner} '
                             f'(post-Throw dead path) — skipped')
                continue
            rv = emit_value(val, fsig)
            op = ('iput-object' if fsig.startswith(('L', '['))
                  else 'iput-wide' if fsig in WIDE
                  else 'iput-boolean' if fsig == 'Z'
                  else 'iput-byte' if fsig == 'B'
                  else 'iput-char' if fsig == 'C'
                  else 'iput-short' if fsig == 'S'
                  else 'iput')
            emit_iput(op, rv, fsig, reg_label(x1), f'{owner}->{fname}:{fsig}')
            continue

        if name.startswith('Call'):
            ref = parse_ref(reftok)
            args = split_args(argstr) if argstr is not None else []
            if ref is None:
                # CallNonvirtual lines carry only 'class:X' — the method is the
                # traced method itself (super call of the same signature)
                if name.startswith('CallNonvirtual'):
                    owner, mnm, csig = super_cls, mname, msig
                else:
                    notes.append(f'unparseable call target {reftok!r} — skipped')
                    continue
            else:
                owner, mnm, csig = ref
            # E5 深防御：截断/畸形签名（历史上 cstr 256 上限切过超长
            # Compose lambda 签名）跳过本调用并记 note——绝不炸整轮合成
            try:
                cparams, cret = parse_sig(csig)
            except ValueError:
                notes.append(f'malformed signature {csig!r} on {name} — call skipped')
                continue
            arg_labels = []
            # E5 判例：args 里的 f$ 字段 token = R8 桥的捕获位（不占桥
            # 形参窗）——位置透传的索引换算要扣除
            _captured = sum(1 for a in args
                            if '=field:fid:' in a and '->f$' in a)
            for k, a in enumerate(args):
                ty = cparams[k] if k < len(cparams) else 'I'
                arg_labels.append(emit_value(a, ty, pos=k - _captured))
            arg_tys = [cparams[k] if k < len(cparams) else 'I' for k in range(len(arg_labels))]
            if name.startswith('CallNonvirtual'):
                # E2 Chrysalis 判例：CallNonvirtual 不只 super——干净翻译形态
                # 的对象构造 = AllocObject + CallNonvirtual*(obj, clazz,
                # mid=<init>, args)（receiver 是 alloc 对象不是 this）。jnitrace
                # 现打 mid=；有 mid 且 receiver 非 this → ctor/direct 合成，
                # 无 mid=（老 trace）保持 super 假设（tosks 行为不变）。
                midm = re.search(r'\bmid=(\S+)', midtxt)
                mref = parse_ref(midm.group(1)) if midm else None
                is_this_recv = this_addr and x1 == this_addr
                if mref and is_this_recv:
                    # E5 判例：mid 在手的 this 接收者调用按 mid owner 判别——
                    # owner==本类 = 同类私有调用（Kotlin 私有方法的 JNI 形态
                    # CallNonvirtual(this, mid=cls->stampB)），此前落入 super
                    # 兜底被渲染成 Object-><当前方法名>（NoSuchMethodError）；
                    # owner 为祖先 = super 委托（E2 形态：mid owner=超类，
                    # 参数同签名透传——调用方实参流给超类）。
                    owner2, mnm2, csig2 = mref
                    cparams2, cret2 = parse_sig(csig2)
                    args2 = split_args(argstr) if argstr is not None else []
                    labels2 = [emit_value(a, cparams2[k] if k < len(cparams2) else 'I')
                               for k, a in enumerate(args2)]
                    tys2 = [cparams2[k] if k < len(cparams2) else 'I'
                            for k in range(len(labels2))]
                    if owner2 == cls:
                        emit_invoke('invoke-direct',
                                    [('p0', 'L')] + list(zip(labels2, tys2)),
                                    f'{cls}->{mnm2}{csig2}')
                    else:
                        if csig2 == msig:
                            pairs = [('p0', 'L')] + _ppairs(params)
                        else:
                            pairs = [('p0', 'L')] + list(zip(labels2, tys2))
                        emit_invoke('invoke-super', pairs, f'{owner2}->{mnm2}{csig2}')
                    if cret2 != 'V' and mnm2 != '<init>':
                        r2 = vreg_of(retaddr, cret2)
                        if cret2 in WIDE:
                            body.append(f'    move-result-wide v{r2}')
                        else:
                            op2 = ('move-result-object' if cret2.startswith(('L', '['))
                                   else 'move-result')
                            body.append(f'    {op2} v{r2}')
                        # E5 判例：返回寄存器只认类型匹配的生产者——最后
                        # move-result 是返回值的启发在多调用体错位（返回
                        # Unit 的 lambda 返回了 intern 的 String = VerifyError）
                        if cret2 == ret_ty:
                            ret_reg_holder[0] = r2
                    continue
                if mref and not is_this_recv:
                    owner2, mnm2, csig2 = mref
                    cparams2, cret2 = parse_sig(csig2)
                    args2 = split_args(argstr) if argstr is not None else []
                    labels2 = [emit_value(a, cparams2[k] if k < len(cparams2) else 'I')
                               for k, a in enumerate(args2)]
                    tys2 = [cparams2[k] if k < len(cparams2) else 'I'
                            for k in range(len(labels2))]
                    if mnm2 == '<init>':
                        ty2 = alloc_ty.get(x1) or owner2
                        body.append(f'    new-instance {reg_label(x1, ty2)}, {ty2}')
                        emit_invoke('invoke-direct',
                                    [(reg_label(x1), ty2)] + list(zip(labels2, tys2)),
                                    f'{ty2}-><init>{csig2}')
                    else:
                        emit_invoke('invoke-direct',
                                    [(reg_label(x1), owner2)] + list(zip(labels2, tys2)),
                                    f'{owner2}->{mnm2}{csig2}')
                    if cret2 != 'V' and mnm2 != '<init>':
                        r2 = vreg_of(retaddr, cret2)
                        if cret2 in WIDE:
                            body.append(f'    move-result-wide v{r2}')
                        else:
                            op2 = ('move-result-object' if cret2.startswith(('L', '['))
                                   else 'move-result')
                            body.append(f'    {op2} v{r2}')
                        if cret2 == ret_ty:
                            ret_reg_holder[0] = r2
                    continue
                # E2 兜底：super 调用的 receiver 必是 this——this 头行与
                # NewLocalRef 都缺席的形态（老 trace）靠这里首现识别
                if this_addr is None and x1.startswith('0x'):
                    this_addr = x1
                    rf.alloc('a' + this_addr)
                # 槽位感知的参数对（wide 参数占两槽——E5 前的线性 p 编号在
                # wide 形参下后移错位）
                pairs = [('p0', 'L')] + _ppairs(params)
                emit_invoke('invoke-super', pairs, f'{super_cls}->{mnm}{csig}')
            elif name.startswith('CallStatic'):
                emit_invoke('invoke-static', list(zip(arg_labels, arg_tys)), f'{owner}->{mnm}{csig}')
            else:
                if mnm == '<init>':
                    ty = alloc_ty.get(x1) or owner
                    body.append(f'    new-instance {reg_label(x1, ty)}, {ty}')
                    emit_invoke('invoke-direct', [(reg_label(x1), 'L')] + list(zip(arg_labels, arg_tys)),
                                f'{ty}-><init>{csig}')
                else:
                    op = 'invoke-interface' if owner in KNOWN_INTERFACES else 'invoke-virtual'
                    x1_ty = (cls if (this_addr and x1 == this_addr)
                             else rf.reg_ty.get(rf.map.get('a' + x1)))
                    emit_invoke(op, [(reg_label(x1), x1_ty or owner)] + list(zip(arg_labels, arg_tys)),
                                f'{owner}->{mnm}{csig}', this_cast=owner)
            if cret != 'V' and mnm != '<init>':
                r = vreg_of(retaddr, cret)
                if cret in WIDE:
                    # E5：wide 调用结果（CallStaticLong/Double 等）——此前
                    # 整个调用被静默丢弃（"wide return unsupported"），
                    # 合成体语义残缺
                    body.append(f'    move-result-wide v{r}')
                else:
                    op = 'move-result-object' if cret.startswith(('L', '[')) else 'move-result'
                    body.append(f'    {op} v{r}')
                if cret == ret_ty:
                    ret_reg_holder[0] = r
            continue

    return {'contract_only': False, 'body': body, 'notes': notes,
            'n_regs': rf.next, 'ret_reg': ret_reg_holder[0]}


def render(mname, msig, res, super_cls, mods='public final', static=False):
    params, ret = parse_sig(msig)
    if res.get('contract_only'):
        # E5 判例两条：①契约尾 wide 此前 const/4 v0 + return-wide v0（半值对
        # VerifyError）——J/D 一律 const-wide/16 全对；②静态方法无 super 可
        # 调（invoke-super 于 static 非法）——静态契约 = 诚实默认返回。
        if ret == 'V':
            tail = '    return-void'
        elif ret in WIDE:
            tail = '    const-wide/16 v0, 0x0\n    return-wide v0'
        elif ret.startswith(('L', '[')):
            tail = '    const/4 v0, 0x0\n    return-object v0'
        else:
            tail = '    const/4 v0, 0x0\n    return v0'
        nloc = 2 if ret in WIDE else 1
        if static:
            return '\n'.join([
                f'.method {mods} {mname}{msig}',
                f'    .locals {nloc}',
                tail,
                '.end method'])
        # 参数寄存器按槽位展开（wide 参数占 p 两槽）
        plist = ['p0']
        slot = 1
        for ty in params:
            plist.append(f'p{slot}')
            slot += 2 if ty in WIDE else 1
        return '\n'.join([
            f'.method {mods} {mname}{msig}',
            f'    .locals {nloc}',
            f'    invoke-super {{{", ".join(plist)}}}, {super_cls}->{mname}{msig}',
            tail,
            '.end method'])
    lines = [f'.method {mods} {mname}{msig}', f'    .locals {res["n_regs"]}']
    lines += res['body']
    if ret == 'V':
        lines.append('    return-void')
    else:
        # E2 Chrysalis 判例 2026-12-29：非 V 返回此前恒 return-void ——
        # "[0x8] return-void not expected" 拒类（tosks 语料 7 方法全 V 从未
        # 暴露）。E5 判例修订：返回值寄存器只认 synth 的类型匹配链
        # （ret_reg = 最后一个 cret==方法返回类型的 move-result 生产者；
        # new-array 数组链同）——"倒序找最后 move-result"的旧启发无类型
        # 保证，多调用体下错位（返回 Unit 的 lambda 返回了 intern 的
        # String = VerifyError rejected）。无匹配生产者 → 假世界零值
        # （类型正确）。
        want_suffix = ('-wide' if ret in WIDE
                       else '-object' if ret.startswith(('L', '[')) else '')
        rr = res.get('ret_reg')
        n = res['n_regs']
        if rr is not None:
            lines.append(f'    return{want_suffix} v{rr}')
        elif ret in WIDE:
            lines.append(f'    const-wide/16 v{n}, 0x0')
            lines.append(f'    return-wide v{n}')
            lines[1] = f'    .locals {n + 2}'
        else:
            # E5 判例：const/4 是 4 位寄存器域（v0-v15）——token 寄存器
            # 越过 v15 后兜底必须走 const（31i，8 位域）
            if n <= 15:
                lines.append(f'    const/4 v{n}, 0x0')
            else:
                lines.append(f'    const v{n}, 0x0')
            lines.append(f'    return{want_suffix} v{n}')
            lines[1] = f'    .locals {n + 1}'
    lines.append('.end method')
    return '\n'.join(lines)


def _acc_str(flags):
    """access_flags -> smali 修饰串（canonical 顺序，剔 ACC_NATIVE——
    E5 判例：合成头此前硬编码 'public final'，静态桩丢 static 位 =
    调用方 invoke-static 打在实例方法上（VerifyError），私有桩 public 化 =
    调用方 invoke-direct 打在非私有方法上（VerifyError）。头部修饰必须
    从桩的 access flags 重建，而不是臆造。）"""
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
    return ' '.join(out)


def _sigkey(sig):
    """签名短键（md5 前 8 位）——trace 文件名 trace_{name}__{sigkey}.txt 的
    重载区分位。与 hollowfill._sigkey 同构，两处必须同改（绑定点见
    hollowfill._sigkey 注释）。"""
    import hashlib
    return hashlib.md5(sig.encode('utf-8')).hexdigest()[:8]


def extract_native_sigs(dex, cls_desc):
    """DEX bytes -> ({name: [descriptor, ...]}, {(name, sigkey): mods}) for
    native methods of cls_desc.

    The hollow stub dex carries the translated methods as native stubs with
    their original protos — exactly the signature set jnitrace can have
    traced. E5 判例：类内同名重载（lambda 主方法 + bridge）按名折叠丢一个
    重载——sigs 现按名聚合签名列表，mods 按 (name, sigkey) 精确到位。
    """
    if dex[:4] != b'dex\n':
        return {}
    ssz, soff = struct.unpack_from('<II', dex, 0x38)
    tsz, toff = struct.unpack_from('<II', dex, 0x40)
    psz, poff = struct.unpack_from('<II', dex, 0x48)
    msz, moff = struct.unpack_from('<II', dex, 0x58)
    csz, coff = struct.unpack_from('<II', dex, 0x60)

    def string(i):
        o = struct.unpack_from('<I', dex, soff + i * 4)[0]
        p = o
        while dex[p] & 0x80:
            p += 1
        p += 1
        e = dex.index(b'\x00', p)
        return dex[p:e].decode('utf-8', 'replace')

    def tname(i):
        return string(struct.unpack_from('<I', dex, toff + i * 4)[0])

    def proto_desc(i):
        _shorty, ret, params_off = struct.unpack_from('<III', dex, poff + i * 12)
        out = ['(']
        if params_off:
            n = struct.unpack_from('<I', dex, params_off)[0]
            for k in range(n):
                out.append(tname(struct.unpack_from('<H', dex, params_off + 4 + k * 2)[0]))
        out.append(')')
        out.append(tname(ret))
        return ''.join(out)

    def uleb(p):
        r = s = 0
        while True:
            b = dex[p]
            p += 1
            r |= (b & 0x7F) << s
            if not b & 0x80:
                return r, p
            s += 7

    for ci in range(csz):
        cidx = struct.unpack_from('<I', dex, coff + ci * 32)[0]
        if tname(cidx) != cls_desc:
            continue
        cdata = struct.unpack_from('<I', dex, coff + ci * 32 + 24)[0]
        if not cdata:
            break
        p = cdata
        nsf, p = uleb(p)
        nif, p = uleb(p)
        ndm, p = uleb(p)
        nvm, p = uleb(p)
        for _ in range(nsf + nif):
            _, p = uleb(p)
            _, p = uleb(p)
        out = {}
        mods_out = {}
        for nm_ in (ndm, nvm):
            midx = 0  # each method list restarts with an absolute index diff
            for _ in range(nm_):
                d_, p = uleb(p)
                midx += d_
                flags, p = uleb(p)
                _code, p = uleb(p)
                if flags & 0x100 and midx < msz:  # ACC_NATIVE
                    _c, proto_i, name_i = struct.unpack_from('<HHI', dex, moff + midx * 8)
                    mname_ = string(name_i)
                    sig_ = proto_desc(proto_i)
                    out.setdefault(mname_, []).append(sig_)
                    mods_out[(mname_, _sigkey(sig_))] = _acc_str(flags & ~0x100)
        return out, mods_out
    return {}, {}


def main():
    ap = argparse.ArgumentParser(description='Compile jnitrace JNI traces into smali bodies')
    ap.add_argument('traces',
                    help='directory with trace_<name>__<sigkey>.txt files '
                         '(legacy trace_<name>.txt = first overload)')
    ap.add_argument('--class', dest='cls', required=True)
    ap.add_argument('--super', dest='sup', required=True)
    ap.add_argument('--sigs', help='JSON {name: signature}; defaults cover the lifecycle set')
    ap.add_argument('--sigs-dex', action='append', default=[], metavar='DEX',
                    help='hollow stub dex(es): import {name: [descriptor, ...]} '
                    'of the native methods of --class (translated methods keep '
                    'their original protos in the stubs). Merges over the '
                    'built-in defaults; --sigs JSON still wins on conflicts; '
                    'repeatable')
    ap.add_argument('--interfaces', metavar='FILE',
                    help='interface census from hollowfill: one ACC_INTERFACE '
                    'descriptor per line over all shipping dexes — runtime '
                    'union over the built-in framework fallback set')
    ap.add_argument('--out', required=True)
    args = ap.parse_args()

    sigs = {
        'onCreate': ['(Landroid/os/Bundle;)V'], 'onDestroy': ['()V'], 'onResume': ['()V'],
        'onStop': ['()V'], 'onWindowFocusChanged': ['(Z)V'],
        'onMultiWindowModeChanged': ['(ZLandroid/content/res/Configuration;)V'],
        'onPictureInPictureModeChanged': ['(ZLandroid/content/res/Configuration;)V'],
    }
    mods = {}
    for dex_path in args.sigs_dex:
        got, gmods = extract_native_sigs(open(dex_path, 'rb').read(), args.cls)
        for k, v in got.items():
            sigs.setdefault(k, []).extend(v)
        mods.update(gmods)
        print(f'[sigs-dex] {dex_path}: {sum(len(v) for v in got.values())} '
              f'native signature(s) of {args.cls}', file=sys.stderr)
    if args.interfaces:
        # E5 判例（第二十三轮）：hollowfill 全发货 dex 普查清单运行时并入
        # ——kotlin.Lazy 静态表缺席的真机 FATAL 教训（见 KNOWN_INTERFACES 注释）
        KNOWN_INTERFACES.update(
            line.strip() for line in open(args.interfaces) if line.strip())
    if args.sigs:
        import json
        for k, v in json.load(open(args.sigs)).items():
            sigs.setdefault(k, []).append(v)

    blocks = []
    for fn in sorted(os.listdir(args.traces)):
        if not fn.startswith('trace_'):
            continue
        stem = fn[6:-4]
        # E5 判例：trace_{name}__{sigkey}.txt——类内同名重载（invoke 主方法
        # + bridge）各占一文件；legacy 无键文件名 = 该名首个签名（手制 trace
        # 兼容路径）
        if '__' in stem:
            mname, key = stem.rsplit('__', 1)
            cand = [s for s in sigs.get(mname, []) if _sigkey(s) == key]
        else:
            mname = stem
            cand = sigs.get(mname, [])[:1]
        if not cand:
            print(f'[skip] no signature for {fn}', file=sys.stderr)
            continue
        msig = cand[0]
        mods_str = mods.get((mname, _sigkey(msig))) or 'public final'
        static = 'static' in mods_str.split()
        res = synth(os.path.join(args.traces, fn), mname, msig, args.sup,
                    cls=args.cls, static=static)
        blocks.append(render(mname, msig, res, args.sup, mods_str, static))
        for n in res.get('notes', []):
            print(f'[note] {mname}: {n}', file=sys.stderr)
        print(f'[synth] {mname}{msig}: ' + ('contract body' if res.get('contract_only')
                                           else f"{len(res['body'])} insns"), file=sys.stderr)
    with open(args.out, 'w') as f:
        f.write('\n\n'.join(blocks) + '\n')
    print(f'-> {args.out}', file=sys.stderr)


if __name__ == '__main__':
    main()
