#!/usr/bin/env python3
"""Track B user-side tools self-test (synthetic fixtures only — zero-sample policy).

Runs the product tools end-to-end on self-built inputs:
  1. so_emulator: synthetic arm64 ELF64 with PT_LOAD + a `movz x0,#0x1234; ret`
     function — CLI invocation must capture the return value.
  2. crypto_recon rc4_keystream: RFC 6230 test vector (key="Key", data="Plaintext"
     -> BBF316E8D940AF0AD3) with standard stride-1/seed-0 parameters.
  3. crypto_recon entropy/ecb: smoke on deterministic PRNG blobs.

Exit code: 0 = all green. Requires unicorn (user-side dependency).
"""

import json
import struct
import subprocess
import sys
import tempfile
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def build_minimal_arm64_elf() -> bytes:
    """Synthetic ELF64 little-endian aarch64: header + PHDR + one code page.

    Layout: 64B header | 56B PT_LOAD (off=0x1000, vaddr=0x1000) | pad | code.
    Code: movz x0, #0x1234 ; ret
    """
    eh = bytearray(64)
    eh[0:4] = b'\x7fELF'
    eh[4] = 2   # ELF64
    eh[5] = 1   # LE
    eh[6] = 1   # EV_CURRENT
    eh[16:18] = struct.pack('<H', 3)     # ET_DYN
    eh[18:20] = struct.pack('<H', 183)   # EM_AARCH64
    struct.pack_into('<Q', eh, 0x20, 64)   # e_phoff
    struct.pack_into('<H', eh, 0x36, 64)   # e_ehsize
    struct.pack_into('<H', eh, 0x38, 56)   # e_phentsize
    struct.pack_into('<H', eh, 0x3A, 1)    # e_phnum
    ph = bytearray(56)
    struct.pack_into('<I', ph, 0, 1)       # PT_LOAD
    struct.pack_into('<Q', ph, 8, 0x1000)  # p_offset
    struct.pack_into('<Q', ph, 16, 0x1000) # p_vaddr (identity)
    code_size = 0x100
    struct.pack_into('<Q', ph, 32, code_size)  # p_filesz
    struct.pack_into('<Q', ph, 40, code_size)  # p_memsz
    # movz x0, #0x1234 ; ret
    code = struct.pack('<I', 0xD2824600 | 0)  # movz x0, #0x1234 (imm16<<5)
    code = struct.pack('<I', (0x1234 << 5) | 0xD2800000) + struct.pack('<I', 0xD65F03C0)
    out = bytes(eh) + bytes(ph)
    out += b'\0' * (0x1000 - len(out))
    out += code + b'\0' * (code_size - len(code))
    return out


def test_so_emulator():
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print('SKIP so_emulator (unicorn not installed — unavailable semantics)')
        return
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'synthetic.so')
        open(so, 'wb').write(build_minimal_arm64_elf())
        # 现场录像(r36): --record 把 argv+完整结果落盘,成功与崩溃两路都录
        rec_p = os.path.join(td, 'evid', 'rec-pass.json')
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'so_emulator.py'), so, '--fn', '0x1000',
             '--record', rec_p],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'so_emulator exit {r.returncode}: {r.stderr}'
        out = json.loads(r.stdout)
        got = int(out['return'], 16)
        assert got == 0x1234, f'expected return 0x1234, got 0x{got:x}'
        rec = json.load(open(rec_p))
        assert rec['argv'][:4] == [so, '--fn', '0x1000', '--record'], f'argv 复现现场: {rec["argv"]}'
        assert int(rec['result']['return'], 16) == 0x1234, '录像携带完整结果'
        # 崩溃路径也录(0x2000 = 0 不可映射区外,合成 ELF 只有 0x1000 段)
        rec_e = os.path.join(td, 'evid', 'rec-crash.json')
        r2 = subprocess.run(
            [sys.executable, os.path.join(HERE, 'so_emulator.py'), so, '--fn', '0x3000',
             '--record', rec_e],
            capture_output=True, text=True, timeout=60)
        assert r2.returncode != 0, '崩溃运行非零退场'
        rec2 = json.load(open(rec_e))
        assert rec2['result'].get('error') == 'E_EMU', f'崩溃现场入录像: {rec2["result"].get("error")}'
        assert 'regs' in rec2['result'], '崩溃寄存器快照在录像里'
        print(f'so_emulator OK: synthetic fn returned 0x{got:x}; '
              f'recording pass+crash both written (evidence slices)')
    # raw-syscall bridge (r27): synthetic fn does openat(path)+read(fd,buf,16)
    # through 'mov x8,#N; svc #0' stubs — the --fs world must serve the file and
    # the fd table must carry fd/lseek state across BOTH svc calls.
    with tempfile.TemporaryDirectory() as td:
        realfile = os.path.join(td, 'svc.bin')
        content = b'SYSCALL_BRIDGE_OK'
        open(realfile, 'wb').write(content)
        so = os.path.join(td, 'syscall.so')
        eh = bytearray(64)
        eh[0:4] = b'\x7fELF'
        eh[4] = 2
        eh[5] = 1
        eh[6] = 1
        eh[16:18] = struct.pack('<H', 3)
        eh[18:20] = struct.pack('<H', 183)
        struct.pack_into('<Q', eh, 0x20, 64)
        struct.pack_into('<H', eh, 0x36, 64)
        struct.pack_into('<H', eh, 0x38, 56)
        struct.pack_into('<H', eh, 0x3A, 1)
        ph = bytearray(56)
        struct.pack_into('<I', ph, 0, 1)
        struct.pack_into('<Q', ph, 8, 0x1000)
        struct.pack_into('<Q', ph, 16, 0x1000)
        struct.pack_into('<Q', ph, 32, 0x1000)
        struct.pack_into('<Q', ph, 40, 0x1000)
        code = b''.join(struct.pack('<I', w) for w in (
            0x92800C60,  # movn x0, #0x63     -> AT_FDCWD (-100)
            0xD2822001,  # movz x1, #0x1100   -> pathname vaddr
            0xD2800002,  # movz x2, #0        -> O_RDONLY
            0xD2800003,  # movz x3, #0        -> mode
            0xD2800708,  # movz x8, #56       -> NR openat
            0xD4000001,  # svc #0             -> x0 = fd
            0xD2824001,  # movz x1, #0x1200   -> buf vaddr
            0xD2800222,  # movz x2, #17       -> count
            0xD28007E8,  # movz x8, #63       -> NR read
            0xD4000001,  # svc #0             -> x0 = nread
            0xD65F03C0,  # ret
        ))
        img = bytes(eh) + bytes(ph)
        img += b'\0' * (0x1000 - len(img))
        img += code + b'\0' * (0x100 - len(code))
        img += b'\0' * (0x1100 - len(img))
        img += b'/data/local/tmp/svc_test.bin\0'
        img += b'\0' * (0x1200 - len(img))
        img += b'\0' * (0x1000 - (len(img) - 0x1000))
        open(so, 'wb').write(img)
        dumpf = os.path.join(td, 'buf.bin')
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'so_emulator.py'), so, '--fn', '0x1000',
             '--fs', '/data/local/tmp/svc_test.bin:' + realfile,
             '--dump-mem', '0x1200:17:' + dumpf],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'so_emulator svc exit {r.returncode}: {r.stderr}\n{r.stdout}'
        out = json.loads(r.stdout)
        assert int(out['return'], 16) == 17, f'expected read()=17, got {out["return"]}'
        assert open(dumpf, 'rb').read() == content, 'read() buffer mismatch'
        ev = {e.get('svc'): e for e in out.get('svc_events', [])}
        assert 'openat' in ev and ev['openat'].get('fd', 0) >= 0x100, out.get('svc_events')
        print('so_emulator svc OK: raw openat/read syscalls served from the --fs world')
    # --chain session mode (r28): fn1 stores a magic into the image; fn2 loads
    # it back — the second entry MUST observe the first entry's write (shared
    # memory across entries in one emulated process).
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'chain.so')
        eh = bytearray(64)
        eh[0:4] = b'\x7fELF'
        eh[4] = 2
        eh[5] = 1
        eh[6] = 1
        eh[16:18] = struct.pack('<H', 3)
        eh[18:20] = struct.pack('<H', 183)
        struct.pack_into('<Q', eh, 0x20, 64)
        struct.pack_into('<H', eh, 0x36, 64)
        struct.pack_into('<H', eh, 0x38, 56)
        struct.pack_into('<H', eh, 0x3A, 1)
        ph = bytearray(56)
        struct.pack_into('<I', ph, 0, 1)
        struct.pack_into('<Q', ph, 8, 0x1000)
        struct.pack_into('<Q', ph, 16, 0x1000)
        struct.pack_into('<Q', ph, 32, 0x1000)
        struct.pack_into('<Q', ph, 40, 0x1000)
        fn1 = b''.join(struct.pack('<I', w) for w in (
            0xD2822000,   # movz x0, #0x1100   (cell address)
            0xD297DDE1,   # movz x1, #0xBEEF   (0xBEEF<<5|1 — carry counted!)
            0xF9000001,   # str x1, [x0]
            0xD65F03C0,   # ret
        ))
        fn2 = b''.join(struct.pack('<I', w) for w in (
            0xD2822000,  # movz x0, #0x1100
            0xF9400000,  # ldr x0, [x0]
            0xD65F03C0,  # ret
        ))
        img = bytes(eh) + bytes(ph)
        img += b'\0' * (0x1000 - len(img))
        img += fn1 + b'\0' * (0x10 - len(fn1)) + fn2
        img += b'\0' * (0x1000 - (len(img) - 0x1000))
        open(so, 'wb').write(img)
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'so_emulator.py'), so,
             '--chain', '0x1000,0x1010'],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'chain exit {r.returncode}: {r.stderr}\n{r.stdout}'
        out = json.loads(r.stdout)
        assert out['chain_returns'] == ['0x1100', '0xbeef'], out['chain_returns']
        print('so_emulator chain OK: fn1 write observed by fn2 (session-shared memory)')


def test_so_emulator_dlsym_namespace():
    """r31: dlsym resolves against the process namespace, not only self-exports.

    Synthetic .so carries one JUMP_SLOT import (dlsym), one self-export
    (self_export) and drives four cases through the CLI:
      A  dlsym("strlen")           -> a lazily bound libc-namespace stub slot
                                      (upper STUB half, never 0)
      B  dlsym("no_such_symbol")   -> 0 (honest failure)
      C  dlsym("self_export")      -> the so's own VA (self-first semantics)
      D  dlsym("__system_property_get") then call it -> writes "30" and
         returns len 2 (fake-device property semantics via the namespace)
    """
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print('SKIP so_emulator dlsym (unicorn not installed — unavailable semantics)')
        return
    eh = bytearray(64)
    eh[0:4] = b'\x7fELF'
    eh[4] = 2
    eh[5] = 1
    eh[6] = 1
    eh[16:18] = struct.pack('<H', 3)
    eh[18:20] = struct.pack('<H', 183)
    struct.pack_into('<Q', eh, 0x20, 64)
    struct.pack_into('<H', eh, 0x34, 64)     # e_ehsize (spec offsets — the
    struct.pack_into('<H', eh, 0x36, 56)     # e_phentsize  emulator's parser
    struct.pack_into('<H', eh, 0x38, 2)      # e_phnum      reads these exact)

    ph = bytearray(56 * 2)
    struct.pack_into('<I', ph, 0, 1)         # PT_LOAD
    struct.pack_into('<Q', ph, 8, 0x1000)
    struct.pack_into('<Q', ph, 16, 0x1000)
    struct.pack_into('<Q', ph, 32, 0x1000)
    struct.pack_into('<Q', ph, 40, 0x1000)
    struct.pack_into('<I', ph, 56, 2)        # PT_DYNAMIC
    struct.pack_into('<Q', ph, 56 + 8, 0x100)    # p_offset (file)
    struct.pack_into('<Q', ph, 56 + 32, 9 * 16)  # p_filesz
    dyn = b''.join(struct.pack('<QQ', t, v) for t, v in (
        (4, 0x1180),      # DT_HASH
        (5, 0x1080),      # DT_STRTAB
        (6, 0x1100),      # DT_SYMTAB
        (11, 24),         # DT_SYMENT
        (10, 0x100),      # DT_STRSZ
        (23, 0x11c0),     # DT_JMPREL
        (2, 24),          # DT_PLTRELSZ
        (20, 7),          # DT_PLTREL = RELA
        (0, 0),           # DT_NULL
    ))
    strs = (b'\0' + b'strlen\0' + b'dlsym\0' + b'self_export\0'
            + b'no_such_symbol\0')
    strs = strs.ljust(0x30, b'\0') + b'ro.build.version.sdk\0'.ljust(22, b'\0') \
        + b'__system_property_get\0'
    # strtab offsets: strlen=1, dlsym=8, self_export=0xe, no_such=0x1a,
    #                 ro.build.version.sdk=0x30, __system_property_get=0x46
    sym = b'\0' * 24
    sym += struct.pack('<IBBHQQ', 8, 0x12, 0, 0, 0, 0)            # [1] dlsym (undef)
    sym += struct.pack('<IBBHQQ', 0xe, 0x12, 0, 1, 0x1060, 4)     # [2] self_export
    hasht = struct.pack('<IIIIIII', 1, 3, 1, 0, 0, 0, 0)          # nbucket/nchain...
    rela = struct.pack('<QQq', 0x1400, (1 << 32) | 1026, 0)       # JUMP_SLOT dlsym
    # blr clobbers LR — a bare 'blr; ret' loops on its own ret (the harness
    # ends runs via LR=SENTINEL). Real prologue/epilogue saves LR first.
    fn_a = b''.join(struct.pack('<I', w) for w in (
        0xA9BE7BFD,   # stp x29, x30, [sp, #-0x20]!
        0xD2828009,   # movz x9, #0x1400   (dlsym GOT slot)
        0xF9400128,   # ldr x8, [x9]
        0xD63F0100,   # blr x8             -> f_dlsym(x0, x1=name)
        0xA8C27BFD,   # ldp x29, x30, [sp], #0x20
        0xD65F03C0,   # ret
    ))
    fn_d = b''.join(struct.pack('<I', w) for w in (
        0xA9BE7BFD,   # stp x29, x30, [sp, #-0x20]!
        0xD2828009,   # movz x9, #0x1400
        0xF9400128,   # ldr x8, [x9]
        0xD63F0100,   # blr x8             -> x0 = prop_get stub
        0xAA0003E8,   # mov x8, x0
        0xD2821600,   # movz x0, #0x10b0   ("ro.build.version.sdk")
        0xD282A001,   # movz x1, #0x1500   (out buf)
        0xD63F0100,   # blr x8
        0xA8C27BFD,   # ldp x29, x30, [sp], #0x20
        0xD65F03C0,   # ret
    ))
    img = bytes(eh) + bytes(ph)
    img += b'\0' * (0x100 - len(img)) + dyn
    img += b'\0' * (0x1000 - len(img))
    img += fn_a + b'\0' * (0x20 - len(fn_a)) + fn_d + b'\0' * (0x1060 - 0x1020 - len(fn_d))
    img += struct.pack('<I', 0xD65F03C0)                            # self_export @0x1060: ret
    img += b'\0' * (0x1080 - len(img)) + strs
    img += b'\0' * (0x1100 - len(img)) + sym
    img += b'\0' * (0x1180 - len(img)) + hasht
    img += b'\0' * (0x11c0 - len(img)) + rela
    img += b'\0' * (0x2000 - len(img))
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'dlsym.so')
        open(so, 'wb').write(img)

        def run(*extra):
            r = subprocess.run(
                [sys.executable, os.path.join(HERE, 'so_emulator.py'), so] + list(extra),
                capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, f'exit {r.returncode}: {r.stderr}\n{r.stdout}'
            return json.loads(r.stdout)

        out = run('--fn', '0x1000', '--arg', 'x1=0x1081')
        got = int(out['return'], 16)
        assert 0x600000008000 <= got < 0x600000010000, \
            f'libc name must bind to an upper-STUB-half slot, got 0x{got:x}'
        out = run('--fn', '0x1000', '--arg', 'x1=0x109a')
        assert int(out['return'], 16) == 0, 'unknown name must fail honestly (0)'
        out = run('--fn', '0x1000', '--arg', 'x1=0x108e')
        assert int(out['return'], 16) == 0x1060, 'self-export must win over the namespace'
        buf = os.path.join(td, 'prop.bin')
        out = run('--fn', '0x1020', '--arg', 'x1=0x10c6',
                  '--dump-mem', '0x1500:3:' + buf)
        assert int(out['return'], 16) == 2, f'prop len expected 2, got {out["return"]}'
        assert open(buf, 'rb').read() == b'30\0', 'property value mismatch'
        print('so_emulator dlsym OK: libc names bind to namespace slots, '
              'self-export wins, unknown fails to 0, property answered')


def test_so_emulator_libc_surface():
    """r32: the emulated libc surface must answer value-returning calls with
    real semantics — a silent 0 steers shell control flow (Battle-3: the VMP
    environment gate does atoi(sdk) and dispatches on it).

    Synthetic .so imports six names through JUMP_SLOTs and chains six tiny
    fns in ONE emulated process:
      atoi("  -42") -> -42 (sign/whitespace parse, not 0)
      strstr("hello world","world") -> haystack+6
      strtok("a,,b", ",") twice -> second token at buf+3 (stateful)
      sscanf("7b-1f","%x-%x",&a,&b) -> 2 conversions, stores 0x7b/0x1f
      memset(buf, 0xAB, 4) -> dest, bytes written (C arg order — r32 latent fix)
      not_a_libc_fn() -> 0, and the call is COUNTED in unbound_imports
        (unknown names must be visible, never anonymously silent)
    """
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print('SKIP so_emulator libc surface (unicorn not installed — unavailable semantics)')
        return
    eh = bytearray(64)
    eh[0:4] = b'\x7fELF'
    eh[4] = 2
    eh[5] = 1
    eh[6] = 1
    eh[16:18] = struct.pack('<H', 3)
    eh[18:20] = struct.pack('<H', 183)
    struct.pack_into('<Q', eh, 0x20, 64)
    struct.pack_into('<H', eh, 0x34, 64)
    struct.pack_into('<H', eh, 0x36, 56)
    struct.pack_into('<H', eh, 0x38, 2)

    ph = bytearray(56 * 2)
    struct.pack_into('<I', ph, 0, 1)         # PT_LOAD
    struct.pack_into('<Q', ph, 8, 0x1000)
    struct.pack_into('<Q', ph, 16, 0x1000)
    struct.pack_into('<Q', ph, 32, 0x1000)
    struct.pack_into('<Q', ph, 40, 0x1000)
    struct.pack_into('<I', ph, 56, 2)        # PT_DYNAMIC
    struct.pack_into('<Q', ph, 56 + 8, 0x100)
    struct.pack_into('<Q', ph, 56 + 32, 9 * 16)
    dyn = b''.join(struct.pack('<QQ', t, v) for t, v in (
        (4, 0x12c0),      # DT_HASH
        (5, 0x1180),      # DT_STRTAB
        (6, 0x1200),      # DT_SYMTAB
        (11, 24),         # DT_SYMENT
        (10, 0x100),      # DT_STRSZ
        (23, 0x1300),     # DT_JMPREL
        (2, 6 * 24),      # DT_PLTRELSZ
        (20, 7),          # DT_PLTREL = RELA
        (0, 0),           # DT_NULL
    ))
    strs = (b'\0' + b'atoi\0' + b'strstr\0' + b'strtok\0' + b'sscanf\0'
            + b'memset\0' + b'not_a_libc_fn\0')
    # strtab offsets: atoi=1, strstr=6, strtok=0xd, sscanf=0x14, memset=0x1b,
    #                 not_a_libc_fn=0x22
    names = ['atoi', 'strstr', 'strtok', 'sscanf', 'memset', 'not_a_libc_fn']
    offs = [1, 6, 0xd, 0x14, 0x1b, 0x22]
    sym = b'\0' * 24
    for no in offs:
        sym += struct.pack('<IBBHQQ', no, 0x12, 0, 0, 0, 0)
    hasht = struct.pack('<IIIIIIIII', 1, 7, 1, 0, 0, 0, 0, 0, 0)
    rela = b''.join(struct.pack('<QQq', 0x1400 + 8 * k, ((k + 1) << 32) | 1026, 0)
                    for k in range(6))
    STP, LDP, RET, BLR = 0xA9BE7BFD, 0xA8C27BFD, 0xD65F03C0, 0xD63F0100

    def words(*ws):
        return b''.join(struct.pack('<I', w) for w in ws)

    def movz(rd, imm):
        return 0xD2800000 | (imm << 5) | rd

    # fn bodies (each ends with the harness-compatible epilogue)
    fn_atoi = words(STP, movz(0, 0x1100), movz(9, 0x1400), 0xF9400128, BLR, LDP, RET)
    fn_strstr = words(STP, movz(0, 0x1110), movz(1, 0x1120), movz(9, 0x1408),
                      0xF9400128, BLR, LDP, RET)
    fn_strtok = words(STP, movz(0, 0x1130), movz(1, 0x1140), movz(9, 0x1410),
                      0xF9400128, BLR, movz(0, 0), movz(1, 0x1140),
                      0xF9400128, BLR, LDP, RET)
    fn_sscanf = words(STP, movz(0, 0x1150), movz(1, 0x1160), movz(2, 0x1500),
                      movz(3, 0x1504), movz(9, 0x1418), 0xF9400128, BLR, LDP, RET)
    fn_memset = words(STP, movz(0, 0x1600), movz(1, 0xAB), movz(2, 4),
                      movz(9, 0x1420), 0xF9400128, BLR, LDP, RET)
    fn_unbound = words(STP, movz(9, 0x1428), 0xF9400128, BLR, LDP, RET)
    fns = ((0x1000, fn_atoi), (0x1020, fn_strstr), (0x1040, fn_strtok),
           (0x1070, fn_sscanf), (0x10a0, fn_memset), (0x10d0, fn_unbound))
    strings = ((0x1100, b'  -42\0'), (0x1110, b'hello world\0'), (0x1120, b'world\0'),
               (0x1130, b'a,,b\0'), (0x1140, b',\0'), (0x1150, b'7b-1f\0'),
               (0x1160, b'%x-%x\0'))
    img = bytes(eh) + bytes(ph)
    img += b'\0' * (0x100 - len(img)) + dyn
    img += b'\0' * (0x1000 - len(img))
    for va, body in fns:
        img += b'\0' * (va - len(img)) + body
    for va, s in strings:
        img += b'\0' * (va - len(img)) + s
    img += b'\0' * (0x1180 - len(img)) + strs
    img += b'\0' * (0x1200 - len(img)) + sym
    img += b'\0' * (0x12c0 - len(img)) + hasht
    img += b'\0' * (0x1300 - len(img)) + rela
    img += b'\0' * (0x2000 - len(img))
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'libc.so')
        open(so, 'wb').write(img)
        a_out = os.path.join(td, 'a.bin')
        m_out = os.path.join(td, 'm.bin')
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'so_emulator.py'), so,
             '--no-init',
             '--chain', ','.join('0x%x' % va for va, _ in fns),
             '--dump-mem', '0x1500:8:' + a_out,
             '--dump-mem', '0x1600:4:' + m_out],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'exit {r.returncode}: {r.stderr}\n{r.stdout}'
        out = json.loads(r.stdout)
        ret = [int(v, 16) for v in out['chain_returns']]
        assert ret[0] == (1 << 64) - 42, f'atoi("  -42") must be -42, got {ret[0]:#x}'
        assert ret[1] == 0x1110 + 6, f'strstr hit must point at "world", got {ret[1]:#x}'
        assert ret[2] == 0x1130 + 3, f'second strtok token must be "b", got {ret[2]:#x}'
        assert ret[3] == 2, f'sscanf must convert twice, got {ret[3]}'
        assert ret[4] == 0x1600, f'memset must return dest, got {ret[4]:#x}'
        assert ret[5] == 0, f'unknown import must fail honestly to 0, got {ret[5]:#x}'
        assert open(a_out, 'rb').read() == struct.pack('<II', 0x7B, 0x1F), \
            'sscanf stores mismatch'
        assert open(m_out, 'rb').read() == b'\xAB' * 4, \
            'memset C arg order violated (r32 latent fix regressed)'
        assert out.get('unbound_imports', {}).get('not_a_libc_fn') == 1, \
            f'unbound import call must be counted, got {out.get("unbound_imports")}'
        print('so_emulator libc surface OK: atoi/strstr/strtok/sscanf real semantics, '
              'memset C order, unbound imports counted')


def test_rc4_vector():
    sys.path.insert(0, HERE)
    import importlib.util
    spec = importlib.util.spec_from_file_location('crypto_recon', os.path.join(HERE, 'crypto_recon.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # RFC 6230 test vector: key "Key", plaintext "Plaintext" -> BBF316E8D940AF0AD3
    ks = mod.rc4_keystream(b'Key', 9, stride=1, seed_i=0, seed_j=0)
    ct = bytes(a ^ b for a, b in zip(b'Plaintext', ks))
    expected = bytes.fromhex('BBF316E8D940AF0AD3')
    assert ct == expected, f'RC4 vector mismatch: {ct.hex()} != {expected.hex()}'
    print('crypto_recon rc4_keystream OK: RFC 6230 vector matches')


def test_recon_smoke():
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, 'blob.bin')
        # xorshift64* deterministic bytes — high entropy, all-unique blocks
        s = 0x12345678
        blob = bytearray()
        for _ in range(64 * 1024):
            s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
            s ^= s >> 7
            s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
            blob.append((s * 0x2545F4914F6CDD1D >> 56) & 0xFF)
        open(f, 'wb').write(bytes(blob))
        r = subprocess.run([sys.executable, os.path.join(HERE, 'crypto_recon.py'), 'ecb', f],
                           capture_output=True, text=True, timeout=60)
        assert 'all unique' in r.stdout, r.stdout
        print('crypto_recon ecb OK: PRNG blob fingerprinted as stream-cipher profile')


def build_minimal_arm32_elf() -> bytes:
    """Synthetic ELF32 little-endian ARM: header + PT_LOAD(phdr32) + code page.

    Code (ARM mode): mov r0, #0x12 ; bx lr — asserts on 'mov' + 'bx'.
    """
    import struct as _s
    eh = bytearray(52)
    eh[0:4] = b'\x7fELF'
    eh[4] = 1  # ELF32
    eh[5] = 1  # LE
    eh[6] = 1  # EV_CURRENT
    _s.pack_into('<H', eh, 16, 3)    # ET_DYN
    _s.pack_into('<H', eh, 18, 40)   # EM_ARM
    _s.pack_into('<I', eh, 0x1C, 52)  # e_phoff
    _s.pack_into('<H', eh, 0x2A, 32)  # e_phentsize (Elf32_Phdr)
    _s.pack_into('<H', eh, 0x2C, 1)   # e_phnum
    ph = bytearray(32)
    _s.pack_into('<I', ph, 0, 1)      # PT_LOAD
    _s.pack_into('<I', ph, 4, 0x1000)  # p_offset
    _s.pack_into('<I', ph, 8, 0x1000)  # p_vaddr
    _s.pack_into('<I', ph, 16, 0x100)  # p_filesz
    _s.pack_into('<I', ph, 20, 0x100)  # p_memsz
    code = _s.pack('<I', 0xE3A00012) + _s.pack('<I', 0xE12FFF1E)  # mov r0,#0x12 ; bx lr
    out = bytes(eh) + bytes(ph)
    out += b'\0' * (0x1000 - len(out))
    out += code + b'\0' * (0x100 - len(code))
    return out


def test_disasm():
    try:
        import capstone  # noqa: F401
    except ImportError:
        print('SKIP disasm (capstone not installed — unavailable semantics)')
        return
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'synthetic.so')
        open(so, 'wb').write(build_minimal_arm64_elf())
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'disasm.py'), so, '--fn', '0x1000', '--len', '0x10'],
            capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'disasm exit {r.returncode}: {r.stderr}'
        assert 'mov' in r.stdout and 'ret' in r.stdout, r.stdout  # capstone renders movz as mov alias
        print('disasm OK: synthetic fn stream contains mov + ret')
        # ELF32 ARM path (Battle-1: half the shell libs are 32-bit — read side must cover them)
        so32 = os.path.join(td, 'synthetic32.so')
        open(so32, 'wb').write(build_minimal_arm32_elf())
        r2 = subprocess.run(
            [sys.executable, os.path.join(HERE, 'disasm.py'), so32, '--fn', '0x1000', '--len', '0x10'],
            capture_output=True, text=True, timeout=60)
        assert r2.returncode == 0, f'disasm32 exit {r2.returncode}: {r2.stderr}'
        assert 'mov' in r2.stdout and 'bx' in r2.stdout, r2.stdout
        print('disasm OK: ELF32 ARM stream contains mov + bx lr')


def build_synthetic_signed_apk(cert_der: bytes) -> bytes:
    """Synthetic APK: minimal zip with a synthetic v2 APK Signing Block before the CD.
    Layout mirrors the real block: [u64 size][pairs: [u64 len][u32 id][value]...][u64 size][16B magic],
    with size = len(pairs) + 24 (covers the trailing size field + magic)."""
    def u32(v): return struct.pack('<I', v)
    def u64(v): return struct.pack('<Q', v)
    # v2 value 三层长度前缀（corpus 原包逐字段实证 1320 = 4+1316 = 4+[4+1312]）：
    #   val = [signers_len][ [signer_len][ [sd_len][ [digests_len][] [certs_len][certs] ] ] ]
    #   —— 每个 _len 字段 = 其后内容净长（不含自身 4B）
    cert_entry = u32(len(cert_der)) + cert_der
    certs = u32(len(cert_entry)) + cert_entry
    sd = u32(0) + certs
    signer = u32(len(sd)) + sd
    signer_entry = u32(len(signer)) + signer
    val = u32(len(signer_entry)) + signer_entry
    pair = u64(4 + len(val)) + u32(0x7109871A) + val  # ln = id(4B) + value
    size = len(pair) + 24
    block = u64(size) + pair + u64(size) + b'APK Sig Block 42'
    import zipfile, io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
    zbytes = buf.getvalue()
    cd_off = zbytes.rfind(b'PK\x01\x02')
    assert cd_off > 0
    out = zbytes[:cd_off] + block + zbytes[cd_off:]
    # EOCD 的 CD offset 字段必须前移 len(block)（真实签名 APK 由工具链维护此字段）
    eocd = out.rfind(b'PK\x05\x06')
    assert eocd > 0
    return out[:eocd + 16] + struct.pack('<I', cd_off + len(block)) + out[eocd + 20:]


def test_sigx():
    """sigx.py: synthetic APK + synthetic signing block -> DER round-trip (r11 tool)."""
    sys.path.insert(0, HERE)
    import importlib.util
    spec = importlib.util.spec_from_file_location('sigx', os.path.join(HERE, 'sigx.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # synthetic cert DER: minimal X.509-ish SEQUENCE head + deterministic payload
    cert = bytes.fromhex('3082010a') + bytes((i * 7 + 3) & 0xFF for i in range(256))
    apk_bytes = build_synthetic_signed_apk(cert)
    with tempfile.TemporaryDirectory() as td:
        apk = os.path.join(td, 'synthetic.apk')
        open(apk, 'wb').write(apk_bytes)
        out = os.path.join(td, 'sigs')
        r = subprocess.run([sys.executable, os.path.join(HERE, 'sigx.py'), apk, '--out', out],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'sigx exit {r.returncode}: {r.stderr}'
        got = open(os.path.join(out, 'cert_1.der'), 'rb').read()
        assert got == cert, f'DER round-trip mismatch: {len(got)}B vs {len(cert)}B'
        print('sigx OK: synthetic signing block -> DER round-trip')


def test_sm4recon():
    """sm4recon.py: GB/T 32907 Appendix-A vector + CFB round-trip + scan hit (r12 tool)."""
    sys.path.insert(0, HERE)
    import importlib.util
    spec = importlib.util.spec_from_file_location('sm4recon', os.path.join(HERE, 'sm4recon.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    key = bytes.fromhex('0123456789abcdeffedcba9876543210')
    rk = mod.rk_standard(key)
    out = mod.sm4_block(rk, key)
    expected = bytes.fromhex('681edf34d206965e86b3e94f536e4246')
    assert out == expected, f'SM4 vector mismatch: {out.hex()}'
    print('sm4recon OK: GB/T 32907 Appendix-A vector matches')
    # CFB round-trip：encrypt（feedback 走输出）→ decrypt（feedback 走输入）== 明文
    plain = bytes((i * 31 + 7) & 0xFF for i in range(64))
    cipher = mod.cfb_encrypt(rk, plain)
    assert mod.cfb_crypt(cipher, 0, 64, rk) == plain, 'CFB round-trip failed'
    print('sm4recon OK: CFB round-trip')
    # r15: nonzero IV — the IV is a call-site fact, not a constant. Round-trip
    # with an explicit IV, then scan with the matching block-1 constant E(IV).
    iv = bytes(range(16))
    cipher_iv = mod.cfb_encrypt(rk, plain, iv)
    assert mod.cfb_crypt(cipher_iv, 0, 64, rk, iv) == plain, 'CFB nonzero-IV round-trip failed'
    print('sm4recon OK: CFB round-trip with nonzero IV')
    # scan：把合成材料头藏进随机海洋 → form=material 必须命中
    import struct as _s
    mat = bytearray(16)
    _s.pack_into('<h', mat, 6, 32)     # keylen = 32
    _s.pack_into('<H', mat, 8, 1)      # flag
    mat[0xe] = 8                       # shift
    carrier = bytearray()
    s = 0x1234
    for _ in range(2048):
        s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
        s ^= s >> 7
        s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
        carrier.append((s * 0x2545F4914F6CDD1D >> 56) & 0xFF)
    off = 777
    carrier[off:off+16] = bytes(a ^ b for a, b in zip(mat, mod.sm4_block(rk, b'\0'*16)))
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, 'carrier.bin')
        open(f, 'wb').write(bytes(carrier))
        rkf = os.path.join(td, 'rk.bin')
        open(rkf, 'wb').write(struct.pack('<32I', *rk))
        r = subprocess.run([sys.executable, os.path.join(HERE, 'sm4recon.py'), 'scan', f,
                            '--rk', rkf, '--form', 'material', '--limit', '50'],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'sm4recon scan exit {r.returncode}: {r.stderr}'
        # r17: corrected s16-keylen lattice is weaker (honest semantics) -> more FPs;
        # the planted offset must still be among the printed hits.
        assert 'material' in r.stdout and '0x309' in r.stdout, r.stdout  # 777 = 0x309
        print('sm4recon OK: material-form scan hits the planted offset')
        # scan --iv：block-1 常量 = E(IV)（r15：IV 是调用现场事实，扫描器必须参数化）
        carrier_iv = bytearray(carrier)
        carrier_iv[off:off+16] = bytes(a ^ b for a, b in zip(mat, mod.sm4_block(rk, iv)))
        f_iv = os.path.join(td, 'carrier_iv.bin')
        open(f_iv, 'wb').write(bytes(carrier_iv))
        r = subprocess.run([sys.executable, os.path.join(HERE, 'sm4recon.py'), 'scan', f_iv,
                            '--rk', rkf, '--iv', iv.hex(), '--form', 'material', '--limit', '50'],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f'sm4recon scan --iv exit {r.returncode}: {r.stderr}'
        assert 'material' in r.stdout and '0x309' in r.stdout, r.stdout
        print('sm4recon OK: --iv scan hits the planted offset with E(IV) block-1')


def test_elfrecon():
    """elfrecon: synthetic stripped-magic ELF scan + dynsym backtracking recovery.

    Fixture A: a 60-byte magic-stripped aarch64 ET_DYN header planted at a PRNG
    ocean offset — `scan` must report exactly that offset and the fields we set.
    Fixture B: an Elf64_Sym table (3 defined FUNC + 1 UND import) before a
    .dynstr (with foreign metadata between) — `symbols --strtab-at` must recover
    all 4 names/vals through the slack backtracking route.
    """
    import struct
    # ---- fixture A: stripped-magic ELF header
    hdr = bytearray(60)
    hdr[0] = 2          # EI_CLASS = 64-bit
    hdr[1] = 1          # EI_DATA = LE
    hdr[2] = 1          # EI_VERSION
    struct.pack_into('<HH', hdr, 12, 3, 0xB7)       # e_type=ET_DYN, e_machine=aarch64
    struct.pack_into('<I', hdr, 16, 1)              # e_version
    struct.pack_into('<QQ', hdr, 20, 0x31fe0, 0x40)  # e_entry, e_phoff
    struct.pack_into('<HHHHHH', hdr, 48, 0x40, 56, 4, 64, 8, 7)  # ehsize..shstrndx
    ocean = bytearray()
    s = 0xbeef
    for _ in range(8192):
        s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
        s ^= s >> 7
        s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
        ocean.append((s * 0x2545F4914F6CDD1D >> 56) & 0xFF)
    plant = 1234
    blob = bytes(ocean[:plant]) + bytes(hdr) + bytes(ocean[plant:]) + bytes(hdr)  # one at tail too
    with tempfile.TemporaryDirectory() as td:
        fa = os.path.join(td, 'ocean.bin')
        open(fa, 'wb').write(blob)
        r = subprocess.run([sys.executable, os.path.join(HERE, 'elfrecon.py'), 'scan', fa],
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f'scan exit {r.returncode}: {r.stderr}'
        assert '0x%08x' % plant in r.stdout and 'stripped' in r.stdout and 'aarch64' in r.stdout, r.stdout
        assert '0x%08x' % (len(blob) - 60) in r.stdout, r.stdout  # tail hit too
        print('elfrecon scan OK: stripped-magic ELF found at planted + tail offsets')
    # ---- fixture B: dynsym backtrack through slack
    strtab = b'\x00'
    names = []
    for nm in (b'JNI_OnLoad', b'parse_entry', b'read_bits', b'lseek'):
        names.append(len(strtab))
        strtab += nm + b'\x00'
    symtab = bytearray()
    for st_name, val in zip(names, (0x40, 0x80, 0xc0, 0)):
        symtab += struct.pack('<IBBHQQ', st_name, (1 << 4) | 2, 0, 0 if val == 0 else 7, val, 64)
    pad = b'\xcc' * 16  # foreign metadata between symtab end and strtab
    fb = bytes(symtab) + pad + strtab
    with tempfile.TemporaryDirectory() as td:
        fbb = os.path.join(td, 'symblob.bin')
        open(fbb, 'wb').write(fb)
        strtab_at = len(symtab) + len(pad)
        r = subprocess.run([sys.executable, os.path.join(HERE, 'elfrecon.py'), 'symbols', fbb,
                            '--strtab-at', str(strtab_at)], capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f'symbols exit {r.returncode}: {r.stderr}'
        for nm in ('JNI_OnLoad', 'parse_entry', 'read_bits', 'lseek'):
            assert nm in r.stdout, r.stdout
        assert 'val=0x000000c0' in r.stdout and 'val=0x00000040' in r.stdout, r.stdout
        print('elfrecon symbols OK: 4-entry dynsym recovered through 16B slack (backtrack route)')


def _build_synthetic_axml():
    """A minimal AXML: string pool + one <application> with a stub android:name.
    Layout: file hdr | string pool | start elem (2 attrs) | end elem."""
    import struct as _s

    def _u16(v):
        return _s.pack('<H', v)

    def _u32(v):
        return _s.pack('<I', v)

    strings = ['application', 'name', 'com.stub.StubApp', 'allowBackup']
    # string pool chunk: hdr(8) + count/styleCount/flags/stringsStart/stylesStart (20)
    offsets = []
    data = b''
    for sstr in strings:
        enc = _u16(len(sstr)) + sstr.encode('utf-16-le') + b'\x00\x00'
        offsets.append(len(data))
        data += enc
    strings_start = 28 + 4 * len(strings)
    pool = (_u16(0x0001) + _u16(28) + _u32(0)  # csize patched below
            + _u32(len(strings)) + _u32(0) + _u32(0) + _u32(strings_start) + _u32(0)
            + b''.join(_u32(o) for o in offsets) + data)
    pool = bytearray(pool)
    _s.pack_into('<I', pool, 4, len(pool))
    pool = bytes(pool)
    # start element: headerSize=16, attrStart=20, attrSize=20, 2 attrs
    # attrs: name="com.stub.StubApp" (idx 1/2), allowBackup (idx 3 raw=-1 data=0)
    a1 = _u32(0xFFFFFFFF) + _u32(1) + _u32(2) + _u16(8) + bytes([0, 0x03]) + _u32(2)
    a2 = _u32(0xFFFFFFFF) + _u32(3) + _u32(0xFFFFFFFF) + _u16(8) + bytes([0, 0x12]) + _u32(0)
    attrs = a1 + a2
    body = (_u32(1) + _u32(0xFFFFFFFF)   # line, comment
            + _u32(0xFFFFFFFF) + _u32(0)  # ns=-1, name=0 ('application')
            + _u16(20) + _u16(20) + _u16(2) + _u16(0) + _u16(0) + _u16(0)  # attrExt
            + attrs)
    se = _u16(0x0102) + _u16(16) + _u32(0) + body  # size patched below
    se = bytearray(se)
    _s.pack_into('<I', se, 4, len(se))
    se = bytes(se)
    ee = _u16(0x0103) + _u16(16) + _u32(24) + _u32(1) + _u32(0xFFFFFFFF) + _u32(0xFFFFFFFF)
    total = 8 + len(pool) + len(se) + len(ee)
    hdr = _u16(0x0003) + _u16(8) + _u32(total)
    return hdr + pool + se + ee


def _build_synthetic_axml_dual():
    """A minimal AXML: string pool + one <application> carrying BOTH launch
    attributes (android:name + android:appComponentFactory) whose classes live
    in a generic non-com namespace, plus an allowBackup sibling.
    Layout: file hdr | string pool | start elem (3 attrs) | end elem."""
    import struct as _s

    def _u16(v):
        return _s.pack('<H', v)

    def _u32(v):
        return _s.pack('<I', v)

    strings = ['application', 'name', 'x.y.z.Wrapper', 'allowBackup',
               'appComponentFactory', 'x.y.z.Factory']
    offsets = []
    data = b''
    for sstr in strings:
        enc = _u16(len(sstr)) + sstr.encode('utf-16-le') + b'\x00\x00'
        offsets.append(len(data))
        data += enc
    strings_start = 28 + 4 * len(strings)
    pool = (_u16(0x0001) + _u16(28) + _u32(0)  # csize patched below
            + _u32(len(strings)) + _u32(0) + _u32(0) + _u32(strings_start) + _u32(0)
            + b''.join(_u32(o) for o in offsets) + data)
    pool = bytearray(pool)
    _s.pack_into('<I', pool, 4, len(pool))
    pool = bytes(pool)
    # attrs: name="x.y.z.Wrapper" (idx 1/2), allowBackup (idx 3 raw=-1 data=0),
    # appComponentFactory="x.y.z.Factory" (idx 4/5)
    a1 = _u32(0xFFFFFFFF) + _u32(1) + _u32(2) + _u16(8) + bytes([0, 0x03]) + _u32(2)
    a2 = _u32(0xFFFFFFFF) + _u32(3) + _u32(0xFFFFFFFF) + _u16(8) + bytes([0, 0x12]) + _u32(0)
    a3 = _u32(0xFFFFFFFF) + _u32(4) + _u32(5) + _u16(8) + bytes([0, 0x03]) + _u32(5)
    attrs = a1 + a2 + a3
    body = (_u32(1) + _u32(0xFFFFFFFF)   # line, comment
            + _u32(0xFFFFFFFF) + _u32(0)  # ns=-1, name=0 ('application')
            + _u16(20) + _u16(20) + _u16(3) + _u16(0) + _u16(0) + _u16(0)  # attrExt
            + attrs)
    se = _u16(0x0102) + _u16(16) + _u32(0) + body  # size patched below
    se = bytearray(se)
    _s.pack_into('<I', se, 4, len(se))
    se = bytes(se)
    ee = _u16(0x0103) + _u16(16) + _u32(24) + _u32(1) + _u32(0xFFFFFFFF) + _u32(0xFFFFFFFF)
    total = 8 + len(pool) + len(se) + len(ee)
    hdr = _u16(0x0003) + _u16(8) + _u32(total)
    return hdr + pool + se + ee


def _build_synthetic_axml_utf8():
    """Same skeleton as _build_synthetic_axml but the string pool is UTF-8
    (flags=0x100, aapt2's default output) — the live tosks target's shape that
    blinded the surgery: every string decoded as garbage, so the application
    element was never even named."""
    import struct as _s

    def _u16(v):
        return _s.pack('<H', v)

    def _u32(v):
        return _s.pack('<I', v)

    strings = ['application', 'name', 'com.stub.StubApp', 'allowBackup']
    offsets = []
    data = b''
    for sstr in strings:
        raw = sstr.encode('utf-8')
        # char-count prefix then byte-count prefix (short u8 form each)
        enc = bytes([len(sstr)]) + bytes([len(raw)]) + raw + b'\x00'
        offsets.append(len(data))
        data += enc
    strings_start = 28 + 4 * len(strings)
    pool = (_u16(0x0001) + _u16(28) + _u32(0)  # csize patched below
            + _u32(len(strings)) + _u32(0) + _u32(0x100) + _u32(strings_start) + _u32(0)
            + b''.join(_u32(o) for o in offsets) + data)
    pool = bytearray(pool)
    _s.pack_into('<I', pool, 4, len(pool))
    pool = bytes(pool)
    a1 = _u32(0xFFFFFFFF) + _u32(1) + _u32(2) + _u16(8) + bytes([0, 0x03]) + _u32(2)
    a2 = _u32(0xFFFFFFFF) + _u32(3) + _u32(0xFFFFFFFF) + _u16(8) + bytes([0, 0x12]) + _u32(0)
    attrs = a1 + a2
    body = (_u32(1) + _u32(0xFFFFFFFF)   # line, comment
            + _u32(0xFFFFFFFF) + _u32(0)  # ns=-1, name=0 ('application')
            + _u16(20) + _u16(20) + _u16(2) + _u16(0) + _u16(0) + _u16(0)  # attrExt
            + attrs)
    se = _u16(0x0102) + _u16(16) + _u32(0) + body  # size patched below
    se = bytearray(se)
    _s.pack_into('<I', se, 4, len(se))
    se = bytes(se)
    ee = _u16(0x0103) + _u16(16) + _u32(24) + _u32(1) + _u32(0xFFFFFFFF) + _u32(0xFFFFFFFF)
    total = 8 + len(pool) + len(se) + len(ee)
    hdr = _u16(0x0003) + _u16(8) + _u32(total)
    return hdr + pool + se + ee


def _build_synthetic_axml_meta():
    """A minimal AXML: <application> hosting four <meta-data> elements —
    two dead startup initializers (value='androidx.startup', class ships
    nowhere), one live initializer (ProfileInstallerInitializer), and one
    third-party key-value meta-data with a different value (must never be
    touched). All elements are empty (start+end chunk pairs), UTF-16 pool."""
    import struct as _s

    def _u16(v):
        return _s.pack('<H', v)

    def _u32(v):
        return _s.pack('<I', v)

    strings = ['application', 'meta-data', 'name', 'value',
               'androidx.startup',
               'androidx.emoji2.text.EmojiCompatInitializer',
               'androidx.lifecycle.ProcessLifecycleInitializer',
               'androidx.profileinstaller.ProfileInstallerInitializer',
               'third.party.SOME_KEY', 'other.value']
    offsets = []
    data = b''
    for sstr in strings:
        enc = _u16(len(sstr)) + sstr.encode('utf-16-le') + b'\x00\x00'
        offsets.append(len(data))
        data += enc
    strings_start = 28 + 4 * len(strings)
    pool = (_u16(0x0001) + _u16(28) + _u32(0)
            + _u32(len(strings)) + _u32(0) + _u32(0) + _u32(strings_start) + _u32(0)
            + b''.join(_u32(o) for o in offsets) + data)
    pool = bytearray(pool)
    _s.pack_into('<I', pool, 4, len(pool))
    pool = bytes(pool)

    def start_elem(name_idx, attrs):
        # attrs: [(name_idx, raw_idx)]
        body = (_u32(1) + _u32(0xFFFFFFFF)
                + _u32(0xFFFFFFFF) + _u32(name_idx)
                + _u16(20) + _u16(20) + _u16(len(attrs))
                + _u16(0) + _u16(0) + _u16(0))
        for (ni, ri) in attrs:
            body += (_u32(0xFFFFFFFF) + _u32(ni) + _u32(ri)
                     + _u16(8) + bytes([0, 0x03]) + _u32(ri))
        se = _u16(0x0102) + _u16(16) + _u32(0) + body
        se = bytearray(se)
        _s.pack_into('<I', se, 4, len(se))
        return bytes(se)

    def end_elem(name_idx):
        return (_u16(0x0103) + _u16(16) + _u32(24)
                + _u32(1) + _u32(0xFFFFFFFF)          # line, comment
                + _u32(0xFFFFFFFF) + _u32(name_idx))  # ns, name

    body = start_elem(0, [])  # <application>
    # meta-data: (name_idx, value_idx)
    for (ni, vi) in [(5, 4), (7, 4), (6, 4), (8, 9)]:
        body += start_elem(1, [(2, ni), (3, vi)])
        body += end_elem(1)
    body += end_elem(0)  # </application>
    total = 8 + len(pool) + len(body)
    hdr = _u16(0x0003) + _u16(8) + _u32(total)
    return hdr + pool + body


def _build_mini_arsc():
    """A minimal but structurally real resources.arsc: one package (id 127)
    with 12 type names (index 12 == 'string', the walker resolves
    types[tid-1]), a 2-key key pool, and ONE type chunk of type 'string' with
    44 entries whose 44th (0x2b) is named 'androidx_startup' — the exact
    shape the live target's arsc presented for the B1 R-string verdict."""
    import struct as _s

    def _u16(v):
        return _s.pack('<H', v)

    def _u32(v):
        return _s.pack('<I', v)

    def pool_of(strs):
        offsets = []
        data = b''
        for s in strs:
            enc = bytes([len(s)]) + bytes([len(s.encode('utf-8'))]) + s.encode('utf-8') + b'\x00'
            offsets.append(len(data))
            data += enc
        strings_start = 28 + 4 * len(strs)
        p = (_u16(0x0001) + _u16(28) + _u32(0)
             + _u32(len(strs)) + _u32(0) + _u32(0x100) + _u32(strings_start) + _u32(0)
             + b''.join(_u32(o) for o in offsets) + data)
        p = bytearray(p)
        _s.pack_into('<I', p, 4, len(p))
        return bytes(p)

    type_pool = pool_of(['anim', 'attr', 'bool', 'color', 'dimen', 'drawable',
                         'id', 'integer', 'interpolator', 'layout', 'mipmap',
                         'string'])
    key_pool = pool_of(['dummy', 'androidx_startup'])
    # package header (DEVICE-VERIFIED layout, the live target's arsc):
    # 8 chunk + 4 id + 256 name -> typeStrings field @+268, keyStrings @+276,
    # headerSize = 288 and both pools sit right at it
    pkg_hsize = 288
    type_strings = pkg_hsize
    key_strings = pkg_hsize + len(type_pool)
    # one type chunk: string (tid=12), 44 entries, entry 0x2b is the target
    n = 44
    entries_start = 20 + n * 4
    entries = b''.join(_s.pack('<HHI', 8, 0, 1 if i == 43 else 0) for i in range(n))
    offsets = b''.join(_u32(i * 8) for i in range(n))
    tchunk = (_u16(0x0201) + _u16(20) + _u32(0)  # csize patched
              + bytes([12, 0]) + _u16(0)          # id=12, res0, res1
              + _u32(n) + _u32(entries_start)
              + offsets + entries)
    tchunk = bytearray(tchunk)
    _s.pack_into('<I', tchunk, 4, len(tchunk))
    tchunk = bytes(tchunk)
    pkg_payload = type_pool + key_pool + tchunk
    pkg = (_u16(0x0200) + _u16(pkg_hsize) + _u32(0)
           + _u32(127) + b'\x00' * 256
           + _u32(type_strings) + _u32(0)
           + _u32(key_strings) + _u32(0)
           + b'\x00' * 4          # pad the header to its 288-byte hsize
           + pkg_payload)
    pkg = bytearray(pkg)
    _s.pack_into('<I', pkg, 4, len(pkg))
    pkg = bytes(pkg)
    total = 12 + len(pkg)
    return (_u16(0x0002) + _u16(12) + _u32(total) + _u32(1) + pkg)


def test_repair_pipeline():
    """The repair pipeline (r30): AXML surgery + the v2 sign round-trip +
    the dexclean classification on a synthetic DEX — all synthetic, zero-sample."""
    sys.path.insert(0, HERE)
    import repair
    import sign2
    import dexclean
    import io
    import zipfile as zf

    # --- A. the manifest surgery on a synthetic AXML
    axml = _build_synthetic_axml()
    surgery = repair.find_manifest_surgery(axml, None)
    assert surgery, 'surgery point not found in the synthetic AXML'
    assert len(surgery) == 1 and surgery[0][5] == 'com.stub.StubApp', surgery
    fixed = repair.apply_surgery(axml, surgery)
    from axmltool import Axml
    ax2 = Axml(fixed)
    app = [n for n in ax2.tree if n['name'] == 'application'][0]
    assert all(a['name'] != 'name' for a in app['attrs']), 'stub attr still present'
    assert any(a['name'] == 'allowBackup' for a in app['attrs']), 'sibling attr lost'
    print('repair pipeline OK: synthetic manifest surgery (stub attr removed, siblings kept)')

    # --- A2. prefix-agnostic wrapper detection + appComponentFactory + multi-removal.
    # A wrapper need not live in a com.* namespace, and packers also hijack
    # android:appComponentFactory (API 28+) — BOTH launch attributes must go
    # when their classes are absent from the shipped dex set.
    axml2 = _build_synthetic_axml_dual()
    surgery2 = repair.find_manifest_surgery(axml2, {'com.example.Real'})
    assert len(surgery2) == 2, surgery2
    assert {(h[4], h[5]) for h in surgery2} == {
        ('name', 'x.y.z.Wrapper'), ('appComponentFactory', 'x.y.z.Factory')}, surgery2
    fixed2 = repair.apply_surgery(axml2, surgery2)
    ax3 = Axml(fixed2)
    app2 = [n for n in ax3.tree if n['name'] == 'application'][0]
    assert all(a['name'] not in ('name', 'appComponentFactory')
               for a in app2['attrs']), 'wrapper attrs still present'
    assert any(a['name'] == 'allowBackup' for a in app2['attrs']), 'sibling attr lost'
    # negative control: classes that ARE shipped must never be touched
    surgery3 = repair.find_manifest_surgery(axml2, {'x.y.z.Wrapper', 'x.y.z.Factory'})
    assert surgery3 == [], surgery3
    # A2b. presence outvotes the name heuristic (NP9 resource-encryption
    # verdict 2026-12-31): a launch attr whose value matches a WRAPPER
    # PATTERN but whose class SHIPS is live machinery — np.protect.assets.
    # ShellApplication ships with the intact real dex and carries the
    # resource-decryption runtime (xhook + encrypted blob); removing its
    # manifest attr removes the only decryptor. With a ship set in hand,
    # presence is the single vote; the pattern heuristic serves only the
    # dex_classes=None context. Three-way anchor:
    live = repair.find_manifest_surgery(axml, {'com.stub.StubApp', 'com.example.Real'})
    assert live == [], ('live machinery must ship', live)
    dead = repair.find_manifest_surgery(axml, {'com.example.Real'})
    assert len(dead) == 1 and dead[0][5] == 'com.stub.StubApp', dead
    no_set = repair.find_manifest_surgery(axml, None)
    assert len(no_set) == 1 and no_set[0][5] == 'com.stub.StubApp', no_set
    print('repair pipeline OK: presence outvotes wrapper-name heuristic '
          '(live machinery ships; absent/unknown still cut)')
    # A2c. NP9 raw-name verdict: NP's writer stores UTF-8 name bytes without
    # the zip UTF-8 flag (readers decode cp437). Python 3.13's _open_to_write
    # force-sets the UTF-8 flag and re-encodes names as UTF-8 — rewriting the
    # stored bytes; the native machinery's byte-exact asset lookup (the
    # resource-decryption blob) then dies. _RawNameInfo restores the original
    # bytes via the cp437 branch in BOTH the local header and the CD.
    import io as _io2
    import repair_all
    _raw = b'assets/\xdb\xa6\xdb\x96\xdb\xab.bin'
    _dec = _raw.decode('cp437')
    assert not _dec.isascii() and _dec.encode('cp437') == _raw, \
        'cp437 decode/encode must round-trip byte-exactly'
    _src = _io2.BytesIO()
    with zf.ZipFile(_src, 'w') as _z0:      # simulate NP's writer: flag unset
        _ri0 = zf.ZipInfo(_dec, date_time=(2026, 1, 1, 0, 0, 0))
        _ri0.flag_bits = 0
        _z0.writestr(_ri0, b'payload')      # 3.13 forces UTF-8 here (the bug)
    _fixed = _io2.BytesIO()
    with zf.ZipFile(_fixed, 'w') as _z:
        _info = zf.ZipInfo(_dec, date_time=(2026, 1, 1, 0, 0, 0))
        _info.flag_bits = 0                  # as read from a CD without 0x800
        _z.writestr(repair_all._rawname_info(_info), b'payload')
    _out = _fixed.getvalue()
    assert _raw in _out, 'raw name bytes must land verbatim (local header/CD)'
    with zf.ZipFile(_io2.BytesIO(_out)) as _z2:
        _i2 = _z2.infolist()[0]
        assert not (_i2.flag_bits & 0x800), 'UTF-8 flag must stay unset'
        assert _i2.filename.encode('cp437') == _raw, 'readback byte-exact'
        assert _z2.read(_i2) == b'payload', 'content intact'
    # the control: without the wrapper the bytes DO get rewritten (the bug
    # this anchor pins — if this ever stops failing, a Python upgrade
    # changed the semantics and _rawname_info needs review)
    _bugged = _io2.BytesIO()
    with zf.ZipFile(_bugged, 'w') as _z3:
        _i3 = zf.ZipInfo(_dec, date_time=(2026, 1, 1, 0, 0, 0))
        _i3.flag_bits = 0
        _z3.writestr(_i3, b'payload')
    with zf.ZipFile(_bugged) as _z4:
        _i4 = _z4.infolist()[0]
        assert (_i4.flag_bits & 0x800) or _i4.filename.encode('cp437') != _raw, \
            'plain writestr unexpectedly preserved the bytes — semantics drifted'
    print('repair pipeline OK: raw zip name bytes preserved on repack '
          '(cp437 round-trip, flag restored, both headers)')
    print('repair pipeline OK: dual launch-attr surgery '
          '(name+appComponentFactory removed, shipped classes kept)')

    # --- A3. UTF-8 string-pool manifests (flags=0x100, aapt2's default):
    # the live tosks target shipped one and the surgery saw nothing — pool
    # decoding must follow the flag, and axmltool (the surgery's oracle for
    # verifying the result) must read UTF-8 pools correctly too.
    axml_u8 = _build_synthetic_axml_utf8()
    surgery_u8 = repair.find_manifest_surgery(axml_u8, {'com.example.Real'})
    assert len(surgery_u8) == 1 and surgery_u8[0][5] == 'com.stub.StubApp', surgery_u8
    fixed_u8 = repair.apply_surgery(axml_u8, surgery_u8)
    axu = Axml(fixed_u8)
    appu = [n for n in axu.tree if n['name'] == 'application'][0]
    assert all(a['name'] != 'name' for a in appu['attrs']), 'stub attr still present (utf8 pool)'
    assert any(a['name'] == 'allowBackup' for a in appu['attrs']), 'sibling attr lost (utf8 pool)'
    print('repair pipeline OK: UTF-8 pool manifest surgery '
          '(aapt2 flags=0x100 pool, stub removed, sibling kept)')

    # --- A4. the DEX ids spec gate: every pool index operand is u16, so any
    # *_ids count over 65535 makes the dex silently unloadable through ART's
    # file-loading path (B1 tosks verdict: the live target's 41MB library dex
    # carried string_ids=122093 — no log line, the crash pointed at a missing
    # superclass chain far away from the cause).
    import repair_all
    import struct as _s
    blob = bytearray(112)
    blob[:4] = b'dex\n'
    blob[56:60] = _s.pack('<I', 70000)   # string_ids over the cap
    blob[88:92] = _s.pack('<I', 65536)   # method_ids over the cap
    over = repair_all.dex_ids_over_limit(bytes(blob))
    assert over == [('string', 70000), ('method', 65536)], over
    ok = bytearray(112)
    ok[:4] = b'dex\n'
    ok[56:60] = _s.pack('<I', 65535)     # exactly at the cap: legal
    assert repair_all.dex_ids_over_limit(bytes(ok)) is None
    assert repair_all.dex_ids_over_limit(b'not a dex at all') is None
    assert repair_all.dex_ids_over_limit(b'dex\n' + b'\x00' * 40) is None  # short
    print('repair pipeline OK: ids spec gate (over-limit caught, '
          'at-cap legal, non-dex/short pass through)')

    # --- A5. meta-data NODE surgery: the androidx.startup reflection chain
    # (B1 tosks verdict). <meta-data value="androidx.startup"> names an
    # Initializer class AppInitializer reflectively loads — when the class
    # ships nowhere the provider install dies before app code; deleting the
    # node degrades the capability. The narrow marker keeps third-party
    # meta-data and SHIPPED initializers untouched.
    axml_meta = _build_synthetic_axml_meta()
    ships = {'androidx.profileinstaller.ProfileInstallerInitializer'}
    meta_hits = repair.find_dead_meta_surgery(axml_meta, ships)
    assert sorted(h[2] for h in meta_hits) == [
        'androidx.emoji2.text.EmojiCompatInitializer',
        'androidx.lifecycle.ProcessLifecycleInitializer'], meta_hits
    fixed_meta = repair.remove_meta_nodes(axml_meta, meta_hits)
    axm = Axml(fixed_meta)
    app = [n for n in axm.tree if n['name'] == 'application'][0]
    metas = [n for n in app['children'] if n['name'] == 'meta-data']
    meta_names = sorted(a['raw'] for n in metas for a in n['attrs'] if a['name'] == 'name')
    assert meta_names == ['androidx.profileinstaller.ProfileInstallerInitializer',
                          'third.party.SOME_KEY'], meta_names
    # negative: with every class shipped, nothing is touched
    assert repair.find_dead_meta_surgery(axml_meta, {
        'androidx.emoji2.text.EmojiCompatInitializer',
        'androidx.lifecycle.ProcessLifecycleInitializer',
        'androidx.profileinstaller.ProfileInstallerInitializer',
        'third.party.SOME_KEY'}) == []
    print('repair pipeline OK: meta-data node surgery '
          '(dead startup initializers dropped, shipped + third-party kept)')

    # --- A6. rsynth: R-class synthesis from resources.arsc. The arsc walker
    # and the smali emitter are anchored on a synthetic MINI arsc (zero real
    # samples in selftest, same as every other anchor).
    import rsynth
    import tempfile
    import os as _os
    mini_arsc = _build_mini_arsc()
    rid = rsynth.arsc_lookup(mini_arsc, 'string', 'androidx_startup')
    assert rid == 0x7f0c002b, hex(rid)  # package 127, type 12, entry 0x2b
    assert rsynth.arsc_lookup(mini_arsc, 'string', 'absent_name') is None
    assert rsynth.arsc_lookup(mini_arsc, 'integer', 'androidx_startup') is None
    with tempfile.TemporaryDirectory() as td:
        sm = _os.path.join(td, 'sm')
        written, skipped = rsynth.emit_smali(
            {('androidx.startup', 'string'): {'androidx_startup', 'gone_name'},
             ('androidx.startup', 'styleable'): {'Foo'}},
            mini_arsc, sm)
        assert written == ['androidx.startup.R$string (1 fields)'], written
        assert any('styleable' in s for s in skipped), skipped
        assert any('gone_name' in s for s in skipped), skipped
        body = open(_os.path.join(sm, 'androidx', 'startup', 'R$string.smali'),
                    encoding='utf-8').read()
        assert '.class public final Landroidx/startup/R$string;' in body
        assert '.field public static final androidx_startup:I = 0x7f0c002b' in body
        outer = open(_os.path.join(sm, 'androidx', 'startup', 'R.smali'),
                     encoding='utf-8').read()
        assert '.class public final Landroidx/startup/R;' in outer
    print('repair pipeline OK: rsynth (mini-arsc lookup + smali emission, '
          'styleable/unresolved loudly skipped)')

    # --- B. the v2 sign round-trip on a synthetic zip
    buf = io.BytesIO()
    with zf.ZipFile(buf, 'w') as z:
        z.writestr('a.txt', 'hello')
    blob = buf.getvalue()
    key, cert = sign2.gen_key_cert()
    cert_der = cert.public_bytes(sign2.serialization.Encoding.DER)
    signed = sign2.sign_v2(blob, key, cert_der)
    # re-verify with an INDEPENDENT implementation (never trust the module's
    # own math — the r31 lesson: an ID/padding mismatch and a missing top-level
    # 0x5a prefix both survived self-verification because the verifier shared
    # the signer's assumptions). The verifier below is written from the SPEC:
    # chunk = SHA256(0xa5|u32le(len)|chunk); top = SHA256(0x5a|u32le(count)|...);
    # padding is selected BY ALGORITHM ID (0x0103 -> PKCS1v15, 0x0101 -> PSS).
    import struct as st
    import hashlib
    cd_off, eocd_off = sign2._find_cd(signed)
    magic_off = cd_off - 16
    assert signed[magic_off:cd_off] == sign2.MAGIC
    size = st.unpack_from('<Q', signed, magic_off - 8)[0]
    block_start = cd_off - size - 8
    region1 = signed[:block_start]
    region_cd = signed[cd_off:eocd_off]
    region_eocd = (signed[eocd_off:eocd_off + 16]
                   + st.pack('<I', block_start) + signed[eocd_off + 20:])
    def spec_chunks(b):
        cs = [b[i:i + 1048576] for i in range(0, len(b), 1048576)] or [b'']
        return [hashlib.sha256(b'\xa5' + st.pack('<I', len(c)) + c).digest() for c in cs]
    # THREE sections chunked independently (spec) — never merge CD with EOCD
    all_dg = spec_chunks(region1) + spec_chunks(region_cd) + spec_chunks(region_eocd)
    computed = hashlib.sha256(b'\x5a' + st.pack('<I', len(all_dg))
                              + b''.join(all_dg)).digest()
    # locate the claimed digest + verify
    pairs = {}
    p = block_start + 8
    while p < magic_off - 8:
        plen = st.unpack_from('<Q', signed, p)[0]
        pid = st.unpack_from('<I', signed, p + 8)[0]
        pairs[pid] = signed[p + 12:p + 8 + plen]
        p += 8 + plen
    v2 = pairs[sign2.V2_BLOCK_ID]
    def read_lp(b, pos):
        n = st.unpack_from('<I', b, pos)[0]
        return b[pos + 4:pos + 4 + n], pos + 4 + n
    signers_seq, _ = read_lp(v2, 0)
    signer, _ = read_lp(signers_seq, 0)
    sd, pos = read_lp(signer, 0)
    sigs_seq, pos = read_lp(signer, pos)
    pk, pos = read_lp(signer, pos)
    dg_seq, _ = read_lp(sd, 0)
    dg_rec, _ = read_lp(dg_seq, 0)
    alg_id = st.unpack_from('<I', dg_rec, 0)[0]
    assert alg_id == 0x0103, 'algorithm id must declare PKCS1v15 (got 0x%04x)' % alg_id
    claimed = dg_rec[8:40]
    assert claimed == computed, 'v2 digest mismatch'
    sig_rec, _ = read_lp(sigs_seq, 0)
    sig_alg_id = st.unpack_from('<I', sig_rec, 0)[0]
    assert sig_alg_id == alg_id, 'digest vs signature algorithm ids differ'
    sig = sig_rec[8:8 + st.unpack_from('<I', sig_rec, 4)[0]]
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as pad
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    # padding selected BY the declared ID — the way a real verifier does it
    sig_pad = {0x0103: pad.PKCS1v15, 0x0102: pad.PSS, 0x0101: pad.PSS}[sig_alg_id]()
    load_der_public_key(pk).verify(sig, sd, sig_pad, hashes.SHA256())
    # the zip still readable + the EOCD CD offset points past the block
    zz = zf.ZipFile(io.BytesIO(signed))
    assert zz.read('a.txt') == b'hello'
    assert st.unpack_from('<I', signed, eocd_off + 16)[0] == cd_off
    print('repair pipeline OK: v2 sign round-trip (digest+RSA verified, zip intact)')

    # --- C. the dexclean classification on a minimal synthetic DEX
    d_shell = _mk_dex('Lcom/stub/StubApp;')
    dx = dexclean.Dex(d_shell)
    keep, shell, foreign = dx.classify('', [])
    assert len(shell) == 1 and shell[0][1] == 'com.stub.StubApp', (keep, shell, foreign)
    d_app = _mk_dex('Lcom/example/MyApp;')
    dx2 = dexclean.Dex(d_app)
    k2, s2_, f2 = dx2.classify('com.example', [])
    assert len(k2) == 1 and len(s2_) == 0 and len(f2) == 0, (k2, s2_, f2)
    # C2. a rootless fixture dex has NO app roots — reachability never
    # crosses a dex boundary, so bundled libraries survive on the LIB_PREFIXES
    # alone (B1 tosks verdict: in the real target the trio lived in a MIXED
    # dex whose obfuscated+LIB keep set keeps app!=0 — a class-level shape
    # the whole-dex cross-dex salvage channel never fires on; 1.16.37
    # retirement experiment kept these exemptions by experiment, not habit).
    for desc in ('Lcom/google/common/util/concurrent/ListenableFuture;',
                 'Lorg/lsposed/hiddenapibypass/HiddenApiBypass;',
                 'Lorg/jspecify/annotations/Nullable;'):
        dx3 = dexclean.Dex(_mk_dex(desc))
        k3, s3, f3 = dx3.classify('detect.screenshot', [])
        assert len(k3) == 1 and not s3 and not f3, (desc, k3, s3, f3)
    print('repair pipeline OK: dexclean classification (shell caught, app kept, '
          'rootless library dex keeps guava/lsposed/jspecify)')
    # C2b. cross-dex salvage (NP2 Dex-VMP verdict, CVM layer 3): a whole-
    # foreign dex whose classes OTHER dexes name through their type_ids
    # reference face is a VM/reflection CARRIER, not junk — per-dex BFS never
    # crosses a dex boundary (974 stub type-references from six dexes into
    # NP's 983-class programs carrier; hardcoding the prefix would be
    # whack-a-mole across every VM vendor's namespace).
    import repair_all
    host = dexclean.Dex(_mk_dex('Ldetect/screenshot/App;', extra_types=(
        'Lnp/proguard/vmp/programs/r7c583b0f0e931c20_136ba1f7f3c2d60a7a;',)))
    face = host.referenced_external_names()
    assert 'np.proguard.vmp.programs.r7c583b0f0e931c20_136ba1f7f3c2d60a7a' in face
    assert 'detect.screenshot.App' not in face   # own definitions never count
    ev = repair_all.cross_dex_evidence(
        {'np.proguard.vmp.programs.r7c583b0f0e931c20_136ba1f7f3c2d60a7a',
         'java.lang.String', 'com.stub.StubApp'},
        {'classes.dex': repair_all._salvageable_names(face)
         | {'java.lang.String', 'com.stub.StubApp'}},
        own_label='classes14.dex')
    assert list(ev) == ['np.proguard.vmp.programs.r7c583b0f0e931c20_136ba1f7f3c2d60a7a'], ev
    assert not repair_all.cross_dex_evidence(
        {'com.junk.Carrier'}, {'classes.dex': {'com.junk.Other'}},
        own_label='junk.dex')
    print('cross-dex salvage OK: carrier proven by type_ids face, '
          'boot/shell counterfeit-proof, orphan junk still dropped')


def test_hollow_precheck():
    """NP4 Dex2C immunity verdict (2026-12-30): hollowfill's 1.9.0 gate
    assumed native lifecycle stubs are shell-extracted orphans; NP Dex2C
    ships them as LIVE carriers (the packed .so RegisterNatives-wires them).
    The precheck answers 'is this repair actually de-shelling anything'
    across three faces — manifest hijack / shell classes / shell assets —
    and the pipeline routes on it (immune = keep foreign, keep natives).
    Four anchors: hijack fires, clean triplet stays clean, a shell-prefix
    class fires alone, a packer asset fires alone."""
    import json as _json
    import os as _os
    import subprocess as _sp
    import tempfile as _tf
    import zipfile as _zf
    sys.path.insert(0, HERE)
    import repair
    assert repair.is_shell_asset('assets/af.bin'), 'af.bin must be a shell asset'
    script = _os.path.join(HERE, 'hollow_precheck.py')
    with _tf.TemporaryDirectory() as td:
        # the dual-attr synthetic manifest: application name=x.y.z.Wrapper,
        # appComponentFactory=x.y.z.Factory
        axml = _build_synthetic_axml_dual()

        def run_precheck(manifest, dex_paths):
            packed = _os.path.join(td, 'packed.apk')
            with _zf.ZipFile(packed, 'w') as z:
                z.writestr('AndroidManifest.xml', manifest)
            out = _sp.run([sys.executable, script, packed] + list(dex_paths),
                          capture_output=True, text=True)
            return _json.loads(out.stdout)

        # 1. manifest-hijack face: wrapper/factory classes ship NOWHERE
        r = run_precheck(axml, [_os.path.join(td, 'noop.dex')])
        # noop.dex may not exist — precheck tolerates missing/unparseable
        assert r['shell_detected'] and any(
            s.startswith('manifest-hijack') for s in r['reasons']), r

        # build the clean ship set: every launch-attr class ships
        ship = []
        for desc in ('Lx/y/z/Wrapper;', 'Lx/y/z/Factory;', 'Lcom/example/Real;'):
            p = _os.path.join(td, 'ship_%s.dex'
                              % desc.strip('L;').replace('/', '_'))
            open(p, 'wb').write(_mk_dex(desc))
            ship.append(p)

        # 2. clean triplet: hijack face clear (classes shipped), no shell
        # classes, no shell assets -> immunity
        r2 = run_precheck(axml, ship)
        assert not r2['shell_detected'] and r2['reasons'] == [], r2

        # 3. shell-class face fires alone: a com.stub.* definition in the
        # ship set (manifest clean, no shell assets)
        stub_dex = _os.path.join(td, 'stubapp.dex')
        open(stub_dex, 'wb').write(_mk_dex('Lcom/stub/StubApp;'))
        r3 = run_precheck(axml, ship + [stub_dex])
        assert r3['shell_detected'] and any(
            s.startswith('shell-classes') for s in r3['reasons']), r3

        # 4. shell-asset face fires alone: a packer fixed-name asset
        packed_asset = _os.path.join(td, 'packed_asset.apk')
        with _zf.ZipFile(packed_asset, 'w') as z:
            z.writestr('AndroidManifest.xml', axml)
            z.writestr('assets/af.bin', b'x' * 16)
        out = _sp.run([sys.executable, script, packed_asset] + ship,
                      capture_output=True, text=True)
        r4 = _json.loads(out.stdout)
        assert r4['shell_detected'] and any(
            s.startswith('shell-assets') for s in r4['reasons']), r4
    print('hollow precheck OK: hijack fires / clean triplet immune / '
          'shell-class fires alone / shell-asset fires alone')


def test_repair_multi_donor_stage_names():
    """Finding #8 (family-3 爱加密 empirical): the restore loop's temp name
    must be unique per (stage dex, donor source). A dex-only name is shared
    by every --dump source: from the second donor on, a restore's input and
    output are the same file, and the success cleanup then deletes the very
    file the chain continues from — every later donor plus StubSafe dies on
    DexFileNotFound and the pipeline collapses."""
    sys.path.insert(0, HERE)
    import repair_all
    names = [repair_all.restore_stage_path('/tmp/o.apk', di, si)
             for di in range(3) for si in range(7)]
    assert len(set(names)) == len(names), \
        'restore stage names must be unique per (stage dex, donor)'
    for di in range(3):
        assert '/tmp/o.apk.stage%d.dex' % di not in names
        assert '/tmp/o.apk.stage_final%d.dex' % di not in names
    print('repair multi-donor stage names OK: %d unique paths, '
          'no stage/final collision' % len(names))


def test_donormerge():
    """Finding #11 (family-3 爱加密 empirical): DonorMerge collapses N dump
    dexes into one donor carrying the union of donatable bodies (first donor
    wins on conflict; nop walls never survive the merge; shell-shaped genuine
    one-line delegates MUST survive — Restore's universe gate, not a shape
    test, rejects bridge impostors at graft time). Anchored Java-side by
    `DonorMerge --selftest`; SKIP loudly when the dexlib toolchain is not
    provisioned (jars live user-side by policy)."""
    repack_dir = os.environ.get('EXUVIA_DEXLIB', '/workspace/tools/dexlib')
    jars = 'dexlib2-2.5.2.jar:util-2.5.2.jar:guava-31.1-jre.jar:.'
    if not (os.path.exists(os.path.join(repack_dir, 'DonorMerge.class'))
            and os.path.exists(os.path.join(repack_dir, 'dexlib2-2.5.2.jar'))):
        print('donormerge anchor: SKIP '
              '(dexlib toolchain not provisioned — DonorMerge --selftest runs '
              'wherever the jars live)')
        return
    r = subprocess.run(['java', '-cp', jars, 'DonorMerge', '--selftest'],
                       cwd=repack_dir, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0 and 'ALL GREEN' in r.stdout, r.stdout + r.stderr
    for line in [l for l in r.stdout.strip().split('\n') if l.strip()]:
        print('  ' + line)


def test_restore_forwarding_shell():
    """Finding #9 (family-3 爱加密 empirical): Restore's hollow-shell
    predicates and graft behavior are anchored Java-side by
    `Restore --selftest` (synthetic, in-memory — wall/shell grafted, hollow
    donor rejected, real untouched). Run it when the dexlib toolchain is
    provisioned (user-side policy: jars live outside the repo); SKIP loudly
    otherwise."""
    repack_dir = os.environ.get('EXUVIA_DEXLIB', '/workspace/tools/dexlib')
    jars = 'dexlib2-2.5.2.jar:util-2.5.2.jar:guava-31.1-jre.jar:.'
    if not (os.path.exists(os.path.join(repack_dir, 'Restore.class'))
            and os.path.exists(os.path.join(repack_dir, 'dexlib2-2.5.2.jar'))):
        print('restore forwarding-shell anchor: SKIP '
              '(dexlib toolchain not provisioned — Restore --selftest runs '
              'wherever the jars live)')
        return
    r = subprocess.run(['java', '-cp', jars, 'Restore', '--selftest'],
                       cwd=repack_dir, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0 and 'ALL GREEN' in r.stdout, r.stdout + r.stderr
    for line in [l for l in r.stdout.strip().split('\n') if l.strip()]:
        print('  ' + line)


def test_shell_asset_rule():
    """Finding #7 (family-3 爱加密 empirical): the shell-asset rule must
    catch the family's packer-fixed payload names while leaving app-side
    assets alone — including app-ENCRYPTED resources (no PNG magic, empty
    files) and the androidx baseline profile. The rule is name-based by
    design: content tells false-positive legitimately encrypted apps."""
    sys.path.insert(0, HERE)
    import repair
    caught = ['assets/ijiami.ajm',
              'assets/ijm_lib/arm64-v8a/libexec.so',
              'assets/af.bin', 'assets/signed.bin',
              'assets/sign_verify.png', 'assets/data_path_defualt_code.png',
              'assets/libjiagu.so', 'assets/libjiagu_art.so']  # 360 regression
    kept = ['assets/dexopt/baseline.prof', 'assets/dexopt/baseline.profm',
            'assets/icon/image_icon_constructor_encrypted.png',
            'assets/images/comxx_ca_tk.png',
            'assets/images/xxx_Opti_ez_xxexxx.png',   # 0B app-side asset
            'assets/icon/image_have_icon_x_id_file_png.png',
            'lib/arm64-v8a/libapp.so',                 # lib/-scoped .so is legit
            'res/drawable/icon.png', 'resources.arsc']
    for n in caught:
        assert repair.is_shell_asset(n), 'must catch: %s' % n
    for n in kept:
        assert not repair.is_shell_asset(n), 'must keep: %s' % n
    print('shell asset rule OK: %d shell caught, %d app-side kept '
          '(encrypted assets + baseline profile exempt)'
          % (len(caught), len(kept)))


def test_rc4mat():
    """rc4mat (r17 tool): material-space scan — synthetic 14B-header material ->
    parity-key derivation round-trip + planted scan hit via the CLI."""
    sys.path.insert(0, HERE)
    import importlib.util
    spec = importlib.util.spec_from_file_location('crypto_recon', os.path.join(HERE, 'crypto_recon.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # synthetic material whose even-bit-parity keysrc yields the planted key
    key = bytes.fromhex('a5c39f1b7d2e')  # 6 bytes
    keysrc = bytearray()
    for kb in key:
        for k in range(8):
            keysrc.append(0x01 if (kb >> (7 - k)) & 1 else 0x00)
    mat = bytearray(0xe)
    struct.pack_into('<h', mat, 6, len(key))   # keylen
    struct.pack_into('<H', mat, 8, 0)          # flags = 0
    mat += bytearray(0x1e - 0xe)
    struct.pack_into('<h', mat, 0x1c, 24)     # shift > 8 -> off = 0 path
    mat += bytearray(0x36 - 0x1e)
    mat += keysrc                              # keysrc = payload + 0x28
    eff, got = mod.mat_parity_key(bytes(mat), 0, 64)
    assert got == key and eff == len(key), f'parity-key round-trip failed: {got and got.hex()}'
    print('crypto_recon rc4mat OK: synthetic material -> parity-key round-trip')
    # planted scan: carrier head = [4B declared length][zlib magic] XOR keystream(derived key)
    ks = mod.rc4_keystream(key, 6, 2, 3, 5, 1)   # battle variant params on the CLI
    head = bytearray(struct.pack('<I', 4096) + b'\x78\x9c')
    carrier = bytes(a ^ b for a, b in zip(head, ks))
    # hide the material in a PRNG ocean at a known offset
    ocean = bytearray()
    s = 0xfeed
    for _ in range(4096):
        s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
        s ^= s >> 7
        s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
        ocean.append((s * 0x2545F4914F6CDD1D >> 56) & 0xFF)
    off = 777
    matsrc = bytes(ocean[:off]) + bytes(mat) + bytes(ocean[off:])
    with tempfile.TemporaryDirectory() as td:
        mf = os.path.join(td, 'matsrc.bin')
        cf = os.path.join(td, 'carrier.bin')
        open(mf, 'wb').write(matsrc)
        open(cf, 'wb').write(carrier)
        r = subprocess.run([sys.executable, os.path.join(HERE, 'crypto_recon.py'), 'rc4mat', mf,
                            '--carrier', cf, '--ct-off', '0',
                            '--stride', '2', '--seed-i', '3', '--seed-j', '5', '--j-add', '1'],
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f'rc4mat exit {r.returncode}: {r.stderr}'
        assert 'mat 0x309' in r.stdout and '"hits":1' in r.stdout, r.stdout  # 777 = 0x309
        print('crypto_recon rc4mat OK: planted material found by the material-space scan')


def _mk_dex(class_desc, extra_types=()):
    """Synthetic minimal DEX (1 type, 1 class): header + tables + map_list,
    with sums computed. Shared by the repair/dexdoctor anchors.
    extra_types: descriptor strings placed in type_ids WITHOUT a class_def —
    the dex names these classes but defines none of them (the cross-dex
    reference face the NP2 salvage verdict reads)."""
    import struct as st2
    import hashlib as hl
    import zlib
    strings = [class_desc, ''] + list(extra_types)
    hdr = bytearray(0x70)
    hdr[0:8] = b'dex\n035\x00'
    n_str = len(strings)
    n_type = 1 + len(extra_types)
    n_cls = 1
    str_ids_off = 0x70
    type_ids_off = str_ids_off + n_str * 4
    class_defs_off = type_ids_off + n_type * 4
    data_off = class_defs_off + n_cls * 32
    offs = []
    p = data_off
    for s in strings:
        offs.append(p)
        p += 1 + len(s.encode()) + 1
    str_blob = b''.join(bytes([len(s.encode())]) + s.encode() + b'\x00'
                        for s in strings)
    cd = st2.pack('<IIIIIIII', 0, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0)
    map_off = data_off + len(str_blob)
    entries = [(0x0000, 1, 0), (0x0001, n_str, str_ids_off), (0x0002, n_type, type_ids_off),
               (0x0006, n_cls, class_defs_off), (0x1000, 1, map_off)]
    map_list = st2.pack('<I', 5) + b''.join(st2.pack('<HHII', t, 0, c, o) for t, c, o in entries)
    out = bytearray(hdr)
    for o in offs:
        out += st2.pack('<I', o)
    out += st2.pack('<I', 0)
    for k in range(len(extra_types)):
        out += st2.pack('<I', 2 + k)
    out += cd
    out += str_blob
    out += map_list
    st2.pack_into('<IIII', out, 56, n_str, str_ids_off, n_type, type_ids_off)
    st2.pack_into('<II', out, 96, n_cls, class_defs_off)
    st2.pack_into('<I', out, 52, map_off)
    st2.pack_into('<I', out, 32, len(out))
    st2.pack_into('<I', out, 36, 0x70)
    st2.pack_into('<I', out, 40, 0x12345678)  # endian tag
    out[12:32] = hl.sha1(bytes(out[32:])).digest()
    st2.pack_into('<I', out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
    return bytes(out)


def test_fidelity():
    """fidelity (r31): self-comparison verdict + injected-divergence detection."""
    import tempfile, os
    import fidelity
    healthy = _mk_dex('Lcom/example/MyApp;')
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'a.dex')
        q = os.path.join(td, 'b.dex')
        open(p, 'wb').write(healthy)
        open(q, 'wb').write(healthy)
        rep = fidelity.report(p, q)
        assert rep['verdict'] == 'IDENTICAL-CLASSSET'
        assert rep['bytes']['identical'] and rep['classes']['dump_only'] == []
        assert rep['members'].get('reliable'), 'synthetic 035 walk must be reliable'
        # divergence: a different app entirely
        other = _mk_dex('Lcom/other/Thing;')
        open(q, 'wb').write(other)
        rep2 = fidelity.report(p, q)
        assert rep2['verdict'] == 'DIVERGENT'
    print('fidelity OK: self-compare IDENTICAL-CLASSSET, foreign dex DIVERGENT')


def _mk_dex_bodies(variant):
    """Synthetic 035 DEX with real code_items: class Bodied { m1 m2 (concrete
    bodies) m3 (native stub) }.  Two-pass assembly: method-entry code offsets
    are back-filled after the class_data length settles (uleb placeholder
    upper-bounds the size; offsets < 0x4000 keep uleb 2-byte and the length
    assertion holds).  variant:
      'identical' — the canonical form
      'mismatch'  — m2's insns differ (one word flipped)
      'stub'      — m1 becomes a native stub (code_off=0) = extraction form
    Shared by the fidelity L6 body-fingerprint anchors (zero-sample: the
    extraction signature must fire on synthetic shapes, never real packs)."""
    import struct as st
    import hashlib as hl
    import zlib

    def uleb(v):
        out = b''
        while True:
            b = v & 0x7F
            v >>= 7
            out += bytes([b | (0x80 if v else 0)])
            if not v:
                return out

    strings = [b'Lcom/example/Bodied;', b'm1', b'm2', b'm3', b'V']
    n_str, n_type, n_proto, n_meth, n_cls = 5, 2, 1, 3, 1
    str_ids_off = 0x70
    type_ids_off = str_ids_off + n_str * 4
    proto_ids_off = type_ids_off + n_type * 4
    method_ids_off = proto_ids_off + n_proto * 12
    class_defs_off = method_ids_off + n_meth * 8
    data_off = class_defs_off + n_cls * 32
    blob = b''
    str_offs = []
    for s in strings:
        str_offs.append(data_off + len(blob))
        blob += bytes([len(s)]) + s + b'\x00'
    class_data_off = data_off + len(blob)

    if variant == 'stub':
        entries = [(0, 0x101, 0), (1, 1, 'c2'), (1, 0x101, 0)]  # m1 extracted
    elif variant in ('try_addr', 'try_clear'):
        # m3 carries a try/handler code_item (P13 anchors): regs=2 ins=1
        # outs=0 tries=1; insns = [move-exception v1, return-void] (addr 0 is
        # a LEGAL handler target — move-exception); try_item covers both
        # insns bound at handler 0.
        entries = [(0, 1, 'c1'), (1, 1, 'c2'), (1, 0x101, 'c3')]
    else:
        entries = [(0, 1, 'c1'), (1, 1, 'c2'), (1, 0x101, 0)]

    def cd_bytes(c1, c2, c3):
        b = uleb(0) + uleb(0) + uleb(0) + uleb(3)
        for d, a, c in entries:
            b += uleb(d) + uleb(a) + uleb(c if not isinstance(c, str) else
                                          {'c1': c1, 'c2': c2, 'c3': c3}[c])
        return b

    cd_len = len(cd_bytes(0x3F3F, 0x3F3F, 0x3F3F))  # 2-byte uleb upper bound
    c1_off = class_data_off + cd_len
    c2_off = c1_off + 18  # code_item C1: 16B header + 1 insn word
    if variant in ('try_addr', 'try_clear'):
        # C3: header(16B) + 2 insn words (4B, 4-aligned) + try_item(8B) +
        # handler list. try_addr: single size=-1 handler (sleb 0x7f) with a
        # LEGAL typed pair (addr 0 = move-exception) + BAD catch_all_addr=1
        # (points at the return-void insn — the entry-merge pathology; repair
        # path 1: addr patch 1->0 from the legal target). try_clear: single
        # size=0 pure catch-all with BAD catch_all_addr=1 and no legal
        # anchor anywhere (repair path 3: cleartries).
        c3 = st.pack('<HHHH', 2, 1, 0, 1) + st.pack('<II', 0, 2)
        # move-exception v1 = 0x010d (AA|op: op in the LOW byte — LE byte[0]
        # == 0x0d, what the P13 audit reads); return-void = 0x000e
        c3 += st.pack('<HH', 0x010d, 0x000e)
        c3 += st.pack('<IHH', 0, 2, 0)         # try_item: start 0, 2 insns, handler 0
        if variant == 'try_addr':
            # catch_all=0x2E: OUT-OF-RANGE addr (insns_size=2 -> legal addr<2;
            # 0x2E*2 >= 4) — the v119-verdict P13 shape: mangled handler
            # addresses are judged by RANGE (the old must-be-move-exception
            # predicate was over-strict and mass-cleartried real bodies);
            # repair path 1 patches it to the legal typed target 0.
            c3 += bytes([0x01, 0x7f, 0x00, 0x00, 0x2e])
        else:
            # pure catch-all (size=0) with the BAD out-of-range addr — no
            # legal target anywhere; repair path 3 clears the tries count.
            c3 += bytes([0x01, 0x00, 0x2e])
        # 4-align c3 (spec: try_items follow a 4-aligned insns end; the audit
        # rounds insns_end up — an unaligned c3 shifts the handler read off
        # the list_size byte)
        c3_off = (c2_off + 22 + 3) & ~3  # C2 is always 16B header + 3 insn words = 22B
    else:
        c3_off = 0
    cd = cd_bytes(c1_off, c2_off, c3_off)
    assert len(cd) == cd_len, 'code offset crossed the uleb size class'

    c1 = st.pack('<HHHH', 1, 0, 0, 0) + st.pack('<II', 0, 1) + st.pack('<H', 0x000E)
    m2_word = 0x1234 if variant == 'identical' else 0x4321  # mismatch flips one insn word
    c2 = st.pack('<HHHH', 2, 1, 1, 0) + st.pack('<II', 0, 3) + st.pack('<HHH', 0x1000, m2_word, 0x000E)
    tail = b''
    if variant in ('try_addr', 'try_clear'):
        tail = b'\x00' * (c3_off - (c2_off + 22)) + c3  # alignment pad + C3
    map_off = c2_off + len(c2) + len(tail)

    out = bytearray(0x70)
    out[0:8] = b'dex\n035\x00'
    out += st.pack('<IIIII', *str_offs)
    out += st.pack('<II', 0, 1)              # type_ids: Bodied, V
    out += st.pack('<IHHI', 4, 1, 0, 0)      # proto: shorty idx 4 ("V"), ret type 1 (V), no params
    for i in range(3):
        out += st.pack('<HHI', 0, 0, 1 + i)  # method_ids: class 0, proto 0, name idx m1/m2/m3
    out += st.pack('<IIIIIIII', 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, class_data_off, 0)
    out += blob + cd + c1 + c2 + tail
    n_code = 3 if variant in ('try_addr', 'try_clear') else 2
    entries_map = [(0x0000, 1, 0), (0x0001, n_str, str_ids_off), (0x0002, n_type, type_ids_off),
                   (0x0003, n_proto, proto_ids_off), (0x0005, n_meth, method_ids_off),
                   (0x0006, n_cls, class_defs_off), (0x2001, 1, class_data_off),
                   (0x2002, n_code, c1_off), (0x1000, 1, map_off)]
    out += st.pack('<I', len(entries_map))
    for t, c, o in entries_map:
        out += st.pack('<HHII', t, 0, c, o)
    st.pack_into('<II', out, 0x38, n_str, str_ids_off)     # string_ids
    st.pack_into('<II', out, 0x40, n_type, type_ids_off)   # type_ids
    st.pack_into('<II', out, 0x48, n_proto, proto_ids_off)  # proto_ids
    st.pack_into('<II', out, 0x50, 0, 0)                   # field_ids (none)
    st.pack_into('<II', out, 0x58, n_meth, method_ids_off)  # method_ids
    st.pack_into('<II', out, 0x60, n_cls, class_defs_off)  # class_defs
    st.pack_into('<II', out, 104, len(out) - data_off, data_off)  # data_size, data_off
    st.pack_into('<I', out, 52, map_off)
    st.pack_into('<I', out, 32, len(out))
    st.pack_into('<I', out, 36, 0x70)
    st.pack_into('<I', out, 40, 0x12345678)
    out[12:32] = hl.sha1(bytes(out[32:])).digest()
    st.pack_into('<I', out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
    return bytes(out)


def test_fidelity_bodies():
    """fidelity L6 body fingerprints: identical / mismatch (weak) / the
    extraction signature (dump-side stub, ref-side body)."""
    import tempfile, os
    import fidelity
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'a.dex')
        q = os.path.join(td, 'b.dex')
        open(p, 'wb').write(_mk_dex_bodies('identical'))
        open(q, 'wb').write(_mk_dex_bodies('identical'))
        rep = fidelity.report(p, q)
        assert rep['members'].get('reliable'), 'synthetic walk must be reliable'
        b = rep['bodies']
        assert b['reliable'], 'body walk must be reliable on synthetic 035'
        assert b['identical'] == 2 and b['mismatch'] == 0 and b['stub_vs_body'] == 0, b
        assert b['both_stub'] == 1, 'the shared native stub m3 must classify as both_stub'
        # mismatch: one insn word flipped in the ref-side m2
        open(q, 'wb').write(_mk_dex_bodies('mismatch'))
        rep = fidelity.report(p, q)
        b = rep['bodies']
        assert b['mismatch'] == 1 and b['identical'] == 1, b
        assert any('m2' in str(x) for x in b['mismatch_sample']), b['mismatch_sample']
        # extraction signature: dump-side m1 is a native stub, ref keeps the body
        open(p, 'wb').write(_mk_dex_bodies('stub'))
        rep = fidelity.report(p, q)
        b = rep['bodies']
        assert b['stub_vs_body'] == 1, 'the extraction signature must fire on dump-side stubs'
        assert b['identical'] == 1 and b['mismatch'] == 0, b
    print('fidelity L6 OK: identical / mismatch(weak) / extraction signature all fire')


def test_verify_device():
    """verify_device (the gate after the five): environment errors are
    LOUD exit-2, never a traceback. Anchored on a broken --adb path so the
    test needs no device and no adb binary (environment-independent)."""
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(HERE, 'verify_device.py'),
                        'whatever.apk', '--package', 'com.example', '--activity', '.Main',
                        '--adb', os.path.join(HERE, 'definitely-not-an-adb')],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2, 'missing adb must be a loud exit-2, got %d: %s' % (
        r.returncode, r.stderr[-300:] if r.stderr else r.stdout[-300:])
    assert 'ENV-ERROR' in (r.stdout + r.stderr), 'the loud message must name itself'
    assert 'Traceback' not in (r.stdout + r.stderr), 'environment errors are not tracebacks'
    r = subprocess.run([sys.executable, os.path.join(HERE, 'verify_device.py'), '--help'],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, '--help must exit 0'
    print('verify_device OK: broken adb -> loud exit-2, --help clean')


def test_bodies_to_donor():
    """bodies_to_donor (r36 debt): harvest jsonl -> donor dex end-to-end —
    identity binding + debug_info_off zeroing + non-harvested walls kept +
    the verifier-reject flow (--reject-class). All synthetic, zero-sample."""
    import struct as st
    skel = _mk_dex_bodies('identical')
    # harvest body for mid 0 (m1, ()V -> ins words 1): regs=1 ins=1 outs=0,
    # debug_info_off = 0x12345 (an in-memory value — must be zeroed), then a
    # real two-insn body (const/4 v0 + return-void — not a wall).
    body = st.pack('<HHHH', 1, 1, 0, 0) + st.pack('<II', 0x12345, 2) \
        + st.pack('<HH', 0x1000, 0x000E)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, 'skel.dex')
        hp = os.path.join(td, 'harvest.jsonl')
        op = os.path.join(td, 'donor.dex')
        open(sp, 'wb').write(skel)
        with open(hp, 'w', encoding='utf-8') as f:
            f.write(json.dumps({'k': 'method_body', 'idx': 0, 'dup': 0,
                                'declaring': 0x12340000, 'flags': '0x1',
                                'insns': 2, 'code_item': body.hex()}) + '\n')
        r = subprocess.run([sys.executable, os.path.join(HERE, 'bodies_to_donor.py'),
                            sp, hp, '-o', op], capture_output=True, text=True)
        assert r.returncode == 0, 'CLI failed: %s%s' % (r.stdout, r.stderr)
        assert 'identity 1' in r.stdout, 'identity binding expected: %s' % r.stdout
        assert 'bound 1 bodies into 1 classes' in r.stdout, r.stdout

        d = open(op, 'rb').read()
        # walk the donor's class_data: m1's entry must now carry a code_off
        # into the appended body segment with the harvest body (debug zeroed);
        # m2/m3 untouched (wall kept / native kept).
        cdo = st.unpack_from('<I', d, st.unpack_from('<I', d, 100)[0] + 24)[0]
        import bodies_to_donor as b2d
        counts, entries = b2d.read_class_data(d, cdo)
        # the ORIGINAL class_data_off comes from the skeleton's own class_def
        # (the donor's has been re-pointed into the appended segment)
        cdo_skel = st.unpack_from('<I', skel, st.unpack_from('<I', skel, 100)[0] + 24)[0]
        _, old_entries = b2d.read_class_data(skel, cdo_skel)
        mid_dm = mid_vm = 0
        mids = {}
        for (sub, delta, flags, code) in entries:
            if sub == 'dm':
                mid_dm += delta
                mids[mid_dm] = code
            elif sub == 'vm':
                mid_vm += delta
                mids[mid_vm] = code
        tail = (len(skel) + 3) & ~3
        assert mids[0] >= tail, 'm1 must be re-pointed into the appended segment'
        expect = bytearray(body)
        st.pack_into('<I', expect, 8, 0)  # debug_info_off zeroed
        assert d[mids[0]:mids[0] + len(expect)] == bytes(expect), \
            'm1 must carry the harvest body verbatim (debug zeroed)'
        # m2 keeps its original wall code_off; m3 stays native (code_off 0)
        orig_mids = {}
        mid_vm2 = 0
        for (sub, delta, flags, code) in old_entries:
            if sub == 'vm':
                mid_vm2 += delta
                orig_mids[mid_vm2] = code
        assert mids[1] == orig_mids[1], 'm2 wall must be kept verbatim'
        assert mids[2] == 0, 'm3 native stub must stay native'

        # --reject-class flow: the whole class's bodies refuse to bind ->
        # nothing to bind -> loud non-zero exit (autoheal feedback loop entry)
        r2 = subprocess.run([sys.executable, os.path.join(HERE, 'bodies_to_donor.py'),
                             sp, hp, '-o', os.path.join(td, 'donor2.dex'),
                             '--reject-class', 'Lcom/example/Bodied;'],
                            capture_output=True, text=True)
        assert r2.returncode != 0, 'rejected-everything must exit non-zero'
        assert 'rejected 1 bodies' in r2.stdout, r2.stdout
        print('bodies_to_donor OK: identity bind + debug zeroed + walls kept '
              '+ reject-class loud exit')


def test_dexdoctor():
    """dexdoctor (r31): triage + first-aid for wounded dumps. Each planted
    pathology must heal back to the EXACT original bytes (the golden test)."""
    import struct as st
    import dexdoctor
    healthy = _mk_dex('Lcom/example/MyApp;')
    t0 = dexdoctor.Triage(healthy).diagnose()
    assert not t0.issues, 'healthy synthetic triaged as wounded: %s' % t0.issues

    # wound A: shell-zeroed sums + trashed file_size
    wa = bytearray(healthy)
    wa[12:32] = b'\x00' * 20
    st.pack_into('<I', wa, 8, 0)
    st.pack_into('<I', wa, 32, 0)
    # wound B: map_off wiped (the anti-static-parse sabotage) + sums zeroed
    wb = bytearray(healthy)
    st.pack_into('<I', wb, 52, 0)
    wb[12:32] = b'\x00' * 20
    # wound C: page-aligned dump with trailing zero padding
    pad = (4096 - len(healthy) % 4096) or 4096
    wc = bytearray(healthy) + b'\x00' * pad
    # wound D: whole-memory dump carrying the shell's runtime workspace
    # (high-entropy crypto material) past the map_list
    wd = bytearray(healthy) + bytes(range(256)) * 100
    # wound E: repack toolchain bug — one map section split into two entries
    # (ART rejects the whole DEX with "Duplicate map section")
    we = bytearray(healthy)
    mo = st.unpack_from('<I', we, 52)[0]
    items = [list(st.unpack_from('<HHII', we, mo + 4 + k * 12)) for k in range(st.unpack_from('<I', we, mo)[0])]
    split = []
    for it in items:
        if it[0] == 0x0001 and it[2] == 2:  # string_ids (fixed-size): split in half
            split.append([0x0001, 0, 1, it[3]])
            split.append([0x0001, 0, 1, it[3] + 4])
        else:
            split.append(list(it))
    split.sort(key=lambda x: x[3])
    new_map = st.pack('<I', len(split)) + b''.join(st.pack('<HHII', t, u, c, o) for t, u, c, o in split)
    del we[mo:]
    we += new_map
    st.pack_into('<I', we, 32, len(we))  # file_size grows by the extra entry
    for name, wound in (('A sums+file_size', wa), ('B map_off', wb), ('C padding', wc),
                       ('D shell workspace', wd), ('E duplicate map section', we)):
        t = dexdoctor.Triage(bytes(wound)).diagnose()
        assert t.issues, 'wound %s not detected' % name
        healed = t.fix()
        assert healed == healthy, 'wound %s healed imperfectly (bytes differ)' % name
        post = dexdoctor.Triage(healed).diagnose()
        assert not post.issues, 'wound %s leaves residual: %s' % (name, post.issues)
    print('dexdoctor OK: 5 planted pathologies detected + healed to exact original bytes')

    # --- P12/P13 anchors (r36 debt: the two dump-era pathologies from the
    # v7..v13 device rounds had no synthetic wounds) ---
    # P12: c1's insns header field claims ins=5 > regs=1 (wall-authored lying
    # header; ART VerifyCodeItem rejects the whole dex). Repair raises regs.
    bodies = _mk_dex_bodies('identical')
    t_b = dexdoctor.Triage(bodies).diagnose()
    assert not t_b.issues, 'healthy bodies dex triaged wounded: %s' % t_b.issues
    pat = st.pack('<HHHH', 1, 0, 0, 0) + st.pack('<II', 0, 1) + st.pack('<H', 0x000E)
    ci = bytes(bodies).find(pat)
    assert ci > 0, 'c1 header pattern not found'
    assert bytes(bodies).find(pat, ci + 1) < 0, 'c1 pattern must be unique (14B)'
    wf = bytearray(bodies)
    st.pack_into('<H', wf, ci + 2, 5)  # ins 0 -> 5 (domain violation)
    t = dexdoctor.Triage(bytes(wf)).diagnose()
    assert any(i.startswith('P12') for i in t.issues), 'P12 not detected: %s' % t.issues
    healed = t.fix()
    post = dexdoctor.Triage(healed).diagnose()
    assert not any(i.startswith('P12') for i in post.issues), 'P12 residual: %s' % post.issues
    # surgical: beyond the recomputed checksum/signature (header 0..32), the
    # only diffs are the planted wound (ins byte @ci+2: 0->5) and the repair
    # (regs byte @ci: 0x01->0x05) — ins/outs/tries/debug/insns_size/insns
    # and every offset stay byte-identical
    diffs = [k for k in range(32, len(bodies)) if healed[k] != bodies[k]]
    assert diffs == [ci, ci + 2], 'P12 repair must touch ONLY the regs byte, diffs=%s' % diffs
    assert st.unpack_from('<H', healed, ci) == (5,), 'regs must be raised to cover ins=5'

    # P13 (addr-patch path): catch_all=0x2E (OUT-OF-RANGE — v119 verdict:
    # the legality predicate is target-in-range, not must-be-move-exception)
    # with a LEGAL typed anchor at addr 0 in the same handler. Repair path 1
    # patches 0x2E -> 0 (the legal target) in place.
    d13a = _mk_dex_bodies('try_addr')
    t = dexdoctor.Triage(d13a).diagnose()
    assert any(i.startswith('P13') for i in t.issues), 'P13 addr-path not detected: %s' % t.issues
    healed = t.fix()
    post = dexdoctor.Triage(healed).diagnose()
    assert not any(i.startswith('P13') for i in post.issues), 'P13 addr-path residual: %s' % post.issues
    # the single catch-all byte 0x2e -> 0 (beyond the recomputed checksum header)
    diffs = [k for k in range(32, len(d13a)) if healed[k] != d13a[k]]
    assert len(diffs) == 1, 'addr patch must change exactly 1 byte, diffs=%s' % diffs
    assert healed[diffs[0]] == 0 and d13a[diffs[0]] == 0x2e, 'the changed byte must be the bad out-of-range catch_all 0x2e->0'

    # P13 (cleartries path): a pure size=0 catch-all with the BAD addr and no
    # legal anchor anywhere — repair path 3 zeroes the tries count (honest
    # propagation beats a rejected class).
    d13c = _mk_dex_bodies('try_clear')
    t = dexdoctor.Triage(d13c).diagnose()
    assert any(i.startswith('P13') for i in t.issues), 'P13 cleartries-path not detected: %s' % t.issues
    healed = t.fix()
    post = dexdoctor.Triage(healed).diagnose()
    assert not any(i.startswith('P13') for i in post.issues), 'P13 cleartries residual: %s' % post.issues
    # the c3 header's tries field 1 -> 0, everything else identical
    pat3 = st.pack('<HHHH', 2, 1, 0, 1) + st.pack('<II', 0, 2)
    c3i = bytes(d13c).find(pat3)
    assert c3i > 0, 'c3 header pattern not found'
    diffs = [k for k in range(32, len(d13c)) if healed[k] != d13c[k]]
    assert diffs == [c3i + 6], 'cleartries must flip only the tries byte, diffs=%s' % diffs
    assert st.unpack_from('<H', healed, c3i + 6) == (0,), 'tries count must be cleared'
    print('dexdoctor OK: P12 (regs raised, surgical) + P13 addr-patch (1 byte) '
          '+ P13 cleartries (tries=0) anchors green')


def _mk_dex_with_methods():
    """Synthetic DEX: class A (super: Object) with five coded methods —
    a static nop-wall, a real body (non-zero literal; invoke-statics the
    wall AND invoke-virtuals Object.vwall), two virtual nop-walls (vwall,
    uwall), and a StubSafe-shaped ctor stub (invoke-direct <init> +
    return-void). Finding #13 anchors: `wall` is directly hot; `vwall`
    is dispatch-hot only (nothing names A.vwall — the invoke targets the
    Object base it overrides); `uwall` stays cold. Shared by the covdebt
    anchor."""
    import struct as st2
    import hashlib as hl
    import zlib
    strings = ['Lcom/x/A;', 'Ljava/lang/Object;', 'I', 'V',
               'wall', 'real', 'vwall', '<init>', 'uwall']
    hdr = bytearray(0x70)
    hdr[0:8] = b'dex\n035\x00'
    str_ids_off, n_str = 0x70, len(strings)
    type_ids_off = str_ids_off + n_str * 4          # 4 types (0..3)
    proto_ids_off = type_ids_off + 4 * 4            # 2 protos
    method_ids_off = proto_ids_off + 2 * 12         # 7 methods
    class_defs_off = method_ids_off + 7 * 8         # 1 class
    data_off = class_defs_off + 32
    # data: string blobs
    blob = bytearray()
    str_offs = []
    for s in strings:
        str_offs.append(data_off + len(blob))
        blob += bytes([len(s)]) + s.encode() + b'\x00'
    class_data_off = data_off + len(blob)
    # class_data: 0 fields, 3 direct, 2 virtual — code offsets patched later
    cd_placeholder_len = 32
    code0_off = (class_data_off + cd_placeholder_len + 3) & ~3
    wall = b'\x00\x00\x12\x00\x0f\x00'      # nop; const/4 v0,0; return v0
    # const/4 v0,1; invoke-virtual {v0}, Object.vwall(m5);
    # invoke-static {}, wall(m0); return v0  (real; seeds direct+dispatch hot)
    real = b'\x12\x10\x6e\x10\x05\x00\x00\x00\x71\x00\x00\x00\x00\x00\x0f\x00'
    init = b'\x70\x10\x04\x00\x00\x00\x0e\x00'  # invoke-direct {v0}, m4; return-void
    vwall = b'\x00\x00\x0e\x00'             # nop; return-void
    uwall = b'\x00\x00\x0e\x00'             # nop; return-void (unreferenced)
    code1_off = code0_off + 16 + len(wall)
    code1_off = (code1_off + 3) & ~3
    code2_off = (code1_off + 16 + len(real) + 3) & ~3
    code3_off = (code2_off + 16 + len(init) + 3) & ~3
    code4_off = (code3_off + 16 + len(vwall) + 3) & ~3

    def uleb(n):
        out = bytearray()
        while True:
            b = n & 0x7f
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    cd = (uleb(0) + uleb(0) + uleb(3) + uleb(2)
          + uleb(0) + uleb(0x9) + uleb(code0_off)   # direct: wall (static)
          + uleb(1) + uleb(0x1) + uleb(code1_off)   # direct: real
          + uleb(2) + uleb(0x10001) + uleb(code2_off)  # direct: <init> (ctor stub)
          + uleb(2) + uleb(0x1) + uleb(code3_off)   # virtual: vwall (diff restarts)
          + uleb(4) + uleb(0x1) + uleb(code4_off))  # virtual: uwall (midx 2+4=6)
    assert len(cd) <= cd_placeholder_len

    out = bytearray(hdr)
    out += b''.join(st2.pack('<I', o) for o in str_offs)          # string_ids
    out += st2.pack('<IIII', 0, 1, 2, 3)                          # type_ids
    out += st2.pack('<III', 2, 2, 0)                              # proto ()I
    out += st2.pack('<III', 3, 3, 0)                              # proto ()V
    out += st2.pack('<HHI', 0, 0, 4) + st2.pack('<HHI', 0, 0, 5) \
        + st2.pack('<HHI', 0, 1, 6) + st2.pack('<HHI', 0, 1, 7) \
        + st2.pack('<HHI', 1, 1, 7) + st2.pack('<HHI', 1, 1, 6) \
        + st2.pack('<HHI', 0, 1, 8)                               # method_ids
    out += st2.pack('<IIIIIIII', 0, 0x1, 1, 0, 0xFFFFFFFF,
                    0, class_data_off, 0)                         # class_def (super=Object)
    assert len(out) == data_off
    out += blob[:class_data_off - data_off]                       # strings
    out += cd
    out += b'\x00' * (code0_off - len(out))

    def code_item(insns):
        return st2.pack('<HHHHII', 1, 0, 0, 0, 0, len(insns) // 2) + insns

    out += code_item(wall)
    out += b'\x00' * (code1_off - len(out))
    out += code_item(real)
    out += b'\x00' * (code2_off - len(out))
    out += code_item(init)
    out += b'\x00' * (code3_off - len(out))
    out += code_item(vwall)
    out += b'\x00' * (code4_off - len(out))
    out += code_item(uwall)
    st2.pack_into('<IIII', out, 56, n_str, str_ids_off, 4, type_ids_off)
    st2.pack_into('<IIII', out, 72, 2, proto_ids_off, 0, 0)
    st2.pack_into('<IIII', out, 88, 7, method_ids_off, 1, class_defs_off)
    st2.pack_into('<II', out, 104, len(out) - data_off, data_off)
    st2.pack_into('<I', out, 32, len(out))
    st2.pack_into('<I', out, 36, 0x70)
    st2.pack_into('<I', out, 40, 0x12345678)
    out[12:32] = hl.sha1(bytes(out[32:])).digest()
    st2.pack_into('<I', out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
    return bytes(out)


def test_covdebt():
    """covdebt (r33): wall predicate + class_data walk on a synthetic dex —
    wall counted, real body not, direct/virtual lists both walked. The
    ctor-stub anchor (finding #10): StubSafe's synthesized constructor body
    (invoke-direct <init> + return-void, no nops) is neither debt nor
    'real' — it must land in its own stats bucket. Finding #12: nop padding
    is not required — a bare zero-return stub (even a lone return-void) is
    wall-shaped; a genuine zero body is donor-decidable, not provable."""
    import covdebt
    d = _mk_dex_with_methods()
    # predicate unit anchors
    assert covdebt.is_nop_wall(b'\x00\x00\x0e\x00')                    # nop + return
    assert covdebt.is_nop_wall(b'\x0e\x00')                            # bare return: wall-shaped (#12)
    assert covdebt.is_nop_wall(b'\x16\x00\x00\x00\x10\x00')            # const-wide/16 0 + return-wide (#12)
    assert not covdebt.is_nop_wall(b'\x00\x00\x12\x50\x0f\x00')        # non-zero literal (11n high nibble)
    assert not covdebt.is_nop_wall(b'\x00\x00\x6e\x10\x00\x00\x00\x00\x0e\x00')  # invoke
    assert not covdebt.is_nop_wall(b'\x00\x01\x00\x00\x0e\x00')        # payload, not nop
    stats, debt = covdebt.extract_debt(d)
    assert (stats['methods'], stats['coded']) == (5, 5), stats
    assert (stats['nop_wall'], stats['real'], stats['no_code']) == (3, 1, 0), stats
    assert stats['ctor_stub'] == 1, stats
    by_name = {e['name']: e for e in debt}
    assert set(by_name) == {'wall', 'vwall', 'uwall'}
    w, v, u = by_name['wall'], by_name['vwall'], by_name['uwall']
    assert w['static'] and w['kind'] == 'direct' and w['proto'] == '()I'
    assert w['class'] == 'Lcom/x/A;' and w['body_bytes'] == 6
    assert v['kind'] == 'virtual' and v['proto'] == '()V' and not v['clinit']
    # finding #13: hot = reachable from real code. `real` invoke-statics
    # `wall` (midx 0) -> directly hot. Nothing names A.vwall; the invoke-
    # virtual targets its Object base -> dispatch-hot. `uwall` shares
    # vwall's exact body yet is unreferenced -> cold (reachability, not
    # shape, decides).
    assert stats['hot'] == 2, stats
    assert w['hot'] and w['method_idx'] == 0
    assert v['hot'] and v['method_idx'] == 2
    assert not u['hot']
    print('covdebt OK: 3/5 synthetic methods flagged as debt, ctor stub '
          'counted separately, direct + dispatch hot reachability anchored')


def test_stubsafe_ctor_stub():
    """Finding #10 (family-3 爱加密 empirical): a nop-wall CONSTRUCTOR never
    verifies ('Constructor returning without calling superclass
    constructor') — load-time VerifyError shell-free, cascading to every
    subclass at dexopt. StubSafe's ctor-stub branch is anchored Java-side
    by `StubSafe --selftest` (synthetic, in-memory: object super / sibling
    this-chain / undeclared-super ref / assumed-noarg fallback / non-ctor
    wall kept). SKIP loudly when the dexlib toolchain is not provisioned
    (user-side policy: jars live outside the repo)."""
    repack_dir = os.environ.get('EXUVIA_DEXLIB', '/workspace/tools/dexlib')
    jars = 'dexlib2-2.5.2.jar:util-2.5.2.jar:guava-31.1-jre.jar:.'
    if not (os.path.exists(os.path.join(repack_dir, 'StubSafe.class'))
            and os.path.exists(os.path.join(repack_dir, 'dexlib2-2.5.2.jar'))):
        print('stubsafe ctor-stub anchor: SKIP '
              '(dexlib toolchain not provisioned — StubSafe --selftest runs '
              'wherever the jars live)')
        return
    r = subprocess.run(['java', '-cp', jars, 'StubSafe', '--selftest'],
                       cwd=repack_dir, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0 and 'ALL GREEN' in r.stdout, r.stdout + r.stderr
    for line in [l for l in r.stdout.strip().split('\n') if l.strip()]:
        print('  ' + line)


def test_fart_plan():
    """fart_plan (r33): debt -> actions (invoke/construct/init_class/skip),
    receiver synthesis, dummy args, component tiering (dotted + descriptor).
    Finding #13: a `hot` debt entry (wall named by an in-dex invoke site)
    forms its own tier ranking ahead of component; pre-#13 debt JSONs lack
    the key and must plan exactly as before."""
    import fart_plan
    base = {'access': 0x1, 'class_abstract': False, 'static': False,
            'abstract': False, 'constructor': False, 'clinit': False,
            'kind': 'virtual', 'return': 'V', 'body_bytes': 6}
    debt = {'dex': 'synthetic', 'debt': [
        dict(base, **{'class': 'Lcom/a/Svc;', 'name': 'onX',
                      'proto': '(I)V', 'params': ['I']}),
        dict(base, **{'class': 'Lcom/a/Svc;', 'name': '<init>',
                      'proto': '()V', 'params': [], 'constructor': True,
                      'kind': 'direct'}),
        dict(base, **{'class': 'Lcom/a/Util;', 'name': 's',
                      'proto': '()V', 'params': [], 'static': True,
                      'access': 0x9, 'kind': 'direct'}),
        dict(base, **{'class': 'Lcom/a/Abs;', 'name': 'm', 'proto': '()V',
                      'params': [], 'class_abstract': True}),
        dict(base, **{'class': 'Lcom/a/Svc;', 'name': '<clinit>',
                      'proto': '()V', 'params': [], 'clinit': True,
                      'access': 0x8, 'kind': 'direct'}),
        dict(base, **{'class': 'Lcom/a/Op;', 'name': 'a',
                      'proto': '(I)V', 'params': ['I'], 'hot': True,
                      'method_idx': 42}),
    ]}
    out = fart_plan.make_plan(debt, ['com.a.Svc'])
    assert out['summary']['entries'] == 6
    assert out['summary']['skipped_abstract'] == 1
    assert out['summary']['hot'] == 1
    assert out['summary']['by_tier'] == {'hot': 1, 'component': 3, 'rest': 2}
    by = {(e['class'], e['name']): e for e in out['plan']}
    onx = by[('com.a.Svc', 'onX')]
    assert onx['action'] == 'invoke' and onx['receiver'] == 'alloc'
    assert onx['tier'] == 'component' and onx['params'] == ['int']
    assert onx['args'] == [{'kind': 'prim', 'box': 'java.lang.Integer', 'value': 0}]
    assert by[('com.a.Util', 's')]['receiver'] == 'static'
    assert by[('com.a.Util', 's')]['tier'] == 'rest'
    assert by[('com.a.Svc', '<init>')]['action'] == 'construct'
    assert by[('com.a.Svc', '<clinit>')]['action'] == 'init_class'
    assert by[('com.a.Abs', 'm')]['action'] == 'skip'
    assert 'abstract' in by[('com.a.Abs', 'm')]['reason']
    assert by[('com.a.Op', 'a')]['tier'] == 'hot'
    # hot tier sorts ahead of component, component ahead of the rest tier
    assert out['plan'][0]['tier'] == 'hot'
    assert out['plan'][1]['tier'] == 'component'
    assert out['plan'][-1]['tier'] in ('component', 'rest')
    # descriptor form of the components list normalizes identically
    out2 = fart_plan.make_plan(debt, ['Lcom/a/Svc;'])
    assert [e['tier'] for e in out2['plan']] == [e['tier'] for e in out['plan']]
    print('fart_plan OK: 6 actions planned, hot/component tiering, '
          'receiver/args correct')


def test_jnitrace_arms():
    """--arms v2 recursion anchor: a guard sitting on ANOTHER guard's null arm
    is invisible to the base trace and to single-flip v1 — the worklist must
    fork it as a depth-2 flip-set. Synthetic shape: GetObjectField (slot 95,
    object-field read -> forkable 'field:' token) guarded by CBZ; the null arm
    performs a second guarded read."""
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print('SKIP jnitrace arms (unicorn not installed — unavailable semantics)')
        return
    with tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, 'guards.so')
        eh = bytearray(64)
        eh[0:4] = b'\x7fELF'
        eh[4] = 2
        eh[5] = 1
        eh[6] = 1
        eh[16:18] = struct.pack('<H', 3)
        eh[18:20] = struct.pack('<H', 183)
        struct.pack_into('<Q', eh, 0x20, 64)
        struct.pack_into('<H', eh, 0x36, 64)
        struct.pack_into('<H', eh, 0x38, 56)
        struct.pack_into('<H', eh, 0x3A, 1)
        ph = bytearray(56)
        struct.pack_into('<I', ph, 0, 1)
        struct.pack_into('<Q', ph, 8, 0x1000)
        struct.pack_into('<Q', ph, 16, 0x1000)
        struct.pack_into('<Q', ph, 32, 0x100)
        struct.pack_into('<Q', ph, 40, 0x100)
        code = b''.join(struct.pack('<I', w) for w in (
            0xAA0003F4,  # mov  x20, x0          (save env)
            0xF9400008,  # ldr  x8, [x0]         (functions table)
            0xD2800002,  # movz x2, #0
            0xF9417D09,  # ldr  x9, [x8, #760]   (GetObjectField, slot 95)
            0xD63F0120,  # blr  x9               -> token1 in x0
            0xB4000040,  # cbz  x0, +2           guard1 -> null arm
            0x14000007,  # b    +7               (done)
            0xAA1403E0,  # null1: mov x0, x20    (restore env)
            0xD2800001,  #        movz x1, #0
            0xD2800002,  #        movz x2, #0
            0xF9417D09,  #        ldr x9, [x8, #760]
            0xD63F0120,  #        blr x9         -> token2
            0xB4000020,  #        cbz x0, +1     guard2 (base path never reaches)
            0xD65F03C0,  # done:  ret
        ))
        img = bytes(eh) + bytes(ph)
        img += b'\0' * (0x1000 - len(img))
        img += code + b'\0' * (0x100 - len(code))
        open(so, 'wb').write(img)
        out = os.path.join(td, 'tr')
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'jnitrace.py'), so,
             '--fn', '0x1000', '--arms', '--out', out],
            capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f'jnitrace exit {r.returncode}: {r.stderr}'
        g = json.load(open(os.path.join(out, '0x1000.guards.json')))
        assert len(g['base']) == 1, f'base path sees only guard1: {g["base"]}'
        assert len(g['runs']) == 2, f'BFS must fork depth-1 {{t1}} and depth-2 {{t1,t2}}: {g["runs"]}'
        assert len(g['runs'][1]['chain']) == 2, 'second run forks the NESTED guard'
        assert g['runs'][1]['new_guards'] == 0, 'depth-2 arm discovers nothing new'
        assert os.path.exists(os.path.join(out, 'trace_0x1000.null1.txt'))
        deep = open(os.path.join(out, 'trace_0x1000.null1.txt')).read()
        assert deep.count('GetObjectField') == 2, f'both producers on the deep arm: {deep}'
        base = open(os.path.join(out, 'trace_0x1000.txt')).read()
        assert base.count('GetObjectField') == 1, 'base path takes the non-null arm'
        print('jnitrace arms OK: nested guard recursively forked (depth-2 flip-set)')


def _nrv_pack_events(events):
    """Pack decoder-read-order events [('bit',b)|('byte',x)] into an NRV
    stream: a 32-bit LE word materializes when its first bit is produced
    (reader consumes MSB first, exactly 32 bits per word); literal/match
    bytes flush right after the word they were produced under."""
    import struct as st2
    out = bytearray()
    bitq, byteq = [], []

    def flush():
        if not bitq and not byteq:
            return
        w = 0
        for k, b in enumerate(bitq):
            w |= b << (31 - k)
        out.extend(st2.pack('<I', w))
        out.extend(byteq)
        bitq.clear()
        byteq.clear()

    for kind, v in events:
        if kind == 'bit':
            bitq.append(v)
            if len(bitq) == 32:
                flush()
        else:
            byteq.append(v)
    flush()
    return bytes(out)


# end-marker bit sequences driving each m_off loop to 0x1000002 (so that
# (m_off-3)*256 + 0xff == 0xffffffff, the stream terminator); DFS-derived,
# forward-verified.
_END_2E = [0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1,
           0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 0, 1]
_END_2B = [0] * 44 + [1, 0, 0, 1]


def test_upxunpack():
    """upxunpack (r34): NRV2E round-trip with literal + repeat-match + end
    marker on a synthetic stream; 2B/2D literal-only streams; arm64 call
    filter 0x52 inverse; PackHeader end-to-end via unpack()."""
    import struct as st2
    import upxunpack
    # NRV2E: 'A' literal, then 7-copy match (m_off=1, m_len=6), end marker
    ev = ([('bit', 1), ('byte', 0x41)]                       # literal 'A'
          + [('bit', b) for b in [0, 0, 1]]                  # match: m_off->2 == last(1)
          + [('bit', b) for b in [0, 0, 1, 1]]               # m_len long form -> 6
          + [('bit', 0)]                                     # exit literal loop
          + [('bit', b) for b in _END_2E] + [('byte', 0xff)])
    stream = _nrv_pack_events(ev)
    out, used = upxunpack.nrv_decompress(stream, 'nrv2e', 32)
    assert out == b'AAAAAAAA' and used == len(stream), (out, used, len(stream))
    # 2B / 2D literal-only streams hit the same terminator
    for algo, end in (('nrv2b', _END_2B), ('nrv2d', _END_2E)):
        ev2 = ([('bit', 1), ('byte', 0x41), ('bit', 0)]
               + [('bit', b) for b in end] + [('byte', 0xff)])
        s2 = _nrv_pack_events(ev2)
        out2, used2 = upxunpack.nrv_decompress(s2, algo, 32)
        assert out2 == b'A' and used2 == len(s2), (algo, out2, used2)
    # arm64 filter 0x52: word at index i gets low26 = (w - i) & 0x3ffffff
    buf = bytearray(16)
    st2.pack_into('<I', buf, 8, 0x94000000 | ((2 + 0x1234) & 0x3ffffff))
    fixed, n = upxunpack.unfilter_arm64_calls(bytes(buf))
    assert n == 1
    assert st2.unpack_from('<I', fixed, 8)[0] == (0x94000000 | 0x1234)
    # PackHeader end-to-end: synthetic packed file, one block, ftid 0
    ph = b'\xaa\xbb\xcc\xdd' + b'UPX!' + st2.pack('<III', 0, 8, 8) \
        + b'\x00' * 4
    binfo = st2.pack('<IIBBBB', 8, len(stream), 8, 0, 0, 0)
    packed = b'PAD!' + ph + binfo + stream + b'\0' * 8
    out3, rep = upxunpack.unpack(packed)
    assert out3 == b'AAAAAAAA', out3
    assert rep['pack_header'] == 4 and rep['tail_zero_padded'] == 0
    assert len(rep['blocks']) == 1 and rep['decompressed'] == 8
    print('upxunpack OK: 2E/2B/2D synthetic streams, filter 0x52, PackHeader e2e')


if __name__ == '__main__':
    test_so_emulator()
    test_so_emulator_dlsym_namespace()
    test_so_emulator_libc_surface()
    test_rc4_vector()
    test_recon_smoke()
    test_disasm()
    test_sigx()
    test_sm4recon()
    test_elfrecon()
    test_repair_pipeline()
    test_hollow_precheck()
    test_repair_multi_donor_stage_names()
    test_restore_forwarding_shell()
    test_donormerge()
    test_shell_asset_rule()
    test_dexdoctor()
    test_bodies_to_donor()
    test_fidelity()
    test_rc4mat()
    test_covdebt()
    test_fart_plan()
    test_jnitrace_arms()
    test_upxunpack()
    test_stubsafe_ctor_stub()
    test_fidelity_bodies()
    test_verify_device()
    print('trackb selftest: ALL GREEN')
