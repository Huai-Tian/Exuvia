"""Battle replay regression lock (1.16.40) — the machine execution of the
anti-drift discipline: old battles' repair verdicts are FROZEN; any pipeline
change that moves them must be an explicit, reviewed act of record.

Why: the repair pipeline is a pure local deterministic computation — every
archived battle (packed apk + its positional dex inputs) can be replayed
without a device, and its verdict lines (triage, surgery, salvage, immunity
gates, restore/stubsafe aggregates, shipped dexes) compared against a
checked-in golden. Synthetic selftest anchors protect predicate semantics;
THIS lock protects the historical battle INTEGRATION LAYER — the gap the
maintainer's whack-a-mole concern named (1.16.35's stale P13 anchor proved
green tests can outlive their meaning; 1.16.36/39 landed without any
old-battle replay).

Usage:
  replay_suite.py                        # check mode: replay all, diff goldens
  replay_suite.py --battle np4          # subset
  replay_suite.py --update-golden       # (re)write goldens — allowed ONLY with
                                        # an intended-behavior-change record
  replay_suite.py --update-golden --battle np2

Golden files: trackb/golden/<battle>.golden — reviewable text. Two families:
  VERDICT lines — exact, order-preserving, path-normalized
  (temp workspaces as <TMP>, the sample lab dir as <LAB> — maintainer
  machine paths never freeze into goldens)
  BULK summaries — families too large to inline (keep-nopwall/keep-native/
  restore/doctor per-method lines) collapse to count + sha256(sorted lines),
  so a drift is caught AND localized by count, without megabyte goldens.

The suite never touches the device; device re-verification stays a human
gate reserved for golden drift on a shared-predicate change.

Portability semantics (the lock's honest boundary): the goldens ARE repo
artifacts — anyone can read the frozen verdicts and a behavior-moving PR
shows its golden diff in review even without running anything. The battle
INPUTS are maintainer-machine assets (commercial packer output, ~100MB —
user-side like the dexlib jars; the repo ships source only). Where no
sample exists the suite SKIPS and, if nothing ran, exits loudly with
NOT-EXERCISED — skipped is never passed. Portable, sample-free CI is the
synthetic selftest's job; this gate runs on the machine where pipeline
changes land.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN_DIR = os.path.join(HERE, 'golden')
DEFAULT_LAB = r'C:\Users\User\Documents\workspace\chrysalis-lab'
DEFAULT_EXUVIA = os.path.normpath(os.path.join(HERE, '..', 'target', 'release', 'exuvia.exe'))
DEFAULT_DEXLIB = r'C:\Users\User\Documents\workspace\tools\dexlib'

# verdict-line families (exact, ordered) — the behavior that matters
_VERDICT_RE = (
    r'^\[clean:',
    r'^\[hollow',
    r'^\[surgery\]',
    r'^\[rsynth\]',
    r'^\[deweave:',
    r'^\[dex-fix:',
    r'^\[repair\] shell assets removed',
    r'^\[sign\]',
    r'stubsafe: \d+ method\(s\) synthesized',
    r'stubsafe: FAILED',
    r'dexlib2 standard layout',
)
# bulk families — collapse to count + sorted-hash
_BULK_MARKS = ('keep-nopwall', 'keep-native', '[restore:', '[doctor',
               'graft-bad', 'graft-polluted', 'graft-drift', 'surg ')

_TMP_RE = re.compile(
    r'[A-Za-z]:\\[^\s"\\]*(?:\\[^\s"\\]*)*?\\exuvia-repair\\[0-9a-f]+')


def _norm(line, lab=None):
    line = _TMP_RE.sub('<TMP>', line)
    if lab:
        # 输入样本/产物路径的 lab 前缀归一（1.16.47 release 清理：金样不再冻结
        # 维护者机绝对路径；盘符与用户名永不入库，跨机 review 只看相对语义）。
        line = line.replace(lab + os.sep, '<LAB>' + os.sep)
    return line


def _labdir(args, p):
    return p if os.path.isabs(p) else os.path.join(args.lab, p)


def battles(args):
    """registry: name -> (packed, ordered dex inputs, extra argv)"""
    b1_dexes = ['b1-dexdata2\\f1.dex', 'b1-dexdata2\\hidden1.dex'] + \
               ['b1-dexdata2\\f%d.dex' % i for i in range(2, 10)]
    np2_dexes = ['np2-harvest\\classes.dex'] + \
                ['np2-harvest\\classes%d.dex' % i for i in range(2, 15)]
    np3_dexes = ['np3-mem3\\classes.dex'] + \
                 ['np3-mem3\\classes%d.dex' % i for i in range(2, 14)]
    np4_dexes = ['np4-dex\\classes.dex'] + \
                 ['np4-dex\\classes%d.dex' % i for i in range(2, 14)]
    np5_dexes = ['np5-dex\\classes.dex'] + \
                 ['np5-dex\\classes%d.dex' % i for i in range(2, 14)]
    np6_dexes = ['np6-dex\\classes.dex'] + \
                 ['np6-dex\\classes%d.dex' % i for i in range(2, 14)]
    np7_dexes = ['np7-dex\\classes.dex'] + \
                 ['np7-dex\\classes%d.dex' % i for i in range(2, 14)]
    np8_dexes = ['np8-dex\\classes.dex'] + \
                 ['np8-dex\\classes%d.dex' % i for i in range(2, 14)]
    np9_dexes = ['np9-dex\\classes.dex'] + \
                 ['np9-dex\\classes%d.dex' % i for i in range(2, 14)]
    return {
        'b1': ('b1-target2.apk', b1_dexes, []),          # tosks 抽取重建族
        'np2': ('np2-dexvmp.apk', np2_dexes, []),        # CVM L3 跨 dex 载体
        'np3': ('np3-extract.apk', np3_dexes, []),       # dpt 抽取壳 + 三判据术后输入
        'np4': ('np4-dex2c.apk', np4_dexes, []),         # dex2c 无壳免疫
        'np5': ('np5-vmp.apk', np5_dexes, []),           # NPVMP native VM 无壳免疫
        'np6': ('np6-flow.apk', np6_dexes, []),         # 控制流混淆 8.0 天然透明
        'np7': ('np7-super.apk', np7_dexes, []),         # 超级混淆 5.0 重命名引擎透明
        'np8': ('np8-combo.apk', np8_dexes, []),         # 一键组合拳（终验）
        'np9': ('np9-res.apk', np9_dexes, []),           # 资源加密活壳（raw-name 通道）
    }


def extract_verdicts(result_json_text, lab=None):
    """JSON stdout of `exuvia repair` -> (verdict lines, bulk summaries)."""
    res = json.loads(result_json_text)
    verdict = []
    summary_fields = ('success', 'error', 'final_size', 'restore_count',
                      'stubsafe_count', 'shell_assets_removed',
                      'surgery_removed', 'deweave_restored', 'hollow_filled')
    for k in summary_fields:
        if k in res:
            v = res[k]
            if isinstance(v, list):
                verdict.append('%s = [%d items] %s' % (k, len(v), '; '.join(_norm(x, lab) for x in v[:8])))
            else:
                verdict.append('%s = %s' % (k, v))
    bulk = {}
    for line in res.get('log', []):
        line = line.strip()
        if not line:
            continue
        n = _norm(line, lab)
        if any(re.search(p, n) for p in _VERDICT_RE):
            verdict.append(n)
        elif any(m in n for m in _BULK_MARKS):
            key = n.split(' ')[0] + ''.join(
                ':' + m for m in _BULK_MARKS if m in n)
            entry = bulk.setdefault(key, [])
            entry.append(n)
    bulk_out = []
    for key in sorted(bulk):
        lines = sorted(bulk[key])
        h = hashlib.sha256(('\n'.join(lines)).encode('utf-8')).hexdigest()[:16]
        bulk_out.append('BULK %s count=%d sha=%s' % (key, len(lines), h))
    return verdict, bulk_out


def run_battle(args, name, packed, dexes, extra):
    out_dir = os.path.join(args.lab, 'replay')
    os.makedirs(out_dir, exist_ok=True)
    out_apk = os.path.join(out_dir, name + '.apk')
    cmd = [args.exuvia, 'repair', _labdir(args, packed)]
    cmd += [_labdir(args, d) for d in dexes]
    cmd += ['--out', out_apk] + list(extra)
    env = dict(os.environ)
    env['EXUVIA_DEXLIB'] = args.dexlib
    print('[replay:%s] running: %d inputs -> %s' % (name, len(dexes), out_apk))
    r = subprocess.run(cmd, capture_output=True, timeout=3600, env=env)
    out = r.stdout.decode('utf-8', 'replace')
    try:
        verdict, bulk = extract_verdicts(out, args.lab)
    except json.JSONDecodeError as e:
        print('[replay:%s] FAILED — stdout is not JSON (%s)' % (name, e))
        print(out[-2000:])
        return None
    return verdict + ['--- bulk ---'] + bulk


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--battle', action='append',
                    help='subset (repeatable); default = all')
    ap.add_argument('--update-golden', action='store_true')
    ap.add_argument('--lab', default=DEFAULT_LAB)
    ap.add_argument('--exuvia', default=DEFAULT_EXUVIA)
    ap.add_argument('--dexlib', default=DEFAULT_DEXLIB)
    args = ap.parse_args()

    reg = battles(args)
    names = args.battle or list(reg)
    for n in names:
        if n not in reg:
            sys.exit('unknown battle: %s (have: %s)' % (n, ', '.join(reg)))
    os.makedirs(GOLDEN_DIR, exist_ok=True)

    failures = 0
    ran = 0
    skipped = 0
    for name in names:
        packed, dexes, extra = reg[name]
        missing = [p for p in [_labdir(args, packed)]
                   + [_labdir(args, d) for d in dexes] if not os.path.exists(p)]
        if missing:
            skipped += 1
            print('[replay:%s] SKIP — inputs not on this machine: %s'
                  % (name, missing[:3]))
            continue
        lines = run_battle(args, name, packed, dexes, extra)
        if lines is None:
            failures += 1
            continue
        golden_path = os.path.join(GOLDEN_DIR, name + '.golden')
        if args.update_golden:
            open(golden_path, 'w', encoding='utf-8', newline='\n').write(
                '\n'.join(lines) + '\n')
            print('[replay:%s] golden written: %d lines' % (name, len(lines)))
            ran += 1
            continue
        if not os.path.exists(golden_path):
            print('[replay:%s] FAIL — no golden (run --update-golden first)' % name)
            failures += 1
            continue
        golden = open(golden_path, encoding='utf-8').read().splitlines()
        if golden == lines:
            print('[replay:%s] PASS — verdicts identical (%d lines)' % (name, len(lines)))
            ran += 1
            continue
        failures += 1
        print('[replay:%s] DRIFT — verdicts moved:' % name)
        import difflib
        for d in difflib.unified_diff(golden, lines, 'golden', 'replay', lineterm='', n=1):
            print('   ', d[:200])
    if failures:
        sys.exit('replay suite: %d battle(s) drifted — pipeline behavior '
                 'moved; either fix the regression or re-record the golden '
                 'with an intended-behavior-change entry' % failures)
    if ran == 0:
        # NOT-EXERCISED IS NOT PASSED: without the maintainer sample set
        # (chrysalis-lab — user-side assets, same policy as the dexlib
        # jars; commercial packer output never enters the repo) the lock
        # verifies nothing on this machine. Portable CI is the synthetic
        # selftest's job; this gate runs where the pipeline changes land.
        sys.exit('replay suite: NOT EXERCISED — 0 of %d battles runnable '
                 '(sample set absent). Skipped is not passed; this gate '
                 'belongs on the maintainer machine.' % len(names))
    if skipped:
        print('[replay] note: %d battle(s) skipped (samples absent) — '
              'verdicts above cover the %d runnable' % (skipped, ran))
    print('replay suite: ALL LOCKED (%d/%d runnable)' % (ran, len(names)))


if __name__ == '__main__':
    main()
