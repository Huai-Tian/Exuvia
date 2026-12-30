"""hollowfill 无壳预检（NP4 Dex2C verdict 2026-12-30）：本次修复是否
真的要摘壳。1.9.0 hollowfill 的触发门（native+LIFECYCLE 名 → 桩必死 →
合成）在 E5 时代成立的前提是那是壳——Chrysalis 的 so 是防线载体，摘壳后
桩必死。NP Dex2C 反转了世界：无 manifest 劫持、无壳类、无壳资产，桩+so
是完整活体（RegisterNatives 运行时注册真实现）——合成反而毁掉真体。
判据三面（任一命中 = 有壳 = 现行合成线照走）：
  1. manifest 手术面：组件/工厂类不在 ship 集（劫持铁证——ProxyApplication
     / StubApp / appComponentFactory 形态全在此）
  2. 壳类面：ship 集 ∩ SHELL_PREFIXES
  3. 壳资产面：packed 清单 ∩ repair.is_shell_asset
E5/B1/E6/E7 全部有劫持 → 回归面安全；NP4 三面全空 → 免疫模式。
"""
import argparse
import json
import sys
import zipfile
import os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('packed')
    ap.add_argument('dexes', nargs='+', help='ship-channel dex paths')
    args = ap.parse_args()

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import dexclean
    import repair

    klasses = set()
    for p in args.dexes:
        try:
            data = open(p, 'rb').read()
            if data[:4] != b'dex\n':
                continue
            dex = dexclean.Dex(data)
            klasses |= {n for _, n, _ in dex.class_defs()}
        except Exception:
            continue

    reasons = []
    # 1. manifest surgery face
    try:
        manifest = zipfile.ZipFile(args.packed).read('AndroidManifest.xml')
        surgery = repair.find_manifest_surgery(manifest, klasses)
        if surgery:
            reasons.append('manifest-hijack:%d' % len(surgery))
    except Exception as e:
        reasons.append('manifest-unreadable:%s' % e)
    # 2. shell-class face
    shell_cls = {n for n in klasses
                 if n.startswith(dexclean.SHELL_PREFIXES)}
    if shell_cls:
        reasons.append('shell-classes:%d' % len(shell_cls))
    # 3. shell-asset face
    try:
        shell_assets = {i.filename for i in zipfile.ZipFile(args.packed).infolist()
                        if repair.is_shell_asset(i.filename)}
        if shell_assets:
            reasons.append('shell-assets:%d' % len(shell_assets))
    except Exception as e:
        reasons.append('packed-unreadable:%s' % e)

    print(json.dumps({
        'shell_detected': bool(reasons),
        'reasons': reasons,
        'ship_classes': len(klasses),
    }))


if __name__ == '__main__':
    main()
