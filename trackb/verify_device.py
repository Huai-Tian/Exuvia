#!/usr/bin/env python3
"""verify_device.py — on-device final acceptance (the gate after the five).

  verify_device.py <apk> --package <pkg> --activity <act>
                    [--adb PATH] [--wait 5] [--shots DIR] [--json] [--verbose]

The five desk gates (verify_all.py, SKILL §7) prove the artifact on the
workbench; this one proves the DEVICE agrees: install, cold launch, a
process-alive probe, screenshot evidence, and a crash sweep over logcat.
One command, one verdict — the hand-performed device confirmation of the
12-round era becomes reproducible (2026-12-25 tosks repair line closed the
loop: this exact sequence passed the self-collected repair in one run).

Policy (loud, never destructive):
  - install uses `install -r` (replace, keeps app data). A signature
    conflict fails LOUDLY with the installer's own words — uninstalling the
    user's app is a human decision, never ours.
  - crash sweep greps the full logcat buffer for FATAL EXCEPTION /
    AndroidRuntime lines naming the package; any hit = FAIL with the lines.
  - process-alive is probed AFTER the wait window, not at launch: a
    crash-on-start that lingers for a second still dies within the window.

Exit codes: 0 = PASS, 1 = FAIL (verdict printed), 2 = environment error
(no adb executable, no device attached — loud message, never a traceback).
"""
import argparse
import json
import os
import subprocess
import sys
import time


def run(cmd, timeout=120):
    """(returncode, stdout+stderr text) — adb mixes streams freely."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return None, None
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('apk')
    ap.add_argument('--package', required=True)
    ap.add_argument('--activity', required=True,
                    help='full component, e.g. detect.screenshot/.MainActivity')
    ap.add_argument('--adb', default='adb', help='adb executable (default: %(default)s)')
    ap.add_argument('--wait', type=int, default=5,
                    help='seconds to let the app settle before the liveness probe '
                         '(default: %(default)s — a crash-on-start must die inside it)')
    ap.add_argument('--shots', default='.', help='directory for screenshot evidence')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()

    rep = {'apk': os.path.abspath(args.apk), 'package': args.package,
           'activity': args.activity, 'device': None, 'install': None,
           'launch': None, 'pid_alive': False, 'pid': None,
           'screenshot': None, 'fatal_lines': [], 'verdict': None}

    adb = [args.adb]
    if not os.path.isfile(args.apk):
        die_env(rep, args, 'apk not found: %s' % args.apk)

    rc, out = run(adb + ['devices'], timeout=30)
    if rc is None:
        die_env(rep, args, 'adb executable not found: %s (use --adb PATH)' % args.adb)
    devices = [l.split()[0] for l in out.splitlines()
               if l.strip() and not l.startswith('List of devices') and l.strip().endswith('device')]
    if not devices:
        die_env(rep, args, 'no device attached (adb devices says nothing usable)')
    rep['device'] = devices[0]

    # 1. install (-r keeps app data; signature conflicts fail loudly with
    #    the installer's own words — uninstalling user apps is not our call)
    rc, out = run(adb + ['install', '-r', args.apk], timeout=300)
    rep['install'] = out.strip().splitlines()[-1] if out.strip() else ''
    if rc != 0 or 'Success' not in out:
        rep['verdict'] = 'FAIL'
        finish(rep, args, detail='install failed: %s' % (rep['install'] or 'no installer output'))

    # 2. cold launch + settle window (a crash-on-start must die inside it)
    run(adb + ['logcat', '-c'], timeout=30)
    rc, out = run(adb + ['shell', 'am', 'start', '-W', '-n',
                         '%s/%s' % (args.package, args.activity.lstrip('/'))], timeout=120)
    rep['launch'] = out.strip().splitlines()[-1] if out.strip() else ''
    if rc != 0 or ('Error' in out or 'Exception' in out):
        rep['verdict'] = 'FAIL'
        finish(rep, args, detail='launch failed: %s' % rep['launch'])
    time.sleep(max(1, args.wait))

    # 3. liveness probe — after the window, not at launch
    rc, out = run(adb + ['shell', 'pidof', args.package], timeout=30)
    pid = out.strip().splitlines()[0] if out and rc == 0 else None
    if pid and pid.isdigit():
        rep['pid'], rep['pid_alive'] = int(pid), True

    # 4. screenshot evidence
    shot_remote = '/sdcard/.exuvia_verify.png'
    shot_local = os.path.abspath(os.path.join(
        args.shots, '%s-verify.png' % args.package.replace('/', '.')))
    os.makedirs(os.path.dirname(shot_local), exist_ok=True)
    run(adb + ['shell', 'screencap', '-p', shot_remote], timeout=60)
    rc, _ = run(adb + ['pull', shot_remote, shot_local], timeout=120)
    run(adb + ['shell', 'rm', '-f', shot_remote], timeout=30)
    if rc == 0 and os.path.isfile(shot_local):
        rep['screenshot'] = shot_local

    # 5. crash sweep — the FATAL block only (2026-12-25 live-fire lesson:
    # system-side W/D lines carry "Exception" wording + the package name as
    # noise — e.g. OplusScrollToTopManager's unregister complaints on EXITING
    # windows; they are not crashes. The verdict keys on FATAL EXCEPTION
    # headers and the E-AndroidRuntime process-attribution line.)
    rc, out = run(adb + ['logcat', '-d'], timeout=120)
    if rc == 0 and out:
        for line in out.splitlines():
            if 'FATAL EXCEPTION' in line or \
                    ('E AndroidRuntime' in line and
                     'Process: %s' % args.package in line):
                rep['fatal_lines'].append(line.strip())
                if len(rep['fatal_lines']) > 40:
                    break

    if rep['fatal_lines']:
        rep['verdict'] = 'FAIL'
        finish(rep, args, detail='FATAL crash lines found for %s' % args.package)
    if not rep['pid_alive']:
        rep['verdict'] = 'FAIL'
        finish(rep, args, detail='process not alive after %ds (crash-on-start or instant exit)' % args.wait)
    rep['verdict'] = 'PASS'
    finish(rep, args)


def die_env(rep, args, msg):
    rep['verdict'] = 'ENV-ERROR'
    rep['error'] = msg
    if args.json:
        print(json.dumps(rep))
    else:
        print('ENV-ERROR: %s' % msg)
    sys.exit(2)


def finish(rep, args, detail=None):
    if detail:
        rep['reason'] = detail
    if args.json:
        print(json.dumps(rep))
        sys.exit(0 if rep['verdict'] == 'PASS' else 1)
    print('=== DEVICE VERIFICATION: %s / %s ===' % (rep['package'], rep.get('apk', '')))
    print('VERDICT: %s%s' % (rep['verdict'], (' — ' + rep['reason']) if detail else ''))
    print('device   : %s' % rep['device'])
    print('install  : %s' % rep['install'])
    print('launch   : %s' % rep['launch'])
    print('alive    : %s (pid %s after settle window)' % (rep['pid_alive'], rep['pid']))
    print('screenshot: %s' % rep['screenshot'])
    if rep['fatal_lines']:
        print('fatal lines (%d shown):' % len(rep['fatal_lines']))
        for l in rep['fatal_lines'][:10]:
            print('  !', l)
    sys.exit(0 if rep['verdict'] == 'PASS' else 1)


if __name__ == '__main__':
    main()
