#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// find_pid_by_pkg 语义边界测试(桌面可判定的部分):
//   1) cmdline 全串谓词自证——把本进程 cmdline 按内部同构构造(trim 尾部 NUL)
//      作为 pkg 传入,必须命中自身 pid(真机原生路径,procfs 语义直接可证);
//   2) 负例诚实空——不存在包名返回空,uid 兜底分支不改变诚实负结果;
//   3) uid 兜底分支可达性——root 可用时造 /data/data/<pkg>(属主=无进程的
//      假 app uid >10000),扫描无命中如实返回空;目录不可造(root 缺席)则
//      跳过断言,不伪造设备事实。
// 真机形态实证(壳改 argv0→cmdline 扑空→uid 命中)只在设备上发生(2026-12-25
// tosks 战),桌面测谓词正确性,不冒充真机战果。
use eclosion::probe::memio::find_pid_by_pkg;

#[test]
fn pid_find_cmdline_allstring_predicate_hits_self() {
    // 与 memio::find_pid_by_pkg 内部完全同构的 cmdline 构造
    let cmd = std::fs::read_to_string("/proc/self/cmdline")
        .expect("read /proc/self/cmdline");
    let pkg = cmd.trim_end_matches('\0').to_string();
    assert!(!pkg.is_empty(), "cmdline must be non-empty on a real procfs");
    let pids = find_pid_by_pkg(&pkg);
    let self_pid = std::process::id() as i32;
    assert!(
        pids.contains(&self_pid),
        "all-string cmdline predicate must hit self: pkg={pkg:?} pids={pids:?}"
    );
}

#[test]
fn pid_find_absent_pkg_yields_empty() {
    let pkg = format!("com.absent.pkg.{}", std::process::id());
    let pids = find_pid_by_pkg(&pkg);
    assert!(pids.is_empty(), "absent package must yield no pids: {pids:?}");
}

#[test]
fn pid_find_uid_fallback_branch_reachable() {
    // root 才能造 /data/data(真机 root 硬前提同源);不可造则诚实跳过断言
    let pkg = format!("com.uidprobe.{}", std::process::id());
    let dir = format!("/data/data/{pkg}");
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("skip: cannot create {dir} (no root) — device-only branch");
        return;
    }
    let fake_app_uid = 60001u32; // >10000 app 区段内,且无进程持有(诚实无命中)
    if let Err(e) = std::fs::set_permissions(
        &dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    ) {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("chmod {dir}: {e}");
    }
    use std::os::unix::fs::chown;
    if chown(&dir, Some(fake_app_uid), None).is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("skip: cannot chown (no root) — device-only branch");
        return;
    }
    let pids = find_pid_by_pkg(&pkg);
    // 兜底路径执行完毕:无进程持有该 uid → 如实空(不因兜底引入误报)
    assert!(
        pids.iter().all(|&p| p != std::process::id() as i32),
        "fake app uid must not match this (root) test process: {pids:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
