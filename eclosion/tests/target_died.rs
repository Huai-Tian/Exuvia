#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// 死进程哨兵(race-002 教训回归):目标死后 read_maps 只回空表不报错,
// 扫环不得对空表空转到 window 耗尽——连续 3 轮空 maps 必须如实报 target-died;
// 单轮瞬时空表(驱动抖动)容忍,不死报。
use eclosion::channel::Channel;
use eclosion::engine::{execute, Ctx};
use eclosion::probe::memio::MapEnt;
use eclosion::proto::WorkOrder;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// 假通道:maps 按调用序号脚本化(指定序号回空表 = 目标死;其余回活进程视图)
struct ZombieChannel {
    live: Vec<MapEnt>,
    empty_at: Vec<usize>,
    calls: AtomicUsize,
}

impl Channel for ZombieChannel {
    fn read(&self, _pid: u32, _addr: u64, len: usize) -> Result<Vec<u8>, String> { Ok(vec![0u8; len]) }
    fn write(&self, _pid: u32, _addr: u64, _data: &[u8]) -> Result<(), String> { Ok(()) }
    fn maps(&self, _pid: u32) -> Result<Vec<MapEnt>, String> {
        let i = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.empty_at.contains(&i) { Ok(vec![]) } else { Ok(self.live.clone()) }
    }
    fn handshake(&self) -> Result<(), String> { Ok(()) }
    fn channels(&self) -> Vec<String> { vec!["read".into()] }
    fn driver_id(&self) -> (String, String) { ("sim-zombie".into(), "0".into()) }
}

/// 摆假已装应用(①锚核对只看文件与 sha),回 apk_sha256
fn stage_apk(tmp: &std::path::Path) -> String {
    let apk_root = tmp.join("apps");
    std::fs::create_dir_all(apk_root.join("~~simRand==").join("com.sim.app-1")).unwrap();
    let apk_bytes = b"sim-apk-bytes";
    std::fs::write(apk_root.join("~~simRand==/com.sim.app-1/base.apk"), apk_bytes).unwrap();
    eclosion::sha256_hex(apk_bytes)
}

fn workorder(apk_sha256: &str, window_s: u64) -> WorkOrder {
    serde_json::from_value(json!({
        "$schema": "exuvia.workorder",
        "workorder_version": 5,
        "order_id": "wo-zombie-001",
        "target": { "package": "com.sim.app", "apk_sha256": apk_sha256, "launch_activity": "com.sim.app/.Main" },
        "family": { "id": "unknown", "evidence": [] },
        "extraction": {
            "mode": "passive",
            "art_anchors": [],
            "recipe": null,
            "scan": {
                "regions": { "perms": "r--p", "anonymous_only": true, "min_size": 4096, "max_size": 67108864, "exclude": [] },
                "magic": [ { "name": "dex039", "hex": "6465780a30333900" } ],
                "poll": { "interval_ms": 10, "stable_rounds": 2, "window_s": window_s },
                "carve": { "verify_header": true, "max_size": 33554432 }
            }
        },
        "env_gates": [ { "gate": "ro.debuggable", "expected": "0", "evidence": "sim" } ],
        "stealth": { "tier": "L0", "driver": null },
        "hygiene": { "hygiene_version": 3, "random_artifacts": true, "one_shot": true },
        "deliverables": ["dex", "runtime-log", "maps"]
    })).expect("工单解析")
}

fn run(ch: &ZombieChannel, tmp: &std::path::Path, window_s: u64)
    -> (Result<(), (String, String)>, Vec<(String, Value)>, std::time::Duration)
{
    let wo = workorder(&stage_apk(tmp), window_s);
    let wo_raw = serde_json::to_vec(&serde_json::to_value(&wo).unwrap()).unwrap();
    let ctx = Ctx { apk_root: tmp.join("apps"), pid_hint: Some(4242), cancel: Arc::new(AtomicBool::new(false)) };
    let mut events: Vec<(String, Value)> = Vec::new();
    let t0 = Instant::now();
    let r = execute(&wo, &wo_raw, ch, &ctx,
        &mut |k: &str, v: Value| events.push((k.to_string(), v)));
    (r.map(|_| ()), events, t0.elapsed())
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("eclosion-zombie-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 恒空 maps(僵尸)→ 连续 3 轮哨兵即停,如实报 target-died;秒退,不空转到 window 耗尽
#[test]
fn zombie_target_dies_loudly_not_spinning() {
    let tmp = unique_dir("always");
    let live = vec![MapEnt { start: 0x7000_0000_0000, end: 0x7000_0000_2000, perm: "r--p".into(), path: String::new() }];
    let ch = ZombieChannel { live, empty_at: (0..1000).collect(), calls: AtomicUsize::new(0) };
    let (r, events, dt) = run(&ch, &tmp, 30);
    let err = r.expect_err("恒空 maps = 目标已死,必须错误码退场");
    assert_eq!(err.0, "target-died", "错误码: {err:?}");
    assert!(err.1.contains("4242"), "detail 报 pid: {err:?}");
    assert!(dt.as_secs() < 5, "必须秒退,不许空转到 window_s=30 耗尽——实际 {dt:?}");
    let empties: Vec<&Value> = events.iter().filter(|(k, _)| k == "maps_empty").map(|(_, v)| v).collect();
    assert_eq!(empties.len(), 3, "恰好三轮哨兵事件");
    assert_eq!(empties[0]["consecutive"], json!(1));
    assert_eq!(empties[0]["round"], json!(1));
    assert_eq!(empties[2]["consecutive"], json!(3));
    assert_eq!(empties[2]["round"], json!(3));
    assert_eq!(events.iter().filter(|(k, _)| k == "scan_round").count(), 2,
        "第 3 轮哨兵先于扫描触发(不死扫): {events:?}");
    std::fs::remove_dir_all(&tmp).ok();
}

/// 单轮瞬时空表(驱动抖动)→ 容忍不误杀;扫环继续,window 耗尽如实收场
#[test]
fn transient_empty_maps_not_killed() {
    let tmp = unique_dir("transient");
    let live = vec![MapEnt { start: 0x7000_0000_0000, end: 0x7000_0000_2000, perm: "r--p".into(), path: String::new() }];
    let ch = ZombieChannel { live, empty_at: vec![1], calls: AtomicUsize::new(0) }; // 第 2 次调用空一次
    let (r, events, dt) = run(&ch, &tmp, 1);
    let err = r.expect_err("无 dex 命中,应 window 耗尽退场(而不是 target-died)");
    assert_eq!(err.0, "window-exceeded", "瞬时空表不得误判死: {err:?}");
    let empties: Vec<&Value> = events.iter().filter(|(k, _)| k == "maps_empty").map(|(_, v)| v).collect();
    assert_eq!(empties.len(), 1, "只发生一次瞬时空表: {empties:?}");
    assert_eq!(empties[0]["consecutive"], json!(1), "未被累计成死哨: {empties:?}");
    let rounds = events.iter().filter(|(k, _)| k == "scan_round").count();
    assert!(rounds > 3, "空表后扫环继续(不中断): rounds={rounds}");
    assert!(dt.as_secs() >= 1, "跑满 window_s=1 而非提前死: {dt:?}");
    std::fs::remove_dir_all(&tmp).ok();
}
