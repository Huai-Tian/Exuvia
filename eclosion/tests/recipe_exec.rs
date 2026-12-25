#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// 工单 v5 写配方执行链测试(B 层内核写触发,SKILL §9 主动触发线 / §10.1 recipe):
//   正例:mode=active 工单(file 模拟通道含 write op)→ 引擎执行配方动作——
//        定位(maps 模块后缀 + 偏移 + 指针链解引用)→ expect 写前核对(nonzero)→
        //     写 → 回读对账 → 直扫收割照走 → manifest 工件齐 + 映像字节实证被改写。
//   负例 A:active 无 recipe → 闸门 bad-recipe 响亮拒绝。
//   负例 B:passive 带 recipe → 同拒绝(配方语义与 passive 互斥)。
use serde_json::json;

const DEX_VA: u64 = 0x7000_0000_2000;
const MODULE_BASE: u64 = 0x7000_0000_0000;
const WRITE_TARGET: u64 = 0x7000_0000_8000;

fn make_dex() -> Vec<u8> {
    let strings: [&[u8]; 3] = [b"I", b"Lcom/example/Bar;", b"Lcom/example/Foo;"];
    let mut out = vec![0u8; 0x88];
    let mut offs = Vec::new();
    for s in strings {
        offs.push(out.len() as u32);
        out.push(s.len() as u8);
        out.extend_from_slice(s);
        out.push(0);
    }
    for (i, o) in offs.iter().enumerate() {
        out[0x70 + i * 4..0x74 + i * 4].copy_from_slice(&o.to_le_bytes());
    }
    for (i, si) in [0u32, 1, 2].iter().enumerate() {
        out[0x7c + i * 4..0x80 + i * 4].copy_from_slice(&si.to_le_bytes());
    }
    out[0..8].copy_from_slice(b"dex\n039\0");
    let fs = out.len() as u32;
    out[0x20..0x24].copy_from_slice(&fs.to_le_bytes());
    out[0x34..0x38].copy_from_slice(&0x70u32.to_le_bytes());
    out[0x38..0x3c].copy_from_slice(&3u32.to_le_bytes());
    out[0x3c..0x40].copy_from_slice(&0x70u32.to_le_bytes());
    out[0x40..0x44].copy_from_slice(&3u32.to_le_bytes());
    out[0x44..0x48].copy_from_slice(&0x7cu32.to_le_bytes());
    out
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    format!("sha256:{}", h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// 摆假现场:模块图(libexample.so)+指针链+写位(现值非零)+种植 dex + file profile(含 write)
fn stage_fake_device(tmp: &std::path::Path) -> (Vec<u8>, String) {
    let dex = make_dex();
    let mut image = vec![0u8; 0xa000];
    image[(DEX_VA - MODULE_BASE) as usize..][..dex.len()].copy_from_slice(&dex); // dex 载荷 @ 0x2000
    image[0x60..0x68].copy_from_slice(&WRITE_TARGET.to_le_bytes()); // 指针链:模块基+0x50 → hop(+0x10) → 写位
    image[0x4000..0x4008].copy_from_slice(&DEX_VA.to_le_bytes());   // 反查归属针
    image[(WRITE_TARGET - MODULE_BASE) as usize..][..8].copy_from_slice(&0x42u64.to_le_bytes()); // 写位现值非零
    std::fs::write(tmp.join("image.bin"), &image).unwrap();
    std::fs::write(tmp.join("maps.txt"), format!(
        "{MODULE_BASE:012x}-{:012x} r--s 00000000 00:00 0    /data/app/~~x==/libexample.so\n\
         {DEX_VA:012x}-{:012x} r--p 00000000 00:00 0          [anon:dalvik-DEX]\n\
         700000006000-70000000a000 rw-p 00000000 00:00 0          [anon:dalvik-alloc]\n",
        MODULE_BASE + 0x1000, DEX_VA + 0x4000)).unwrap();
    let apk_root = tmp.join("apps");
    std::fs::create_dir_all(apk_root.join("~~simRand==").join("com.sim.app-1")).unwrap();
    let apk_bytes = b"sim-apk-bytes";
    std::fs::write(apk_root.join("~~simRand==/com.sim.app-1/base.apk"), apk_bytes).unwrap();
    let profile_p = tmp.join("profile.json");
    std::fs::write(&profile_p, json!({
        "driver_profile_version": 1,
        "name": "sim-file-rw", "version": "0",
        "transport": { "kind": "file", "image": tmp.join("image.bin").display().to_string(), "maps": tmp.join("maps.txt").display().to_string(), "pid": 424242 },
        "ops": { "read": { "cmd": 0, "layout": "read40_v1" }, "read_list": null,
                 "write": { "cmd": 0x200, "layout": "write40_v1" },
                 "hide_proc": null, "pid_of": null, "mod_base": null }
    }).to_string()).unwrap();
    (dex, sha256_hex(apk_bytes))
}

fn make_active_workorder(order_id: &str, apk_sha256: &str) -> serde_json::Value {
    json!({
        "$schema": "exuvia.workorder",
        "workorder_version": 5,
        "order_id": order_id,
        "target": { "package": "com.sim.app", "apk_sha256": apk_sha256, "launch_activity": "com.sim.app/.Main" },
        "family": { "id": "unknown", "evidence": [] },
        "extraction": {
            "mode": "active",
            "art_anchors": [],
            "recipe": {
                "actions": [ {
                    "name": "flip-lazy-flag",
                    "locate": { "module": "libexample.so", "offset": "50",
                                "chain": [ { "size": 8, "offset": "10" } ] },
                    "write": { "hex": "0100000000000000" },
                    "expect": "nonzero",
                    "interval_ms": 10, "window_s": 5
                } ]
            },
            "scan": {
                "regions": { "perms": "r--p", "anonymous_only": true, "min_size": 4096, "max_size": 67108864, "exclude": [] },
                "magic": [ { "name": "dex039", "hex": "6465780a30333900" } ],
                "poll": { "interval_ms": 50, "stable_rounds": 2, "window_s": 30 },
                "carve": { "verify_header": true, "max_size": 33554432 }
            }
        },
        "env_gates": [ { "gate": "ro.debuggable", "expected": "0", "evidence": "sim" } ],
        "stealth": { "tier": "L2",
            "driver": { "required": true, "min_version": "0", "channels": ["phys_read", "phys_write"] } },
        "hygiene": { "hygiene_version": 3, "random_artifacts": true, "one_shot": true },
        "deliverables": ["dex", "runtime-log", "maps"]
    })
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("eclosion-recipe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d);
    d
}

fn run_exec(tmp: &std::path::Path, wo: &serde_json::Value) -> (bool, String, String) {
    let wo_p = tmp.join("wo.json");
    std::fs::write(&wo_p, serde_json::to_string_pretty(wo).unwrap()).unwrap();
    let out = tmp.join("out");
    let bin = env!("CARGO_BIN_EXE_exuvia-eclosion");
    let host = std::process::Command::new(bin)
        .args(["exec", "--workorder", &wo_p.display().to_string(),
               "--profile", &tmp.join("profile.json").display().to_string(),
               "--apk-root", &tmp.join("apps").display().to_string(),
               "--out", &out.display().to_string()])
        .output().expect("exec 子进程拉起");
    (host.status.success(), String::from_utf8_lossy(&host.stdout).into_owned(),
     String::from_utf8_lossy(&host.stderr).into_owned())
}

/// 正例:写配方全链——指针链定位→expect→写→回读对账→直扫收割照走
#[test]
fn recipe_exec_full_chain() {
    let tmp = unique_dir("happy");
    let (dex, apk_sha) = stage_fake_device(&tmp);
    let wo = make_active_workorder("wo-recipe-001", &apk_sha);
    let (ok, stdout, stderr) = run_exec(&tmp, &wo);
    assert!(ok, "exec 失败\nstdout: {stdout}\nstderr: {stderr}");

    // 映像字节实证:写位被改写为 01(LE u64)——写通道真实生效
    let image = std::fs::read(tmp.join("image.bin")).unwrap();
    assert_eq!(&image[(WRITE_TARGET - MODULE_BASE) as usize..][..8],
               &[1u8, 0, 0, 0, 0, 0, 0, 0], "写位字节实证");

    // 事件流水含配方执行 + 直扫照走
    let log = std::fs::read_to_string(tmp.join("out").join("events.jsonl")).unwrap();
    assert!(log.contains("recipe_write"), "事件流水含 recipe_write: {log}");
    assert!(log.contains("dex_stable"), "直扫收割照走: {log}");

    // manifest 工件齐(与 passive 形态同构)
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp.join("out").join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["order_id"], json!("wo-recipe-001"));
    assert!(manifest["artifacts"].as_array().unwrap().len() >= 2, "工件齐");
    let got = std::fs::read(tmp.join("out").join(format!("classes_0x{DEX_VA:x}.dex"))).unwrap();
    assert_eq!(got, dex, "载荷字节级一致");
    std::fs::remove_dir_all(&tmp).ok();
    println!("RECIPE-EXEC-PASS");
}

/// 负例 A:active 缺 recipe → 闸门 bad-recipe 响亮拒绝
#[test]
fn recipe_gate_rejects_active_without_recipe() {
    let tmp = unique_dir("noactive");
    let (_dex, apk_sha) = stage_fake_device(&tmp);
    let mut wo = make_active_workorder("wo-recipe-bad-a", &apk_sha);
    wo["extraction"]["recipe"] = json!(null);
    let (ok, _stdout, stderr) = run_exec(&tmp, &wo);
    assert!(!ok, "active 缺 recipe 应非零退场");
    assert!(stderr.contains("bad-recipe"), "响亮拒绝 bad-recipe: {stderr}");
    std::fs::remove_dir_all(&tmp).ok();
}

/// 负例 B:passive 带 recipe → 同拒绝(语义互斥)
#[test]
fn recipe_gate_rejects_passive_with_recipe() {
    let tmp = unique_dir("no被动");
    let (_dex, apk_sha) = stage_fake_device(&tmp);
    let mut wo = make_active_workorder("wo-recipe-bad-b", &apk_sha);
    wo["extraction"]["mode"] = json!("passive");
    let (ok, _stdout, stderr) = run_exec(&tmp, &wo);
    assert!(!ok, "passive 带 recipe 应非零退场");
    assert!(stderr.contains("bad-recipe"), "响亮拒绝 bad-recipe: {stderr}");
    std::fs::remove_dir_all(&tmp).ok();
}
