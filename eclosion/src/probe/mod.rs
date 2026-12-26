// 第 1 段设备探针(#11–#15):ART 符号发现/走读自证 + 内核驱动通道核验(形态无关,裁定#31)。
// 设计原则:不假设任何 ART 结构偏移;上机自发现、自证
// (dex 魔数 + header file_size/checksum + location 串三重交叉验证)。
// 只读:对目标进程零写入、零注入、零附着。

pub mod art;
pub mod artmethod;
pub mod dexscan;
pub mod drv;
pub mod elf;
pub mod memio;
pub mod memread;

use crate::{emit, jn, js};
use std::process::exit;

/// 解析长度参数:支持十进制、0x 十六进制,以及 K/M/G 后缀(1024 进制)。
/// 与 --addr 的 hex 解析保持一致,避免传 0x.. 时静默归零(--len 旧 bug)。
fn parse_len(s: &str) -> usize {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return usize::from_str_radix(h, 16).unwrap_or(0);
    }
    let (num, mul): (&str, usize) = match s.as_bytes().last() {
        Some(b'K') | Some(b'k') => (&s[..s.len() - 1], 1024),
        Some(b'M') | Some(b'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G') | Some(b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    num.parse::<usize>().map(|n| n.saturating_mul(mul)).unwrap_or(0)
}

pub fn dispatch(args: &[String]) {
    if args.is_empty() { usage(); }
    let mut pkg: Option<String> = None;
    let mut out: Option<String> = None;
    let mut method_count: Option<u32> = None;
    let mut dex_begin: Option<u64> = None;
    let mut include_zero = false;
    let mut dex_min_size: usize = 16384;
    let mut dex_all = false;
    let mut mem_addr: u64 = 0;
    let mut mem_len: usize = 0;
    let mut mem_raw: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pkg" if i + 1 < args.len() => { pkg = Some(args[i + 1].clone()); i += 2; }
            "--out" if i + 1 < args.len() => { out = Some(args[i + 1].clone()); i += 2; }
            "--method-count" if i + 1 < args.len() => {
                method_count = args[i + 1].parse().ok(); i += 2;
            }
            "--dex-begin" if i + 1 < args.len() => {
                let s = &args[i + 1];
                dex_begin = s.strip_prefix("0x").or_else(|| Some(s.as_str()))
                    .and_then(|h| u64::from_str_radix(h, 16).ok());
                i += 2;
            }
            "--include-zero-data" => { include_zero = true; i += 1; }
            "--min-size" if i + 1 < args.len() => {
                dex_min_size = parse_len(&args[i + 1]);
                if dex_min_size == 0 { dex_min_size = 16384; }
                i += 2;
            }
            "--all" => { dex_all = true; i += 1; }
            "--addr" if i + 1 < args.len() => {
                let s = &args[i + 1];
                mem_addr = s.strip_prefix("0x").or_else(|| Some(s.as_str()))
                    .and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
                i += 2;
            }
            "--len" if i + 1 < args.len() => {
                mem_len = parse_len(&args[i + 1]); i += 2;
            }
            "--raw" if i + 1 < args.len() => { mem_raw = Some(args[i + 1].clone()); i += 2; }
            _ => i += 1,
        }
    }
    if let Some(p) = &out {
        if let Err(e) = crate::set_out(p) {
            eprintln!("--out 打开失败: {e}");
            exit(1);
        }
        eprintln!("[probe] 结果同时写入 {p}");
    }
    match args[0].as_str() {
        "env" => env_probe(),
        "art" => { let p = pkg.unwrap_or_else(|| usage()); art::run(&p); }
        "artmethod" => {
            let p = pkg.unwrap_or_else(|| usage());
            artmethod::run(&p, method_count, dex_begin, include_zero);
        }
        "dexscan" => {
            let p = pkg.unwrap_or_else(|| usage());
            dexscan::run(&p, dex_min_size, dex_all);
        }
        "memread" => {
            let p = pkg.unwrap_or_else(|| usage());
            if mem_len == 0 {
                emit(&[("k", js("memread_error")),
                       ("detail", js("需要 --len <N>(字节数;--addr hex 默认 0)"))]);
                return;
            }
            memread::run(&p, mem_addr, mem_len, mem_raw.as_deref());
        }
        "drv" => drv::run(pkg.as_deref()),
        "all" => { let p = pkg.unwrap_or_else(|| usage()); env_probe(); art::run(&p); drv::run(Some(&p)); }
        _ => usage(),
    }
}

fn usage() -> ! {
    eprintln!("probe 子命令: env | art --pkg <包名> | artmethod --pkg <包名> [--method-count N | --dex-begin hex] [--include-zero-data] | dexscan --pkg <包名> [--min-size N] [--all] | memread --pkg <包名> --addr hex --len N [--raw <文件>] | drv [--pkg <包名>] | all --pkg <包名>(均可加 --out <文件>)");
    exit(2);
}

fn env_probe() {
    let prop = |key: &str| -> String {
        std::fs::read_to_string("/system/build.prop").unwrap_or_default()
            .lines().find_map(|l| l.strip_prefix(&format!("{key}=")).map(|v| v.to_string()))
            .unwrap_or_default()
    };
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };
    let cstr = |b: *const std::os::raw::c_char| unsafe { std::ffi::CStr::from_ptr(b) }.to_string_lossy().to_string();
    let art_paths: Vec<&str> = [
        "/apex/com.android.art/lib64/libart.so",
        "/system/lib64/libart.so",
    ].iter().cloned().filter(|p| std::path::Path::new(p).exists()).collect();
    let enforce = std::fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|s| s.trim().to_string()).unwrap_or_else(|_| "absent".into());
    emit(&[
        ("k", js("env")),
        ("sdk", js(&prop("ro.build.version.sdk"))),
        ("abi", js(&prop("ro.product.cpu.abi"))),
        ("kernel", js(&cstr(uts.release.as_ptr() as *const _))),
        ("page_size", jn(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })),
        ("art_libs", js(&art_paths.join(","))),
        ("selinux_enforce", js(&enforce)),
        ("uid", jn(unsafe { libc::getuid() })),
    ]);
}
