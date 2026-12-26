// 通用裸内存读动词:probe memread——侦察/判型用原始字节采集面。
// 动机(2026-12-26 P5-3 判型收官后):壳注册表 off 表/native 化真体 blob 等
// 侦察目标需要任意地址 dump;设备侧 dd 对 36-bit 地址 skip×bs 内部溢出
// (toybox 32 位乘法回绕读全零——与探针 process_vm_readv 的读法矛盾实证,
// SKILL 1.16.7 工具教训)——探针读通道是唯一可信 dump 面。
// 通用设计:页粒度读(保留页 EIO 跳页零填不弃段)+ 可读段清单事件 + 可选
// --raw 二进制落盘(含零填空洞,桌面侧按 ranges 事件切片)。
// 只读:process_vm_readv / /proc/pid/mem pread;零写入零注入零附着。

use super::memio::{find_pid_by_pkg, Reader};
use crate::{emit, jh, jn, js};

/// 页粒度读核心(可测:读闭包注入)。返回 (buffer 零填空洞, ranges 可读段表,
/// pages_read, pages_skipped)。len 封顶 16MB(防御)。
pub fn read_span<F>(read: F, addr: u64, len: usize) -> (Vec<u8>, Vec<(u64, usize)>, usize, usize)
where F: Fn(u64, usize) -> Option<Vec<u8>> {
    const PAGE: usize = 4096;
    const MAX: usize = 16 << 20;
    let len = len.min(MAX);
    let mut buf = vec![0u8; len];
    let mut ranges: Vec<(u64, usize)> = Vec::new();
    let (mut pr, mut ps) = (0usize, 0usize);
    let mut off = 0usize;
    while off < len {
        let n = PAGE.min(len - off);
        match read(addr + off as u64, n) {
            Some(chunk) => {
                debug_assert_eq!(chunk.len(), n);
                buf[off..off + n].copy_from_slice(&chunk);
                let cur = addr + off as u64;
                let merge = matches!(ranges.last(), Some(&(a, l)) if a + l as u64 == cur);
                if merge {
                    ranges.last_mut().unwrap().1 += n;
                } else {
                    ranges.push((cur, n));
                }
                pr += 1;
            }
            None => { ps += 1; } // 保留页等——跳页零填
        }
        off += n;
    }
    (buf, ranges, pr, ps)
}

pub fn run(pkg: &str, addr: u64, len: usize, raw: Option<&str>) {
    let pids = find_pid_by_pkg(pkg);
    if pids.is_empty() {
        emit(&[("k", js("memread_error")), ("detail", js("package not running")), ("pkg", js(pkg))]);
        return;
    }
    let pid = pids[0];
    emit(&[("k", js("memread_target")), ("pid", jn(pid)), ("pkg", js(pkg)),
           ("addr", jh(addr)), ("len", jn(len as u64))]);
    let reader = Reader::new(pid);
    let (buf, ranges, pr, ps) = read_span(|a, l| reader.read(a, l), addr, len);
    let ranges_hex: Vec<String> = ranges.iter()
        .map(|&(a, l)| format!("{a:x}+{l:x}")).collect();
    emit(&[("k", js("memread")), ("bytes", jn(buf.len() as u64)),
           ("pages_read", jn(pr as u64)), ("pages_skipped", jn(ps as u64)),
           ("ranges", js(&ranges_hex.join(","))),
           ("note", js("skipped pages zero-filled; ranges = readable contiguous spans"))]);
    if let Some(path) = raw {
        match std::fs::write(path, &buf) {
            Ok(()) => emit(&[("k", js("memread_raw")), ("path", js(path)),
                              ("bytes", jn(buf.len() as u64))]),
            Err(e) => emit(&[("k", js("memread_raw_error")),
                              ("detail", js(&format!("raw write failed: {e}")))]),
        }
    }
}
