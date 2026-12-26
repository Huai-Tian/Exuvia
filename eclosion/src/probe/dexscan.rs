// P5 真体来源通道二:进程内存 dex/compact-dex 结构特征扫描。
// 判型背景(2026-12-26):壳对 dr 类方法级接管——ArtMethod.ep = token(非映射
// 地址,0xd00000e80 族),data_ 指壳注册表(16B/条,idx 连续族),收割头域放宽与
// entry_point 跟随双死路;真体只剩"执行窗口物化"与"内存 dex 结构"两通道。
// 前轮 dex 魔数搜两大盲区:① 只搜 maps 命名 [anon:dalvik-DEX data] 区(壳
// 解密的原 dex 可能在任何匿名区);② 只搜 "dex\n" magic(compact dex 是
// "cdex",内存中壳自加载形态常见)。
// 通用设计(壳家族无关):magic 特征扫描(零结构假设,双 magic) + 头域自洽
// (endian_tag@0x28 == 0x12345678,标准 dex 与 cdex 同位 + 尺寸域)。
// 只读:process_vm_readv;零写入零注入零附着。

use super::memio::{find_pid_by_pkg, read_maps, Reader};
use crate::{emit, jh, jn, js};

/// magic 验证:'dex\nVVV\0' 或 'cdexVVV\0'(VVV=3 位数字版本)。返回 (kind, version)。
fn magic_at(buf: &[u8], p: usize) -> Option<(&'static str, u32)> {
    let m = buf.get(p..p + 8)?;
    let (kind, ver): (&'static str, [u8; 3]) = if &m[..4] == b"dex\n" {
        ("dex", [m[4], m[5], m[6]])
    } else if &m[..4] == b"cdex" {
        ("cdex", [m[4], m[5], m[6]])
    } else { return None; };
    if m[7] != 0 { return None; }
    if !ver.iter().all(|c| c.is_ascii_digit()) { return None; }
    let v = (ver[0] - b'0') as u32 * 100 + (ver[1] - b'0') as u32 * 10 + (ver[2] - b'0') as u32;
    Some((kind, v))
}

/// 头域自洽:endian_tag@0x28 == 0x12345678(标准 dex 与 cdex 同位) +
/// 尺寸域(file_size/header_size 有界,map_off 在文件内)。
/// 返回 (file_size, header_size, map_off);域外/结构不完整 → None。
pub fn header_ok(buf: &[u8]) -> Option<(u32, u32, u32)> {
    if buf.len() < 0x38 { return None; }
    let rd = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    if rd(0x28) != 0x1234_5678 { return None; }
    let (file_size, header_size, map_off) = (rd(0x20), rd(0x24), rd(0x34));
    // 域:文件级 64B-256MB;头尺寸有界(0x70 标准 dex;cdex 变体容忍到 0x200);
    // map_off 必在文件内。宽松门——命中事件透传全头,语义裁决归桌面侧。
    if file_size < 64 || file_size > (256 << 20) { return None; }
    if header_size < 0x28 || header_size > 0x200 { return None; }
    if map_off >= file_size { return None; }
    Some((file_size, header_size, map_off))
}

/// 命中记录:绝对地址 + 区路径/基址(桌面侧 dump 定位) + 头 0x70 原始字节。
pub struct DexHit {
    pub addr: u64,
    pub kind: &'static str,
    pub version: u32,
    pub file_size: u32,
    pub header_size: u32,
    pub map_off: u32,
    pub region_start: u64,
    pub region: String,
    pub head: Vec<u8>,
}

/// 扫描核心(可测:读闭包 + 区表注入)。regions: (start, end, path)。
/// 页读 + 页尾 8B 重叠(magic 8B 跨页保护;重叠区归属前一页,零双报)。
/// magic 命中后头跨 chunk 界时按绝对地址补读 0x70。
pub fn scan<F>(read: F, regions: &[(u64, u64, String)]) -> (Vec<DexHit>, usize, usize)
where F: Fn(u64, usize) -> Option<Vec<u8>> {
    let mut hits = Vec::new();
    let (mut pages_read, mut pages_skipped) = (0usize, 0usize);
    const PAGE: usize = 4096;
    const OVERLAP: usize = 8; // magic 8B 跨页保护
    let read = &read;
    for &(start, end, ref path) in regions {
        let len = (end - start) as usize;
        if len == 0 || len > (4 << 30) { continue; } // 单区封顶 4GB(防御)
        let mut page_start = start;
        while page_start < end {
            let chunk = ((end - page_start) as usize).min(PAGE + OVERLAP);
            let Some(buf) = read(page_start, chunk) else {
                pages_skipped += 1; // 保留页等——跳页不弃区
                page_start += PAGE as u64;
                continue;
            };
            pages_read += 1;
            // 重叠区归属前一页(首页从 0 扫,后续页跳过与前一页重叠的 8B)
            let scan_from = if page_start == start { 0 } else { OVERLAP };
            for p in scan_from..buf.len() {
                let b = buf[p];
                if b != b'd' && b != b'c' { continue; } // 快路径:magic 首字节
                let Some((kind, version)) = magic_at(&buf, p) else { continue; };
                let addr = page_start + p as u64;
                let head = if p + 0x70 <= buf.len() {
                    buf[p..p + 0x70].to_vec()
                } else {
                    match read(addr, 0x70) { Some(h) => h, None => { continue; } }
                };
                let Some((fs, hs, mo)) = header_ok(&head) else { continue; };
                hits.push(DexHit { addr, kind, version, file_size: fs, header_size: hs,
                    map_off: mo, region_start: start, region: path.clone(), head });
            }
            page_start += PAGE as u64;
        }
    }
    (hits, pages_read, pages_skipped)
}

pub fn run(pkg: &str, min_size: usize, all: bool) {
    let pids = find_pid_by_pkg(pkg);
    if pids.is_empty() {
        emit(&[("k", js("dexscan_error")), ("detail", js("package not running")), ("pkg", js(pkg))]);
        return;
    }
    let pid = pids[0];
    emit(&[("k", js("dexscan_target")), ("pid", jn(pid)), ("pkg", js(pkg))]);

    // ① 区过滤:可读 + 尺寸门 + 系统文件区默认跳(boot image/.so/.oat 等
    // 系统文件映射不含壳 dex;省 GB 级扫描量。--all 含——通用兜底通道)
    let is_system_file = |p: &str| {
        p.starts_with("/system/") || p.starts_with("/apex/")
            || p.starts_with("/vendor/") || p.starts_with("/product/")
            || p.starts_with("/odm/")
    };
    let maps = read_maps(pid);
    let regions: Vec<(u64, u64, String)> = maps.iter()
        .filter(|m| m.perm.starts_with('r'))
        .filter(|m| (m.end - m.start) as usize >= min_size)
        .filter(|m| all || !is_system_file(&m.path))
        .map(|m| (m.start, m.end, m.path.clone()))
        .collect();
    let total: u64 = regions.iter().map(|&(s, e, _)| e - s).sum();
    emit(&[("k", js("dexscan_regions")), ("count", jn(regions.len())),
           ("bytes", jn(total)), ("min_size", jn(min_size as u64)), ("all", jn(all as u64))]);

    // ② 扫描
    let reader = Reader::new(pid);
    let (hits, pages_read, pages_skipped) = scan(|a, l| reader.read(a, l), &regions);
    emit(&[("k", js("dexscan")), ("pages_read", jn(pages_read as u64)),
           ("pages_skipped", jn(pages_skipped as u64)), ("hits", jn(hits.len()))]);
    // 自证:ART app 进程必有已加载 dex([anon:dalvik-DEX data] 或等效)——
    // 零命中 = 扫描层故障(如全部命中页被拒),大声警告不 silent。
    // (零命中也报告事件流——壳全量加密无明文 dex 是合法结论,由桌面侧裁决)
    if hits.is_empty() {
        emit(&[("k", js("dexscan_empty")),
               ("detail", js("零命中(异常:app 进程必有已加载 dex;或该壳全内存无明文 dex 结构)") )]);
        return;
    }

    // ③ 命中事件:全头透传(语义裁决归桌面侧)
    for h in &hits {
        let hex: String = h.head.iter().map(|b| format!("{b:02x}")).collect();
        emit(&[("k", js("dex_hit")), ("magic", js(h.kind)), ("version", jn(h.version as u64)),
               ("addr", jh(h.addr)), ("offset", jh(h.addr - h.region_start)),
               ("region", js(&h.region)), ("region_start", jh(h.region_start)),
               ("file_size", jn(h.file_size as u64)), ("header_size", jn(h.header_size as u64)),
               ("map_off", jh(h.map_off as u64)), ("head", js(&hex))]);
    }
    emit(&[("k", js("dexscan_done")), ("hits", jn(hits.len())),
           ("note", js("命中头 0x70 透传;desktop 侧按 file_size 完整 dump + map_off 结构裁决"))]);
}
