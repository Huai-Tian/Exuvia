#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// P5 dexscan 桌面自走通:合成世界(假内存区 + 手构 dex/cdex 头),三向验证:
//   ① 正例:标准 dex("dex\n035\0")与 compact dex("cdex001\0")双 magic 命中
//   ② 域验证门:endian_tag 错的伪 magic 必拒(垃圾误命中防线)
//   ③ 区内偏移:命中 addr 落区中任意偏移(dex 不必页对齐——壳解密 blob 场景)
use eclosion::probe::dexscan::scan;

fn dex_header(magic: &[u8; 8], file_size: u32, header_size: u32, map_off: u32) -> Vec<u8> {
    let mut h = vec![0u8; 0x70];
    h[..8].copy_from_slice(magic);
    h[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
    h[0x24..0x28].copy_from_slice(&header_size.to_le_bytes());
    h[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag
    h[0x34..0x38].copy_from_slice(&map_off.to_le_bytes());
    h
}

#[test]
fn dexscan_finds_dex_cdex_and_rejects_garbage() {
    const A: u64 = 0x7000_0000; // 标准 dex 区
    const B: u64 = 0x7100_0000; // compact dex 区
    const C: u64 = 0x7200_0000; // 伪 magic 区(endian_tag 错)
    let mut wa = vec![0u8; 0x4000];
    wa[0x1000..0x1000 + 0x70].copy_from_slice(&dex_header(b"dex\n035\0", 0x1234, 0x70, 0x1120));
    let mut wb = vec![0u8; 0x4000];
    wb[0x123..0x123 + 0x70].copy_from_slice(&dex_header(b"cdex001\0", 0x9abc, 0x70, 0x2100));
    let mut wc = vec![0u8; 0x4000];
    wc[0x50..0x58].copy_from_slice(b"dex\n035\0"); // magic 真但 endian_tag=0 → 必拒
    wc[0x150..0x158].copy_from_slice(b"cdex001\0"); // 同上 cdex 伪
    // 快路径噪声:满页 'd'/'c' 字节但无 magic(性能特征,不产伪命中)
    for i in (0..wc.len()).step_by(2) { wc[i] = b'd'; wc[i + 1] = b'c'; }
    wc[0x50..0x58].copy_from_slice(b"dex\n035\0");
    wc[0x150..0x158].copy_from_slice(b"cdex001\0");
    let read = |addr: u64, len: usize| -> Option<Vec<u8>> {
        if addr >= A && addr + len as u64 <= A + 0x4000 {
            Some(wa[(addr - A) as usize..(addr - A) as usize + len].to_vec())
        } else if addr >= B && addr + len as u64 <= B + 0x4000 {
            Some(wb[(addr - B) as usize..(addr - B) as usize + len].to_vec())
        } else if addr >= C && addr + len as u64 <= C + 0x4000 {
            Some(wc[(addr - C) as usize..(addr - C) as usize + len].to_vec())
        } else { None }
    };
    let regions = vec![
        (A, A + 0x4000, "[anon:dalvik-DEX data]".to_string()),
        (B, B + 0x4000, String::new()),
        (C, C + 0x4000, String::new()),
    ];
    let (hits, pages_read, _skipped) = scan(&read, &regions);
    assert_eq!(hits.len(), 2, "dex + cdex 双命中,伪 magic 区零命中");
    assert!(pages_read > 0);

    let dex = hits.iter().find(|h| h.kind == "dex").unwrap();
    assert_eq!(dex.addr, A + 0x1000, "标准 dex 命中(页对齐位置)");
    assert_eq!(dex.version, 35);
    assert_eq!(dex.file_size, 0x1234);
    assert_eq!(dex.header_size, 0x70);
    assert_eq!(dex.map_off, 0x1120);
    assert_eq!(dex.region, "[anon:dalvik-DEX data]", "命中携带区路径");

    let cdex = hits.iter().find(|h| h.kind == "cdex").unwrap();
    assert_eq!(cdex.addr, B + 0x123, "cdex 命中区内任意偏移(非页对齐)");
    assert_eq!(cdex.version, 1);
    assert_eq!(cdex.file_size, 0x9abc);
    assert_eq!(cdex.region_start, B);
    assert_eq!(cdex.head.len(), 0x70, "命中透传全头(桌面侧语义裁决)");

    assert!(hits.iter().all(|h| h.addr < C), "伪 magic 区(endian 错)零命中");
}

/// 头域门单测:域外尺寸/file_size 与 map_off 矛盾必拒。
#[test]
fn dexscan_header_domain_gates() {
    let mk = |file_size: u32, header_size: u32, map_off: u32| {
        dex_header(b"dex\n035\0", file_size, header_size, map_off)
    };
    use eclosion::probe::dexscan::header_ok;
    // 合法基线
    let ok = mk(0x1234, 0x70, 0x1000);
    assert!(header_ok(&ok).is_some());
    // 各域外拒
    assert!(header_ok(&mk(32, 0x70, 0x10)).is_none(), "file_size < 64 拒");
    assert!(header_ok(&mk(0x1234, 0x10, 0x1000)).is_none(), "header_size < 0x28 拒");
    assert!(header_ok(&mk(0x1234, 0x70, 0x1234)).is_none(), "map_off ≥ file_size 拒");
    // endian_tag 破坏
    let mut bad = mk(0x1234, 0x70, 0x1000);
    bad[0x28] = 0;
    assert!(header_ok(&bad).is_none(), "endian_tag 错拒");
}
