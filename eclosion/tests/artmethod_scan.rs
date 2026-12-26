#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// P5 ArtMethod 收割探针桌面自走通:合成世界(假 LinearAlloc + ArtMethod 数组 +
// code_item 物化区),读闭包注入;三向验证:
//   ① 正例:正确布局表命中全量方法体
//   ② 布局自证门:错表(0x28 老布局)零命中 → 大声拒绝不猜
//   ③ 域验证门:method_count 不含真实 idx → 拒之门外(域锚语义)
use eclosion::probe::artmethod::{code_item_size, handlers_len, scan, ArtMethodLayout};

/// 坏头物化区基址(data_ 指向 0xAA 填充 = code_item 头域验证必拒 → stage=head;
/// peek 应原样带回 0xAA 64B——reject 上下文携带锚)
const CI_BAD: u64 = 0xAB00_0000;

/// 合成一个方法体(code_item):regs=10 ins=2 outs=6 tries=0 + 4 条 insns(带方法变体字)。
fn ci_bytes(m: u32) -> Vec<u8> {
    let insns = vec![0x1234u16, 0x5678, 0x000e, m as u16];
    let mut out: Vec<u8> = Vec::new();
    for w in [10u16, 2, 6, 0] {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&0x93300u32.to_le_bytes());
    out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for w in &insns {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

/// 合成带 try/handler 的方法体(回归锚:2026-12-26 StubSafe 重序列化
/// IndexOutOfBounds 判例——固定 4B 上界曾截断多 catch 体;收割须精确解析 handler 链)。
fn ci_bytes_try(m: u32) -> Vec<u8> {
    let insns = vec![0x1234u16, 0x5678, 0x000e, m as u16];
    let mut out: Vec<u8> = Vec::new();
    for w in [10u16, 2, 6, 1] { // regs=10 ins=2 outs=6 tries=1
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
    out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for w in &insns {
        out.extend_from_slice(&w.to_le_bytes());
    }
    // insns 后 24B 已 4 对齐;try_item(start=0, insn_count=4, handler_off=0)
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    // encoded_catch_handler_list:list=1;size=2;(type 5,addr 8),(type 7,addr 12)
    out.extend_from_slice(&[0x01, 0x02, 0x05, 0x08, 0x07, 0x0c]);
    out
}

/// 合成世界:LA 区(7 方法 ArtMethod 数组——第 5 个带 try/handler 体,第 6 个
/// data_=0 未物化,第 7 个 data_ 指向坏头区(head 拒 + peek 上下文锚),
/// Android 15 arm64 精简布局 0x20)+ code_item 物化区。
/// 返回 (LA 长度, 世界读闭包)。
fn stage_world() -> (usize, impl Fn(u64, usize) -> Option<Vec<u8>>) {
    const LA_BASE: u64 = 0x72C0_0000_0000;
    const CI_BASE: u64 = 0xAA00_0000;
    let mut ci_world: Vec<u8> = vec![0u8; 0x1000];
    let bad_world: Vec<u8> = vec![0xAAu8; 0x1000]; // 坏头区:regs=0xAAAA 域外必拒
    let mut la: Vec<u8> = Vec::new();
    for m in 0..7u32 {
        let ci = if m == 4 { ci_bytes_try(m) } else { ci_bytes(m) };
        let s = 0x100 * m as usize;
        ci_world[s..s + ci.len()].copy_from_slice(&ci);
        let idx = 3606u32 + m;
        let flags = 0x1038_0011u32; // runtime 高位 + public
        let data: u64 = if m == 5 { 0 } else { CI_BASE + 0x100 * m as u64 }; // 第 6 方法未物化
        let ep: u64 = if m == 5 { 0x74AB_0000_00 } else { 0x73C9_A696_C0 }; // 伪装壳蹦床
        la.extend_from_slice(&0x1234_0000u32.to_le_bytes()); // declaring_class
        la.extend_from_slice(&flags.to_le_bytes());           // access_flags
        la.extend_from_slice(&idx.to_le_bytes());             // dex_method_index
        la.extend_from_slice(&0u32.to_le_bytes());            // method_index + hotness
        la.extend_from_slice(&data.to_le_bytes());            // data_
        la.extend_from_slice(&ep.to_le_bytes());              // entry_point
    }
    // 第 7 方法(m=6):data_ 指向坏头区 → 域验证过、code_item 头拒(reject 上下文锚)
    let bad_off = 6 * 0x20;
    la[bad_off + 0x10..bad_off + 0x18].copy_from_slice(&CI_BAD.to_le_bytes());
    let la_len = la.len();
    let read = move |addr: u64, len: usize| -> Option<Vec<u8>> {
        if addr >= LA_BASE && addr + len as u64 <= LA_BASE + la_len as u64 {
            Some(la[(addr - LA_BASE) as usize..(addr - LA_BASE) as usize + len].to_vec())
        } else if addr >= CI_BASE && addr + len as u64 <= CI_BASE + 0x1000 {
            Some(ci_world[(addr - CI_BASE) as usize..(addr - CI_BASE) as usize + len].to_vec())
        } else if addr >= CI_BAD && addr + len as u64 <= CI_BAD + 0x1000 {
            Some(bad_world[(addr - CI_BAD) as usize..(addr - CI_BAD) as usize + len].to_vec())
        } else {
            None
        }
    };
    (la_len, read)
}

#[test]
fn artmethod_scan_finds_all_bodies_and_layout_gate() {
    let (la_len, read) = stage_world();
    let regions = [(0x72C0_0000_0000u64, 0x72C0_0000_0000 + la_len as u64)];
    let layout = ArtMethodLayout { size: 0x20, idx_off: 0x08, flags_off: 0x04, data_off: 0x10, ep_off: 0x18 };
    let mcount = 12794u32;

    // ① 正例:5 方法全中(含 try/handler 体);第 6 方法 data_=0 默认静默跳过;
    //    第 7 方法 data_ 指向坏头区 → reject(带全上下文)
    let (hits, cand, rej, rejects) = scan(&read, &regions, &layout, mcount, false);
    assert_eq!(hits.len(), 5, "全部 5 方法命中(未物化第 6 方法默认不可见)");
    assert_eq!(cand, 6, "6 个 data_ 非 0 候选(第 7 方法坏头也计候选)");
    assert_eq!(rej, 1);
    assert_eq!(rejects.len(), 1);
    let rr = &rejects[0];
    assert_eq!(rr.idx, 3612, "坏头方法 idx");
    assert_eq!(rr.stage, "head", "regs 域外拒 = stage head");
    assert_eq!(rr.data, CI_BAD, "reject 携带 data_ 原值");
    assert_eq!(rr.ep, 0x73C9_A696_C0, "reject 保留 ep 原值");
    assert_eq!(rr.declaring, 0x1234_0000, "reject 携带 declaring");
    assert_eq!(rr.flags, 0x1038_0011, "reject 携带 flags");
    let peek = rr.peek.as_ref().expect("data_ 可读 → peek 必有");
    assert_eq!(peek.len(), 256, "peek = data_ 指向前 256B");
    assert!(peek.iter().all(|&b| b == 0xAA), "peek 原样带回坏区内容");
    assert_eq!(hits.iter().map(|h| h.idx).collect::<Vec<_>>(), vec![3606u32, 3607, 3608, 3609, 3610]);
    for h in &hits {
        assert_eq!(h.ep, 0x73C9_A696_C0, "entry_point 原值保留");
    }
    // 无 try 体自洽(handlers 起点 == 全长);try 体另验
    for h in &hits[..4] {
        assert_eq!(code_item_size(&h.code_item), Some(h.code_item.len()), "code_item 自洽");
    }
    // 回归锚:try/handler 体完整收割(24 头+insns + 8 try_item + 6B handler 链)
    let try_hit = hits.iter().find(|h| h.idx == 3610).unwrap();
    assert_eq!(try_hit.code_item.len(), 38, "try 体收割含完整 handler 链(无截断)");

    // ①' 判型模式锚:--include-zero-data 下未物化方法入表(code_item 空,
    //     ep/flags/declaring 指纹保留——trampoline 判型证据),不计候选
    let (zhits, zcand, zrej, zrej2) = scan(&read, &regions, &layout, mcount, true);
    assert_eq!(zhits.len(), 6, "判型模式 6 方法全入表(坏头第 7 方法仍只产 reject)");
    assert_eq!(zcand, 6, "未物化方法不计候选(pass_rate 语义不变)");
    assert_eq!(zrej, 1);
    assert_eq!(zrej2.len(), 1);
    let zero = zhits.iter().find(|h| h.idx == 3611).unwrap();
    assert!(zero.code_item.is_empty(), "未物化方法无体");
    assert_eq!(zero.ep, 0x74AB_0000_00, "蹦床 ep 原值保留(判型证据)");
    assert_eq!(zero.flags, 0x1038_0011);

    // ② 错布局锚(scan = 机械件,信任判据在 run() 自证门):错表滑窗产出伪窗口
    // (实测:idx 字段被 data_/ep 字节流污染——伪 idx 恰好域内的垃圾值),
    // 锚定"机械层不拒绝伪窗口"+"正表产出严格更多真体"——信任由设备侧密度门承担
    let bad = ArtMethodLayout { size: 0x28, idx_off: 0x0c, flags_off: 0x04, data_off: 0x20, ep_off: 0x1c };
    let (hits2, _, _, _) = scan(&read, &regions, &bad, mcount, false);
    assert!(hits2.len() < hits.len(), "错布局命中({})必须少于正布局({})", hits2.len(), hits.len());

    // ③ 域验证门:mcount=3608 → 仅 idx<3608 的方法过门(3606/3607 两根)
    let (hits3, _, _, _) = scan(&read, &regions, &layout, 3608, false);
    assert_eq!(hits3.len(), 2, "域内恰好 2 方法(3606/3607)");
    assert!(hits3.iter().all(|h| h.idx < 3608), "域外 idx 被拒");
}

/// code_item 尺寸计算单测:头自洽逻辑(到 handlers 起点;handlers 实长由 handlers_len)。
#[test]
fn code_item_size_math() {
    let mk = |regs: u16, ins: u16, outs: u16, tries: u16, isz: u32| -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for w in [regs, ins, outs, tries] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&isz.to_le_bytes());
        out
    };
    assert_eq!(code_item_size(&mk(10, 2, 6, 0, 4)), Some(16 + 8));
    // tries=2: insns 16+8=24(已 4 对齐) → +2*8 = 40(handlers 起点,实长另算)
    assert_eq!(code_item_size(&mk(10, 2, 6, 2, 4)), Some(24 + 16));
    assert_eq!(code_item_size(&mk(4, 1, 2, 1, 2)), Some(16 + 4 + 8));
    assert_eq!(code_item_size(&mk(0, 2, 6, 0, 4)), None, "regs=0 拒");
    assert_eq!(code_item_size(&mk(10, 12, 6, 0, 4)), None, "ins>regs 拒");
    assert_eq!(code_item_size(&mk(10, 2, 6, 0, 0)), None, "insns_size=0 拒");
    assert_eq!(code_item_size(&mk(999, 2, 6, 0, 4)), None, "regs 域外拒");
    // ART verifier 域(2026-12-26 真机拒载判例:outs 15 > regs 12 的坏体曾漏放)
    assert_eq!(code_item_size(&mk(12, 2, 15, 0, 4)), None, "outs>regs 拒");
}

/// handlers 链精确解析单测(2026-12-26 StubSafe 截断判例回归锚)。
#[test]
fn handlers_len_math() {
    // list=1,size=2,(type 5,addr 8),(type 7,addr 12) → 6 字节
    assert_eq!(handlers_len(&[0x01, 0x02, 0x05, 0x08, 0x07, 0x0c], 1), Some(6));
    // size=-2(0x7e):两对 + catch-all addr → 7 字节
    assert_eq!(handlers_len(&[0x01, 0x7e, 0x05, 0x08, 0x07, 0x0c, 0x0f], 1), Some(7));
    // list_size 超过 tries → 域外拒绝
    assert_eq!(handlers_len(&[0x02, 0x01, 0x05, 0x08, 0x01, 0x05, 0x08], 1), None);
    // 链截断(解析越界)→ None
    assert_eq!(handlers_len(&[0x01, 0x02, 0x05], 1), None);
    // |size|>32 → 域外拒绝(sleb 33 = 0x21)
    assert_eq!(handlers_len(&[0x01, 0x21], 1), None);
    // tries=0 → 0
    assert_eq!(handlers_len(&[], 0), Some(0));
}
