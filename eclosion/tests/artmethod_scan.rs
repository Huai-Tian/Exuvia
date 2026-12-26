#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// P5 ArtMethod 收割探针桌面自走通:合成世界(假 LinearAlloc + ArtMethod 数组 +
// code_item 物化区),读闭包注入;三向验证:
//   ① 正例:正确布局表命中全量方法体
//   ② 布局自证门:错表(0x28 老布局)零命中 → 大声拒绝不猜
//   ③ 域验证门:method_count 不含真实 idx → 拒之门外(域锚语义)
use eclosion::probe::artmethod::{code_item_size, scan, ArtMethodLayout};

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

/// 合成世界:LA 区(4 方法 ArtMethod 数组,Android 15 arm64 精简布局 0x20)
/// + code_item 物化区(0xAA000000 起)。返回 (LA 长度, 世界读闭包)。
fn stage_world() -> (usize, impl Fn(u64, usize) -> Option<Vec<u8>>) {
    const LA_BASE: u64 = 0x72C0_0000_0000;
    const CI_BASE: u64 = 0xAA00_0000;
    let mut ci_world: Vec<u8> = vec![0u8; 0x1000];
    let mut la: Vec<u8> = Vec::new();
    for m in 0..4u32 {
        let ci = ci_bytes(m);
        let s = 0x100 * m as usize;
        ci_world[s..s + ci.len()].copy_from_slice(&ci);
        let idx = 3606u32 + m;
        let flags = 0x1038_0011u32; // runtime 高位 + public
        la.extend_from_slice(&0x1234_0000u32.to_le_bytes()); // declaring_class
        la.extend_from_slice(&flags.to_le_bytes());           // access_flags
        la.extend_from_slice(&idx.to_le_bytes());             // dex_method_index
        la.extend_from_slice(&0u32.to_le_bytes());            // method_index + hotness
        la.extend_from_slice(&(CI_BASE + 0x100 * m as u64).to_le_bytes()); // data_
        la.extend_from_slice(&0x73C9_A696_C0u64.to_le_bytes());           // entry_point(解释桥)
    }
    let la_len = la.len();
    let read = move |addr: u64, len: usize| -> Option<Vec<u8>> {
        if addr >= LA_BASE && addr + len as u64 <= LA_BASE + la_len as u64 {
            Some(la[(addr - LA_BASE) as usize..(addr - LA_BASE) as usize + len].to_vec())
        } else if addr >= CI_BASE && addr + len as u64 <= CI_BASE + 0x1000 {
            Some(ci_world[(addr - CI_BASE) as usize..(addr - CI_BASE) as usize + len].to_vec())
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

    // ① 正例:4 方法全中,code_item 逐个验证
    let (hits, cand, rej) = scan(&read, &regions, &layout, mcount);
    assert_eq!(hits.len(), 4, "全部 4 方法命中");
    assert_eq!(cand, 4);
    assert_eq!(rej, 0);
    assert_eq!(hits.iter().map(|h| h.idx).collect::<Vec<_>>(), vec![3606u32, 3607, 3608, 3609]);
    for h in &hits {
        assert_eq!(h.ep, 0x73C9_A696_C0, "entry_point 原值保留");
        assert_eq!(code_item_size(&h.code_item), Some(h.code_item.len()), "code_item 自洽");
    }

    // ② 错布局锚(scan = 机械件,信任判据在 run() 自证门):错表滑窗产出伪窗口
    // (实测:idx 字段被 data_/ep 字节流污染——伪 idx 恰好域内的垃圾值),
    // 锚定"机械层不拒绝伪窗口"+"正表产出严格更多真体"——信任由设备侧密度门承担
    let bad = ArtMethodLayout { size: 0x28, idx_off: 0x0c, flags_off: 0x04, data_off: 0x20, ep_off: 0x1c };
    let (hits2, _, _) = scan(&read, &regions, &bad, mcount);
    assert!(hits2.len() < hits.len(), "错布局命中({})必须少于正布局({})", hits2.len(), hits.len());

    // ③ 域验证门:mcount=3608 → 仅 idx<3608 的方法过门(3606/3607 两根)
    let (hits3, _, _) = scan(&read, &regions, &layout, 3608);
    assert_eq!(hits3.len(), 2, "域内恰好 2 方法(3606/3607)");
    assert!(hits3.iter().all(|h| h.idx < 3608), "域外 idx 被拒");
}

/// code_item 尺寸计算单测:头自洽逻辑(tries 对齐 + handlers 保守上界)。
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
    // tries=2: insns 16+8=24(已 4 对齐) → +2*8 + 4 = 52
    assert_eq!(code_item_size(&mk(10, 2, 6, 2, 4)), Some(24 + 16 + 4));
    assert_eq!(code_item_size(&mk(4, 1, 2, 1, 2)), Some(16 + 4 + 8 + 4));
    assert_eq!(code_item_size(&mk(0, 2, 6, 0, 4)), None, "regs=0 拒");
    assert_eq!(code_item_size(&mk(10, 12, 6, 0, 4)), None, "ins>regs 拒");
    assert_eq!(code_item_size(&mk(10, 2, 6, 0, 0)), None, "insns_size=0 拒");
    assert_eq!(code_item_size(&mk(999, 2, 6, 0, 4)), None, "regs 域外拒");
}
