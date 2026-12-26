// P5 收割探针:ArtMethod 特征扫描 + 方法体(code_item)采集。
// 通用设计(壳家族无关):
//   - 特征扫描,不跟 Runtime 指针链(1.13.5 判例同构:结构走读死,特征扫描活——
//     顺带绕开 11 月压缩指针坑,因为不进 Java 堆)
//   - 布局 per-(arch, api) 表;表不符 = 通过率崩 = 大声拒绝(自证层教义,1.13.3)
//   - 只跟 data_ 指针 + code_item 头自洽验证(不认地址区间——指向哪都行)
//   - 只收已物化方法体(data_ 有效即该方法被调用过解密过 = 触发覆盖增量的采集面)
// 只读:process_vm_readv / /proc/pid/mem;零写入零注入零附着。

use super::memio::{find_pid_by_pkg, read_maps, Reader};
use crate::{emit, jh, jn, js};

/// ArtMethod 内存布局(per-arch/api;Android 15 arm64 实测——dex_code_item_offset_
/// 字段已删除,data_ 直接寻址 code_item;Android≤12 老布局为 0x28,表未入库大声拒绝)。
#[derive(Clone, Copy)]
pub struct ArtMethodLayout {
    pub size: usize,      // sizeof(ArtMethod)
    pub idx_off: usize,   // dex_method_index_ (u32)
    pub flags_off: usize, // access_flags_ (u32)
    pub data_off: usize,  // data_ (u64 指针 → code_item)
    pub ep_off: usize,    // entry_point_from_quick_compiled_code_ (u64)
}

/// 布局表:((arch64, sdk_min), layout)。sdk 就近向下取条目。
fn layout_for(sdk: u32, arch64: bool) -> Option<ArtMethodLayout> {
    if arch64 {
        match sdk {
            35..=36 => Some(ArtMethodLayout { size: 0x20, idx_off: 0x08, flags_off: 0x04, data_off: 0x10, ep_off: 0x18 }),
            _ => None,
        }
    } else {
        None // 32 位布局未实测入库——大声拒绝,不猜
    }
}

/// access_flags 合法位掩码(低 16 位全部合法标志位 + 高 16 位已知 runtime 位)。
const FLAGS_LOW_KNOWN: u32 = 0x0000_FFFF;
const FLAGS_HIGH_KNOWN: u32 = 0x1039_0000; // kAccConstructor(0x0001_0000) | kAccPrecompiled | kAccCompileDontBother 族
                                                                                // ↑ 2026-12-26 修复:漏 ACC_CONSTRUCTOR 致所有 <init> 窗口验证失败被静默丢弃
                                                                                //   (1795/1819 ctor 缺体 → donor 全类 ctor 成墙 → 级联 NPE)。

/// code_item 头(16B)自洽验证;通过则返回到 handlers 起点的字节长度
/// (16 + insns [+pad + tries];tries=0 时即全长)。handlers 实长须由 handlers_len
/// 精确解析——固定 4B 上界曾低估截断多 catch 体,造成 donor 侧 dexlib2 重序列化
/// IndexOutOfBounds(2026-12-26 StubSafe 判例)。
/// 布局:regs/ins/outs/tries (u2 x4) + debug_info_off (u4) + insns_size (u4) + insns。
pub fn code_item_size(head: &[u8]) -> Option<usize> {
    if head.len() < 16 { return None; }
    let (regs, ins, outs, tries) = (
        u16::from_le_bytes([head[0], head[1]]),
        u16::from_le_bytes([head[2], head[3]]),
        u16::from_le_bytes([head[4], head[5]]),
        u16::from_le_bytes([head[6], head[7]]),
    );
    let insns_size = u32::from_le_bytes([head[12], head[13], head[14], head[15]]) as usize;
    // 域集合对齐 ART DexFileVerifier.VerifyCodeItem(ins≤regs, outs≤regs 且 ≤64;
    // outs>regs 坏体曾漏放进 donor 致装机拒载——2026-12-26 真机判例)
    if regs == 0 || regs > 256 || ins > regs || outs > 64 || outs > regs || tries > 32 { return None; }
    if insns_size == 0 || insns_size > 0xFFFF { return None; }
    let mut size = 16 + insns_size * 2;
    if tries > 0 {
        if size % 4 != 0 { size += 4 - size % 4; } // tries 前 4 字节对齐
        size += tries as usize * 8;
    }
    Some(size)
}

fn uleb_at(buf: &[u8], p: usize) -> Option<(u32, usize)> {
    let (mut v, mut sh, mut q) = (0u32, 0u32, p);
    loop {
        let &b = buf.get(q)?;
        q += 1;
        v |= ((b & 0x7f) as u32) << sh;
        if b & 0x80 == 0 { return Some((v, q)); }
        sh += 7;
        if sh > 28 { return None; }
    }
}

fn sleb_at(buf: &[u8], p: usize) -> Option<(i32, usize)> {
    let (mut v, mut sh, mut q) = (0i32, 0u32, p);
    loop {
        let &b = buf.get(q)?;
        q += 1;
        v |= ((b & 0x7f) as i32) << sh;
        sh += 7;
        if b & 0x80 == 0 {
            if sh < 32 && (b & 0x40) != 0 { v |= (-1i32) << sh; }
            return Some((v, q));
        }
        if sh > 28 { return None; }
    }
}

/// encoded_catch_handler_list 精确字节数(越界/超域 → None,调用方按坏体拒绝)。
/// 格式:uleb list_size;list_size 个 encoded_catch_handler:
///   sleb size — |size| 个 (uleb type_idx, uleb addr) 对;size<0 → 末尾 catch-all addr。
/// 域自洽:每个 try_item 的 handler_off 索引一个 handler → list_size ≤ tries;
/// catch 类型数量 |size| ≤ 32(同 tries≤32 域校验族)。
pub fn handlers_len(buf: &[u8], tries: u16) -> Option<usize> {
    if tries == 0 { return Some(0); }
    let (list_size, mut p) = uleb_at(buf, 0)?;
    if list_size == 0 || list_size > tries as u32 { return None; }
    for _ in 0..list_size {
        let (size, np) = sleb_at(buf, p)?;
        p = np;
        let n = size.unsigned_abs();
        if n > 32 { return None; }
        for _ in 0..n {
            let (_t, np) = uleb_at(buf, p)?;
            let (_a, np) = uleb_at(buf, np)?;
            p = np;
        }
        if size < 0 {
            let (_a, np) = uleb_at(buf, p)?;
            p = np;
        }
    }
    Some(p)
}

/// 单个候选窗口的本地验证(idx 域 + flags 模式;零远端读)。
fn window_looks_like(w: &[u8], layout: &ArtMethodLayout, method_count: u32, include_zero: bool) -> Option<(u32, u32, u64, u64, u32)> {
    if w.len() < layout.size { return None; }
    let rd_u32 = |o: usize| u32::from_le_bytes([w[o], w[o + 1], w[o + 2], w[o + 3]]);
    let rd_u64 = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&w[o..o + 8]);
        u64::from_le_bytes(b)
    };
    let flags = rd_u32(layout.flags_off);
    let idx = rd_u32(layout.idx_off);
    if idx == 0 || idx >= method_count { return None; }
    let low = flags & 0xFFFF;
    let high = flags & 0xFFFF_0000;
    if (low & !FLAGS_LOW_KNOWN) != 0 || (high & !FLAGS_HIGH_KNOWN) != 0 { return None; }
    let data = rd_u64(layout.data_off);
    let ep = rd_u64(layout.ep_off);
    // data_ 为 0 = 未物化(未被调用的方法)——默认静默跳过(非候选);
    // --include-zero-data 模式放行(trampoline 判型实验:entry_point 指向解释桥
    // 还是壳蹦床,一发定音 dr.<init> 缺员是瞬态物化还是原生蹦床)
    if data == 0 && !include_zero { return None; }
    // declaring_class_:AOSP 各版本均居结构首字段(offset 0)——双锚采集
    // (idx 空间与桌面骨架池可能池重排错位,declaring+flags+idx 构成重对位指纹;
    // 2026-12-26 真机判例:y8.i 绑上 ins=1 无参体 → VerifyError 拒类)
    let declaring = rd_u32(0);
    Some((idx, flags, data, ep, declaring))
}

#[derive(Debug)]
pub struct Hit {
    pub addr: u64,
    pub idx: u32,
    pub flags: u32,
    pub data: u64,
    pub ep: u64,
    pub code_item: Vec<u8>,
    pub declaring: u32,
}

/// method_body_reject 记录:ArtMethod 已过域验证(data_ 非 0 = 方法存在)但
/// code_item 收割失败。携带全上下文(结构五元组 + data_/ep/addr + data_ 指向的
/// 256B peek)——形态判型靠原始字节而非仅 stage 名(2026-12-26 交互后 3711
/// stage=head 判例:data_ 指向的是标准 code_item 坏域 / 壳蹦床结构 / 擦除内存,
/// 一发收割定音,免裸搜 dump);256B 窗口兼作壳注册表全域模式采集(16 条目)。
pub struct RejectRec {
    pub idx: u32,
    pub stage: &'static str,
    pub addr: u64,      // ArtMethod 窗口基址
    pub data: u64,      // data_ 原值(指向收割失败处)
    pub ep: u64,
    pub declaring: u32,
    pub flags: u32,
    pub peek: Option<Vec<u8>>, // data_ 指向前 256B;页不可读(read 拒)时 None
}

/// 扫描核心(可测:读闭包注入)。返回 (命中表, 本地候选数, 远端验证失败数, 拒因表)。
/// include_zero: data_==0 的域验证窗口也入表(code_item 空)——判型实验模式
/// (常规收割恒 false,行为与旧版逐位一致)。
/// 策略:每区一次整读回本地 → 步长 8 滑窗本地过滤 → data_ 远端读 code_item 头
/// 自洽验证 → 全量采集。布局自证:命中簇密度与总数,由调用方判定。
pub fn scan<F>(read: F, regions: &[(u64, u64)], layout: &ArtMethodLayout, method_count: u32, include_zero: bool) -> (Vec<Hit>, usize, usize, Vec<RejectRec>)
where F: Fn(u64, usize) -> Option<Vec<u8>> {
    let mut hits = Vec::new();
    let mut local_candidates = 0usize;
    let mut remote_rejects = 0usize;
    let mut rejects: Vec<RejectRec> = Vec::new();
    let mut pages_read = 0usize;
    let mut pages_skipped = 0usize;
    let read = &read; // 闭包引用化,三处调用共用(避免按值 move)
    // 页粒度读:LA 区内 ---p 保留页使大块读 EIO 整体失败(2026-12-26 真机首验
    // 双教训:64MB 整区读灭 → 1MB 分块仍灭(跨保留页) → 4KB 页读+页尾重叠 size,
    // 页败跳页不弃区;每页扫 [0, PAGE] 内窗,重叠窗防跨页结构漏)
    const PAGE: usize = 4096;
    for &(start, end) in regions {
        let len = (end - start) as usize;
        if len == 0 || len > (4 << 30) { continue; } // 单区封顶 4GB(防御;真实 LA 区 = 1GB 级
        // ——2026-12-26 真机首验三连教训:64MB 整区读灭(EIO)→ 1MB 块仍灭(跨保留页)
        // → 64MB 上限把 1GB 区整个跳掉(pages_read=64 全来自小区))
        let mut page_start = start;
        while page_start < end {
            let chunk = ((end - page_start) as usize).min(PAGE + layout.size); // 页+结构重叠
            let Some(buf) = read(page_start, chunk) else {
                pages_skipped += 1;
                page_start += PAGE as u64; // 此页读失败(保留页等)——跳页不弃区
                continue;
            };
            pages_read += 1;
            // 全零页快跳(LA 尾部未触达保留——零窗必被过滤,免 CPU)
            if buf[..PAGE.min(buf.len())].iter().all(|&b| b == 0) {
                page_start += PAGE as u64;
                continue;
            }
            let base = page_start;
            let mut off = 0usize;
            while off + layout.size <= buf.len() {
                if let Some((idx, flags, data, ep, declaring)) = window_looks_like(&buf[off..off + layout.size], layout, method_count, include_zero) {
                    if data == 0 {
                        // 判型实验:未物化方法只记指纹(idx+ep+flags),不产体、
                        // 不计候选(pass_rate 语义不变)
                        hits.push(Hit { addr: base + off as u64, idx, flags, data, ep, code_item: Vec::new(), declaring });
                        off += layout.size; // 域验证过的窗口 = 真 ArtMethod,跳整个结构
                        continue;
                    }
                    local_candidates += 1;
                    // 远端验证:data_ 处 code_item 头自洽;收割读 handlers 余量后按
                    // encoded_catch_handler_list 精确解析定体长。逐段拒因记录
                    // (read/head/cap/handlers)——桌面侧需要区分"未物化"与
                    // "物化后头坏"(run-then-wipe 判型依据,2026-12-26 dr.<init> 缺员)
                    const HANDLERS_CAP: usize = 512; // handler 解析余量;越界=坏体拒绝
                    let mut stage: &'static str = "read";
                    let verified = read(data, 16).and_then(|h| {
                        stage = "head";
                        code_item_size(&h)
                    }).and_then(|hs| {
                        let cap = hs + HANDLERS_CAP;
                        if cap > (1 << 20) { stage = "cap"; return None; }
                        read(data, cap).and_then(|mut ci| {
                            stage = "handlers";
                            let tries = u16::from_le_bytes([ci[6], ci[7]]);
                            let n = handlers_len(&ci[hs..], tries)?;
                            ci.truncate(hs + n);
                            Some(ci)
                        })
                    });
                    match verified {
                        Some(ci) => {
                            hits.push(Hit { addr: base + off as u64, idx, flags, data, ep, code_item: ci, declaring });
                        }
                        None => {
                            remote_rejects += 1;
                            // 拒因记录带全上下文 + data_ 指向 256B peek(形态判型
                            // 证据 + 壳注册表全域模式:16 条目窗口——off 字段语义
                            // 探索;read 拒 = 页不可读,peek 同样失败 → None)
                            rejects.push(RejectRec { idx, stage, addr: base + off as u64,
                                data, ep, declaring, flags, peek: read(data, 256) });
                        }
                    }
                    off += layout.size; // 命中后跳过整个结构(数组紧密)
                } else {
                    off += 8; // 滑窗步长 = 指针对齐
                }
            }
            page_start += PAGE as u64;
        }
    }
    DIAG.with(|d| { *d.borrow_mut() = (pages_read, pages_skipped); });
    (hits, local_candidates, remote_rejects, rejects)
}

thread_local! {
    static DIAG: std::cell::RefCell<(usize, usize)> = const { std::cell::RefCell::new((0, 0)) };
}

pub fn run(pkg: &str, method_count: Option<u32>, dex_begin: Option<u64>, include_zero: bool) {
    let pids = find_pid_by_pkg(pkg);
    if pids.is_empty() {
        emit(&[("k", js("artmethod_error")), ("detail", js("package not running")), ("pkg", js(pkg))]);
        return;
    }
    let pid = pids[0];
    emit(&[("k", js("artmethod_target")), ("pid", jn(pid)), ("pkg", js(pkg))]);

    // ① 布局表选择(arch + api;表未入库大声拒绝)
    let sdk: u32 = std::fs::read_to_string("/system/build.prop").unwrap_or_default()
        .lines().find_map(|l| l.strip_prefix("ro.build.version.sdk=").and_then(|v| v.trim().parse().ok()))
        .unwrap_or(0);
    let arch64 = std::env::consts::ARCH == "aarch64";
    let Some(layout) = layout_for(sdk, arch64) else {
        emit(&[("k", js("artmethod_error")),
               ("detail", js(&format!("无 ArtMethod 布局表(arch64={} sdk={sdk})——表未入库大声拒绝,不猜", arch64)))]);
        return;
    };
    emit(&[("k", js("artmethod_layout")), ("sdk", jn(sdk)), ("size", jh(layout.size as u64)),
           ("idx_off", jh(layout.idx_off as u64)), ("data_off", jh(layout.data_off as u64))]);

    // ② method 域:dex 锚运行时读 method_ids_size(标准 dex @0x58);参数直给则优先
    let mcount = match (method_count, dex_begin) {
        (Some(n), _) => n,
        (None, Some(begin)) => {
            let r = Reader::new(pid);
            match r.read(begin + 0x58, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) {
                Some(n) if n > 0 && n < (1 << 22) => n,
                _ => {
                    emit(&[("k", js("artmethod_error")), ("detail", js("dex 锚读 method_ids_size 失败/非法"))]);
                    return;
                }
            }
        }
        (None, None) => {
            emit(&[("k", js("artmethod_error")),
                   ("detail", js("需要 --method-count <N> 或 --dex-begin <hex>(method 域验证锚)"))]);
            return;
        }
    };
    emit(&[("k", js("artmethod_domain")), ("method_count", jn(mcount as u64))]);

    // ③ LinearAlloc 全区(maps 命名发现,零硬编码地址)。
    // 匹配 "LinearAlloc]" 结尾——涵盖 [anon:dalvik-LinearAlloc] 与
    // [anon:dalvik-Pre-zygote-LinearAlloc] 两族(2026-12-26 判型实验判例:
    // 旧过滤仅命中 dalvik- 前缀 4 区,壳自加载类的 ArtMethod 落在
    // Pre-zygote 变体区,dr/yg/xg 的 ctor 整体缺席收割面)
    let maps = read_maps(pid);
    let regions: Vec<(u64, u64)> = maps.iter()
        .filter(|m| m.path.ends_with("LinearAlloc]") && m.perm.starts_with('r'))
        .map(|m| (m.start, m.end))
        .collect();
    emit(&[("k", js("artmethod_regions")), ("count", jn(regions.len())),
           ("spans", js(&regions.iter().map(|&(s, e)| format!("{s:x}-{e:x}")).collect::<Vec<_>>().join(",")))]);
    if regions.is_empty() {
        emit(&[("k", js("artmethod_error")), ("detail", js("maps 无 [anon:dalvik-LinearAlloc] 区"))]);
        return;
    }

    // ④ 扫描 + 自证层
    let reader = Reader::new(pid);
    let (hits, local_cand, remote_rej, rejects) = scan(
        |a, l| reader.read(a, l),
        &regions, &layout, mcount, include_zero,
    );
    // 布局自证:真实 ArtMethod 应大量命中;表错 = 本地候选全灭或远端拒绝率畸形
    let (pages_read, pages_skipped) = DIAG.with(|d| *d.borrow());
    emit(&[("k", js("artmethod_pages")), ("read", jn(pages_read as u64)),
           ("skipped", jn(pages_skipped as u64))]);
    let n_bodied = hits.iter().filter(|h| !h.code_item.is_empty()).count();
    let pass_rate = if local_cand > 0 { n_bodied as f64 / local_cand as f64 } else { 0.0 };
    // 双判据门(2026-12-26 真机判例:同设备同表不同进程 pass_rate 在 0.48-0.51
    // 间波动,单一 0.5 门线把正表误拒):错表实测产出几个~几十个伪命中,真表
    // 命中数千——hits 绝对量是更稳的判据,pass_rate 作补充
    let layout_ok = n_bodied > 0 && (pass_rate > 0.5 || n_bodied > 1000);
    emit(&[("k", js("artmethod_scan")), ("hits", jn(hits.len())),
           ("bodied", jn(n_bodied as u64)),
           ("local_candidates", jn(local_cand)), ("remote_rejects", jn(remote_rej)),
           ("pass_rate", js(&format!("{pass_rate:.3}")))]);
    if !layout_ok {
        emit(&[("k", js("artmethod_layout_mismatch")),
               ("detail", js("布局自证未过(零命中或通过率<0.5 且命中<1000)——表与本设备不符,大声拒绝;请核对 ArtMethod 布局后更新表"))]);
        return;
    }

    // ⑤ 产物:方法体库 JSONL —— 全量发射(含同 idx dup,带 dup 序号:
    // 壳双 classloader 同类双份 ArtMethod 时首个未必真,桌面侧绑定门仲裁);
    // 拒因事件流(method_body_reject)区分"未物化"(无事件)与"物化后头坏"
    // (read/head/cap/handlers 拒因——run-then-wipe 判型依据),携带全上下文
    // (addr/data/ep/declaring/flags + data_ 指向 64B peek——形态判型证据)。
    // 携带 declaring/flags/insns_size 指纹供桌面侧签名对位。
    let mut dup_counts: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    let mut dup_total = 0usize;
    let mut distinct = std::collections::HashSet::new();
    for h in &hits {
        let d = dup_counts.entry(h.idx).or_insert(0);
        if *d > 0 { dup_total += 1; }
        distinct.insert(h.idx);
        if h.code_item.is_empty() {
            // 判型实验事件:未物化方法的 entry_point/flags/declaring 指纹
            // (桌面侧比对 ep ∈ {解释桥全局值} vs 壳蹦床地址——trampoline 判型)
            emit(&[("k", js("method_zero")), ("idx", jn(h.idx as u64)),
                   ("dup", jn(*d as u64)),
                   ("declaring", jn(h.declaring as u64)), ("flags", jh(h.flags as u64)),
                   ("ep", jh(h.ep))]);
            *d += 1;
            continue;
        }
        let insns = u32::from_le_bytes([h.code_item[12], h.code_item[13], h.code_item[14], h.code_item[15]]);
        let hex: String = h.code_item.iter().map(|b| format!("{b:02x}")).collect();
        emit(&[("k", js("method_body")), ("idx", jn(h.idx as u64)),
               ("dup", jn(*d as u64)),
               ("declaring", jn(h.declaring as u64)), ("flags", jh(h.flags as u64)),
               ("insns", jn(insns as u64)),
               ("code_item", js(&hex))]);
        *d += 1;
    }
    for r in &rejects {
        let mut ev: Vec<(&str, String)> = vec![
            ("k", js("method_body_reject")), ("idx", jn(r.idx as u64)),
            ("stage", js(r.stage)), ("addr", jh(r.addr)),
            ("data", jh(r.data)), ("ep", jh(r.ep)),
            ("declaring", jn(r.declaring as u64)), ("flags", jh(r.flags as u64)),
        ];
        if let Some(p) = &r.peek {
            let hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
            ev.push(("peek", js(&hex)));
        }
        emit(&ev);
    }
    let mut uniq_eps: Vec<u64> = hits.iter().map(|h| h.ep).collect();
    uniq_eps.sort_unstable();
    uniq_eps.dedup();
    emit(&[("k", js("artmethod_harvest")), ("bodies", jn(distinct.len())),
           ("dup_idx", jn(dup_total)), ("distinct_ep", jn(uniq_eps.len())),
           ("eps", js(&uniq_eps.iter().map(|e| format!("{e:x}")).take(8).collect::<Vec<_>>().join(","))),
           ("note", js("method_idx → 类/方法名映射由桌面侧从骨架 dex 解析(采集器不解析语义)"))]);
}
