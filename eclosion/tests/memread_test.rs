#![cfg(unix)] // 羽化是设备侧执行器——测试随库同门(Windows 桌面不编译)
// probe memread 桌面自走通:页粒度读闭包注入,三向验证:
//   ① 正例:连续可读区 → 单 range 合并 + 字节逐位
//   ② 空洞:中段保留页读失败 → 零填 + 双 range(空洞前后各一)
//   ③ 尾部空洞:尾页失败 → 零填尾巴 + range 截在最后可读页
use eclosion::probe::memread::read_span;

#[test]
fn memread_pages_ranges_and_holes() {
    const A: u64 = 0x72C0_0000_0000;
    // 世界:0x1000 处三页可读(A+0..0x3000),第四页读失败,第五页可读
    let mut w = vec![0u8; 0x5000];
    for (i, b) in w.iter_mut().enumerate() {
        *b = (i % 251) as u8; // 非平凡内容,逐位校验用
    }
    let read = |addr: u64, len: usize| -> Option<Vec<u8>> {
        if addr + len as u64 > A + 0x3000 && addr < A + 0x4000 { return None; } // 第 4 页保留
        if addr >= A && addr + len as u64 <= A + w.len() as u64 {
            Some(w[(addr - A) as usize..(addr - A) as usize + len].to_vec())
        } else { None }
    };

    // ① 连续三页:单 range,字节逐位一致
    let (buf, ranges, pr, ps) = read_span(&read, A, 0x3000);
    assert_eq!(buf, &w[..0x3000], "字节逐位");
    assert_eq!(ranges, vec![(A, 0x3000)], "连续可读 → 单 range 合并");
    assert_eq!((pr, ps), (3, 0));

    // ② 五页跨空洞:第四页零填,双 range
    let (buf, ranges, pr, ps) = read_span(&read, A, 0x5000);
    assert_eq!(buf[..0x3000], w[..0x3000], "空洞前逐位");
    assert!(buf[0x3000..0x4000].iter().all(|&b| b == 0), "保留页零填");
    assert_eq!(buf[0x4000..], w[0x4000..], "空洞后逐位");
    assert_eq!(ranges, vec![(A, 0x3000), (A + 0x4000, 0x1000)],
               "空洞切开 range,地址各自连续");
    assert_eq!((pr, ps), (4, 1));

    // ③ 尾部失败:首页可读(真实内容),次页世界外失败 → 尾巴零填
    let (buf, ranges, pr, ps) = read_span(&read, A + 0x4000, 0x2000);
    assert_eq!(buf[..0x1000], w[0x4000..0x5000], "可读页逐位");
    assert!(buf[0x1000..].iter().all(|&b| b == 0), "失败尾巴零填");
    assert_eq!(ranges, vec![(A + 0x4000, 0x1000)], "range 截在最后可读页");
    assert_eq!((pr, ps), (1, 1));
}
