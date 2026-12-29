# README_AGENT.md — Exuvia（蝉蜕）项目协作文档

> **本文档的读者是 AI（LLM Agent），不是人类。**
> 用途：当你在本仓库进行二次开发、续写、重构或修 bug 时，先读完本文档。
> 它记录了项目的全貌、进度、已拍板的决定、以及**故意反直觉的设计**——后者尤其重要：
> 有些设计看起来像缺陷或可以"顺手优化"，实际上是用数轮讨论（或真机事故）换来的结论。破坏它们 = 破坏项目。
>
> 本文档本身是协议的一部分（与三条协议数据流同级）。**修改本文档需要人类维护者确认**，
> 尤其是第 7、8 节（原则与决策日志）。

---

## 0. 三十秒版

Exuvia 是一个**面向 AI Agent 的 Android 通用脱壳 / 修复流水线**，主攻新一代企业级加固壳。**两条产品线，一个二进制**：

- **产品线 a（脱壳外包循环）**：`exuvia packed.apk` → 剖析包（L1 骨架 + 欠账清单 + 证据切片），智能缺口压缩成工作包外包给 LLM，回流经四层闸门销账。零 token 机械层全在二进制内。
- **产品线 b（修复管线，SKILL §7）**：`exuvia repair packed.apk [dumped.dex]... -o out.apk [--dump <dex>]... [--extra-dex <dex>]... [--from-handoff]` → 单命令把第三方 dump 修成可安装可运行的 APK——壳的手术标记全清（wrapper Application、壳 dex、壳资产、织入字节码、native stub），v2 重签。**这是当前的主用例**：第三方 dump 服务遍地，但没人把 dump 修回可启动的 APK。三条 dex 通道不可互换：位置参数分诊后重打包为 classes.dex；`--dump` 只作还原来源、永不进成品；`--extra-dex` 原样直挂为 classes2..N（脱壳阶段闸门产物专用，不重序列化）。**源头通道 `--from-handoff`**：直接收集闸门产物（`handoff/workspace/*/recovered.dex`）进发货通道——sha256 去重、无显式位置参数时最大者提升为主 dex、其余保序直挂；脱壳到修复一条命令，无需手工搬文件。
- **形态**：Rust 单二进制（Linux musl / Windows exe），**不携带任何 Python 发行物**——系统 python3 是前提假设（IDA 模式）；修复管线的 Python 工具链以 `include_bytes!` 内嵌于二进制（编译时嵌入、运行时提取到临时目录，不改"不发行 Python"纪律——发行物是二进制，工具链是二进制的内嵌资源）；重依赖（dexlib2 jar / apktool.jar）用户侧安置，git 只发源码。
- **本体论**：躯体（单二进制，内含全部自身代码）· 灵魂（SKILL.md 单文件）· 接口（三条协议数据流：handoff / goal / proposal）+ 修复管线（SKILL §7 文档化）· 动态采集器（独立二进制、独立发行，仅经三件套契约耦合——SKILL §9 理念节 + §10 契约节）
- **名字**：Exuvia（蝉蜕）——壳留在原地，代码恢复生命
- **口号**：*"Separate the shell from what lives inside."*

**项目当前状态（2026-12-27，GitHub `a10837c`）：**

- **第一战（脱壳线，360 技术族）**：解密链已全解（变体 RC4 / SM4-CFB / 密钥派生 / 运行时表置换——全链坐标见 §0.5 事实表）；classes.dex 尾容器（1MB 原始 App 代码）的 key 确认为**运行时构造**——静态穷尽（588 RC4 参数组合 + SM4 全模式 + 材料格点全扫 = 0 命中）。这是脱壳线唯一剩余卡点，优先级低：修复线已绕过此需求。
- **修复战役**：**v12 产物真机双双成功**（12 轮交付、11 个根因、2 个产物、2 次真机成功）——两个不同脱壳器的 dump（56.al 紧凑重排 1.85MB / fulldump 内存展开 4.5MB）经同一修复管线产出均正常运行（Oppo/Android 15+/targetSdk 36）。五重验收门（verify_all.py）+ 修复工具链产品化。
- **第二战（dex2c 翻译族）**：**闭环 APK 维护者真机确认（2026-10-21/22）**——无 dump、无参照，从 JNI 语义重建方法体。工具链自动化已收官：dexcontainer.py 尾容器重建、jnitrace.py（`--init` 运行时预热 / `--seed-dex` clinit 静态域播种 / `--arms` 空值守卫双臂枚举）、TLS 字符串离线物化（so_emulator emutls 契约仿真）、trace2smali.py（`--sigs-dex` 空心 stub 签名自动提取）、verify_all V4 多 dex 并集修正。SKILL §8 族 2 入册。
- **产品化**：`exuvia repair` 子命令上线（Rust 壳 + 内嵌 Python——不重写 12 轮真机验证的工具链）；方法体**四来源体系**：`--dump`（第三方 dump，多来源互补，**生产主路径**）/ `--reference`（原包，**内部测试专用**）/ StubSafe **框架契约兜底** / dex2c 源（jnitrace→trace2smali，无 dump 可恢复，SKILL §7）。
- **契约层**：九协议物 fixture 双向锚定、SKILL_VERSION 1.13.2、CI 全绿。**锚点纪律（血泪教训）**：SKILL_VERSION 升版必须**同一 commit** 改 `src/version.rs`——1e5b601 只改文档导致锚点漂移、CI 连红（1fdc8df 修复）。
- **脱壳的动态手段（SKILL §9/§10）**：脱壳 = 静态剖析 + 动态运行时提取两个手段，后者壳家族无关——挂 ART 标准入口而非壳符号。采集器六铁律：root 硬前提 / 不重签名 / 独立二进制仅三件套契约耦合（workorder v3 / manifest v2 / hygiene v2）/ 自包含 + 随机工件 / **无 adb——E2EE 加密 TCP 会话**（守护进程反向拨号主机、设备零监听口、配对共享秘密 + 门闩机钥认证、逐会话新密钥；守护进程由用户手动启停）/ 非 APK 裸 ELF。内核读写作业路径唯一（无降级无备选）；任何支持读写的内核驱动皆可经 profile 对接（ditPro KPM profile 内置默认）。外包循环五角色两手段同构：goal 同物、工单↔工作包、manifest+tar.gz↔proposal、采集验收门↔修复门同四层骨架、台账 covdebt↔debt.json 各自治。
- 产品线 a 契约面：卡点两类（method-native-stub：ACC_NATIVE stub + JNI 符号定位 + 方法体切片；encrypted-payload：坏 DEX 文件 / 声明区域内未申报尾区 / so 内明文 DEX 扫描命中 / assets ELF 零命中负事实四机械来源）+ 解密例程候选机械定位（JNI_OnLoad / init_array 双路径：PT_DYNAMIC 运行时视角优先）。
- 外循环闭合且留痕：`exuvia packed.apk → next --goal → [LLM 解卡点] → unpack merge（四层闸门 + 沙箱双锚 + 销账）→ validate`；merge 拒绝时 attempts.log 记 merge-rejected + 被认领卡点 attempts 递增；recovered DEX 形状产物归档 workspace/<debt_id>/recovered.dex；洋葱二次分析 `analyze --dex` 回注解卡产物 → 下一层欠账地图。
- CLI 契约表全兑现：--version / --profile / --goal / --json / --resume、next、schema --dump、unpack validate / merge、analyze --dex、hunt（含变体 RC4 参数）、repair。
- 实战修正（真实样本驱动，全部机械规则、零厂商特判）：DEX 解析器按规范对齐（method_id 8B / type_list u16）；assets ELF 纳入清点与符号查表；so 内明文 DEX 机械扫描；PT_DYNAMIC 运行时视角双路径 + ELF64 全架构符号。
- ci/verify（cargo workspace member，不进发行物）：register 语料登记 + check 原包对账——比对逻辑公开、样本私有。
- 终点定义已拍板（2026-10 桌面化修订）：桌面三重验收（结构对账 + DEX 全量可解析 + 语义复原判定，§2.1）+ 忠实还原原则；真机只做最终确认，不进验收链。
- 动态采集线 P1（2026-12-24）：exec 真机双轮收口——驱动返回值语义漂移根治 + 扫描调参实证 + 载荷三重身份闭合，见 §0.5.4。
- 动态采集线 P3（2026-12-24）：E2EE 4.2.1 通信轮真机收口——WiFi 反拨全链 + 守护生命周期动词 + vdex 字节漂移定性，见 §0.5.5。
- 主动触发线教义（2026-12-24 维护者裁决）：SKILL 1.14.0 入册——战场边界只攻新一代壳、B 内核写触发为主战场（内核侧主动触发为先行者空白）、A 地基不扩兵、C 克隆出册远期备选、D Zygote 永久否决；第一战场 = 抽取族修复战役样本。
- **🏆 第五战 P5 修复侧闭环毕业（2026-12-27，SKILL 1.16.20–22）**：ajm 无原包方法体供体的端到端修复——交互分级晚 dump 供体法（三轮严格超集）→ ctor 墙合成（六条 ART verify 纪律）→ entry 改写残留语义绕过（gk/l5 判例）→ 修复 APK 装机：协议页滚动→同意 tap→主功能页检测链真实运行→60s 存活零崩溃；维护者收口裁决（斧头可行性毕业，砍树出范围）与工具决策（半斧不工具化）见 §0.5.6。
- **文档分工定稿（2026-12-27，SKILL 1.16.22）**：SKILL=操作手册（是什么/工具/职责/理念/方法论），AGENT=事实底座（完整理念+战役经验）；判例细节单址 AGENT；README 双语重写（人类文档低密度化+法律声明逻辑链）；§11 战报外迁 CHANGELOG.md（54 条目，SKILL.md 瘦身 95KB）。
- **§10 采集契约转正（2026-12-25 维护者裁决，SKILL 1.16.0）**：DRAFT v0 → v1——三证齐备（passive 双形态真机毕业 + active 机械链真机走通 + 真壳载荷采集成功）；fence 族知识 3 待验标注同批移除（B2 真机坐实）。
- **采集→修复→真机一条龙毕业（2026-12-25 深夜）**：race5 双载荷（自采）+ 原包方法体来源经 `exuvia repair` 全管线重修 tosks，真机装机启动主界面全功能渲染零 crash——修复线 v2 战（10 月）后首次全链自采自修；修复通道纪律行为级实证（成品 dex 走位置参数、方法体来源走 --dump，误喂 v1 直接 ClassNotFoundException）；死进程哨兵入引擎（1.16.1，race-002 教训落档）。
- **🏆 提炼批（2026-12-25，SKILL 1.16.2）**：战利品三件入册——fidelity L0→L6（方法体指纹层 + 全 walk idx-diff 链语义修复，抽取签名 7 连开火 + 池重排弱证据语义）、verify_device.py（第六门真机终验自动化，实弹 PASS）、tools/dexlib/provision.sh（修复线环境供给一条命令）；成熟替代审查先行（jadx diff/diffoscope/androguard 无修复线语义 = 不重造轮子），见 §0.5.6。
- **🏆 爱加密一条龙毕业（2026-12-26）**：流水线第二语料——方法级容器族（APK 明文骨架 + ijiami.ajm 方法体容器 + 运行时 class_defs 炸平反取证=第三方拖不出来的真身）经"静态骨架 + 原包 restore"路线 8750 方法体还原，verify_device 一击 PASS；采集→修复闭环覆盖两族（整类抽取/方法级容器），见 §0.5.6。
- 抽取重建族战役（2026-12-25）：设备竞态受挫 → 桌面判型收口 + **Phase 2 写配方全链桌面闭环** + **B 层基础轮真机收口**（验① Write40V1 钉死 + 无壳 active 工单全链 PASS 1.87s + 收割 dex 逐字节一致；adb 全程无人操作手机）——工单 v5 协议（recipe 动作序列）+ phys_write 接线 + 引擎 recipe 执行器 + fence 族知识第三条；模拟环境全链自走通（recipe_exec）；B2 型判型定型（LSPlant 惰性回填层），见 §0.5.6。

## 0.5 战役档案（终态事实底座——接手 Agent 从这里继续）

> **🏁 里程碑：v12 修复产物真机双双成功（2026-10-21）**——两个不同脱壳器的 dump 经同一修复管线产出的 APK 均安装→启动→正常运行→无 crash（Oppo/Android 15+，targetSdk 36），跨脱壳器通用性验证通过。第二战 dex2c 闭环 APK 同月真机确认。

> **🏁 里程碑：第五战 P5 修复侧闭环毕业（2026-12-27，SKILL 1.16.20/21）**——ajm（爱加密方法级容器族）**无原包方法体供体**的端到端修复：交互分级晚 dump 供体法（三轮严格超集）→ ctor 墙合成（六条 ART verify 纪律）→ entry 改写残留语义绕过（gk/l5 判例）→ 修复 APK 装机：协议页滚动→同意 tap→**主功能页检测链真实运行**→60s 重度交互存活零崩溃。开源 repo 仅作语义文档辅助（零方法体取自原包）——P5"无原包路径"修复侧首次端到端实证。

### 0.5.1 修复战役：12 轮真机反馈的根因 → 不变量（每一行都是一次交付事故的闭环）

| # | 根因 | 结晶（工具已吸收；方法论留档） |
|---|---|---|
| 1 | 交付管道二进制污染（文本化机制把 ≥0x80 字节替换为 U+FFFD；非管线缺陷） | **二进制交付物一律 tar.gz + SHA256SUMS**；签名层无辜时先怀疑传输 |
| 2 | R+ 安装门：resources.arsc 必须 STORED 且 4 字节对齐，Python zipfile 从不保证 | 写出循环内嵌 zipalign（extra 替换为纯 padding）+ arsc 强制 STORED |
| 3 | 签名器三 bug（算法 ID 错标 0x0101/0x0103、顶层摘要缺 0x5a 前缀、section 切分违规） | **签名/摘要类代码的验收判官必须是第三方独立实现**（同源互证三 bug 全存活过） |
| 4 | P8：重排 writer 把 type_list 拆两段写两条 map 条目 | ART 要求每类型恰好一条 map 条目；doctor P8 物理相邻验证 + 结构宽度 walk 合并 |
| 5 | P9：截短文件后 data_size 未同步 | **终态不变量**：任何改变文件长度的修复后统一 `data_size := file_size - data_off` |
| 6 | P10：壳把 annotation 区改写为工作态数据，dump 冻结 | **encoded_value 存在于 static_values + annotations 两处，修一处不等于修完**；外科式解除引用（off:=0 规范合法） |
| 7 | P11：ART 第三条扫描路径（map 声明区逐条 walk） | map 条目**删除式**修复（缺失合法、清零非法）——**对刚性判官，绕过要选最接近其原生容忍的形态** |
| 8 | 壳织入字节码（12 桥 + 2 探针）致 NoClassDefFoundError | deweave 字节级原位恢复；**否决合成 StubApp 桥接类**——还原包不得引入原包没有的类 |
| 9 | 内存态 dump 的 map 布局修补不可收敛（单点修复总撞下一层检查） | **布局错误必须整体重建**——dexlib2 DexPool 标准布局重序列化 |
| 10 | P11 初版用"count 清零"（ART 不认空壳条目） | 同 #7：改条目删除式 |
| 11 | 壳 native-stub 入口钩子：onCreate access_flags 加 native 位 + code_off 清零 | 方法级惰性解密不回填（32 个 fulldump dex 零命中实证）；Restore 语义级 merge → 方法体来源体系 |

**五重验收门**（trackb/verify_all.py，ALL GREEN 才 ship）：V1 zip 层（完整/对齐/arsc STORED）→ V2 病理层（doctor P0–P11 全 audit CLEAN）→ V3 严格层（dexlib2 完整反编译）→ V4 内容层（织入残留=0 + 组件自包含，多 dex 并集）→ V5 签名层（apksigtool 全验签）。**修复一次、本地全量验收、真机只做最终确认**——逐轮真机打地鼠不可规模化。

### 0.5.2 产品化拍板（修复战役收官 → `exuvia repair`）

- **形态**：Rust 壳 + `include_bytes!` 嵌入 Python 工具链（编译时嵌入/运行时提取 `<temp>/exuvia-repair/<hash>/`，幂等）——**不重写 12 轮真机验证的工具链**（重写引入新 bug 的风险 > 语言统一的收益）。
- **方法体来源体系**：`--dump` 多来源互补 = 生产主路径；`--reference` 原包 = 内部测试专用；无来源时 StubSafe 契约兜底（native + 生命周期名 = 壳抽取铁证 → 合成 `invoke-super` 契约等价体并清 native 位；**抽取+nop 填充族**（爱加密形态）的孪生铁证 = 框架载体类上的生命周期 nop 墙——指令仅 nop/零值 const/return 且 ≥1 nop——同样合成契约体；其余 native 保留 = lib/*.so 支撑的合法 JNI，**必要且无副作用的残留直接复用，不为等义而等义**；非生命周期墙同为保留——已是可验证空操作，唯来源真体能真填）；dex2c 族走第四来源（JNI trace → smali 合成，SKILL §7/§8 族 2）。
- **已知语义边界（如实）**：契约体保证"可安装、可启动、不崩"，但不含业务逻辑——onCreate 被抽取且无任何来源携带其方法体时产物白屏（信息论边界：该信息不在任何可得载体中）；恢复依赖来源。

### 0.5.3 脱壳线终态（360 技术族；容器 key = 唯一剩余卡点，低优先级）

- **壳形态（双 blob 架构）**：so 内嵌 blob（VA 0x30138, 836KB）= stage-2 interpreter 引擎（**已解密**：静态 key 变体 RC4 → inflate → 1.9MB 载荷）；classes.dex 尾容器（[0x4000:]，1MB）= 原始 App 代码（**未解密**：key 运行时构造）。
- **Stage-2 布局**：stage2_elf.so = payload[0x27d01:]（1.75MB 剥离 magic 的 ELF64）；payload 头部 163KB = XOR 0xCC 方法/符号映射表（24B/条）；代码区 [0x31000,0x1ab320) ≈ 1.5MB 全明文（GOT 由 Stage-1 微型 linker 运行时填充）；真加密区 [0x9470,0x31000) = 162KB（熵 7.999）；interpreter_wrap_* 六签名 JNI 桥。
- **容器解密链已定位**：SM4-ECB（Stage-2 VA：wrapper 0xd69b8 / init 0xd6d60 / crypt 0xd6e34 / block 0xd6e8c / key_exp 0xd6c1c）+ ZSTD 导入实锤（容器格式大概率 [u32 len][ZSTD(DEX)]）；容器双段结构（[0:8] XOR C6 头；段1 952,740B + 段2 51,280B，段2 @32 引用段1 头部 4B——密钥/校验/索引候选）。
- **容器 key = 纯运行时构造（终局负空间）**：静态穷尽全维度 0 命中——SM4-ECB/CFB × {MD5(cert)/MD5(pkg)/组合/hex}、RC4 变体全参数、rc4mat 4 材料源、壳工作区/RK/轮密钥/尾部全扫。**key 不存在于 dump/静态容器/壳工作区的任何位置。** 触发矩阵负空间：解密发生在 attachBaseContext（需先 RegisterNatives），不在 JNI_OnLoad/Workers 阶段——获取 key = 完整模拟 attachBaseContext 生命周期（工程量大）或真机运行时捕获。
- **模拟环境已固化**（so_emulator，unicorn 2.1.4）：`--chain '0x2c5b88;x0=VM,0x2c55fc,0x2c55ac' --java --utf8-file <pkgname> --sig-file <cert> --fs <apk> --load so_reloc_image:0x70000000 --poke 0x2e40d0:<base> --poke 0x2e4008:0x1234` → JNI_OnLoad 0x10004 ✓ + workers 生成 ✓ + init_array ✓ + SM4-CFB 运行时表自然解密 ✓（IV=MD5(pkg) 逐字节实证）。
- **战略决策（已拍板）**：修复线已闭环——容器解密是"追求字节级完美"的增强功能。优先级：产品化（已完成）> 更多壳样本 > 容器解密。

**语料**：`/workspace/corpus/`——`ssd-free-r1.orig.apk`（原包，v2 签名）、`ssd-free-r1.packed.apk`（加固包）、`extracted/`（壳 APK 解包：classes.dex + assets/libjiagu*.so 四架构）、`handoff/`（attempts.log——**先读它**；r 轮摘要以 git 提交信息与本文档为准）。

**全链技术事实表**（全部已验证；地址均为 libjiagu_a64.so VA）：

| 层 | 坐标 | 语义 | 状态 |
|---|---|---|---|
| Java 壳层 | com.tianyu.util.a.a(String) | per-char XOR-0x10 字符串解密 | 已解 |
| JNI 入口 | attachBaseContext→interface5/99/21 | RegisterNatives 动态注册 | 已测绘 |
| 签名验证 | 0x2c8f34（s2=MD5(证书) @0x2c8fec 输入 674B；s1=MD5(包名) @0x2c9000） | 运行时哈希 vs 内嵌期望 = 加固时原包签名 | **黑盒贯通**（喂真证书+包名） |
| MD5 | 0x2c5cfc | 标准 MD5 | hashlib 逐字节验证 |
| 变体 RC4（DynCryptor） | 0x7984（PRGA 0x6b7c，KSA 0x6a54） | i/j 种子 3/5、i+=2、j+=S[i]+1；静态 10B key `76565734239123535674`（so 偏移 0x1cc44+0x7456 锚） | **全解**（KSA 与 unicorn 快照逐字节双验证） |
| 第二 cryptor | __arm_c_1 @0x6f90 | 同款变体 PRGA + **动态 key**：[this+0x28] 材料、[this+0x30] 长度 | 消费侧全测绘 |
| key 材料格式 | 0x7184 预处理 | 14B 头：[6..7] keylen、[8..9] 旗标、[0xe] 移位；KSA key = 载荷+0x28 | 已解码 |
| **第二引擎** | 0x2c7298 = **国密 SM4 CFB（IV=s1=MD5(包名)，key 材料=s2=MD5(证书)）** | S-box @0x2caf00（与 GB/T 32907 标准表逐字节一致）；RK 由 0x2c677c 展开（s2 XOR 模板 @0x2e4010）；**标准 CFB 语义（反馈=输入块）**：块1=E(s1)、块n=E(前输入块) | **完全破解**（python 80B 全对） |
| IV 来源 | s1 = MD5(包名)，经 arg x1 从调用者栈 [sp+0x70] 拷入引擎 | `--watch-write` 取证写入者 0x2c6138-0x2c61a4（MD5 存储循环） | 钉死 |
| RK 固化 | s2 材料 → `--fn 0x2c677c --dump-mem` | 黑盒产物 128B（LE u32[32]），sm4recon 消耗时 `struct.unpack('<32I')` | 可直接复用 |
| 结构表落点 | [0x2e40d0] | interpreter 结构表指针；SM4 输出 memcpy 于此（0x2c584c）；后置 0x2c78fc = base64 解码；**运行时表 = 置换指针表**（[t+0x18]=值池偏移/[t+0x20]=count/表+0x24=索引字节/`pool[i]=pool[idx[i]]` 原地置换）；静态 0x2e8d00 区 = 模板（≠ 运行时表） | **已解**（影子副本装载 → 引擎自然解密） |
| 分发器 | 0x2c566c | [t+0x50]=count、[t+0x54+i*8]=偏移+基址重定位 | 已测绘 |
| interface 初始化 | __arm_a_1 @0xa94c | 0x9008→0x9140→0x9284→0x9bdc→0x9f84→0x9470 序列 | **已解**（dlopen 桥后装载链自然全通） |
| dlopen 遍历 | 0x567c（0x9008 内） | 微型 linker 自实现 dlopen 遍历 stage-2 的 6 个 DT_NEEDED 库；模拟器 dlopen stub 返 0 曾致 fallback 假象 | **已解**（dlopen/dlsym/dlclose 桥入产品） |
| **容器解密链**（stage-2 VA） | wrapper 0xd69b8 / init 0xd6d60 / crypt 0xd6e34 / block 0xd6e8c / key_exp 0xd6c1c | **SM4-ECB** 16 字节块循环 + ZSTD 解压导入；触发点在 attachBaseContext（需 RegisterNatives 先行） | 链路全测绘；**key = 运行时构造**（静态穷尽 0 命中） |

**分析路径命令手册**（黑盒入口全部现成；完整生命周期会话模式见 §0.5.3 模拟环境）：

```bash
# 1. 提取签名材料（sigx 与手工提取逐字节一致）
trackb/sigx.py ssd-free-r1.orig.apk --out sigs/          # cert_1.der
printf 'detect.screenshot\0' > pkgname.txt               # packageName

# 2. JNI_OnLoad 黑盒全链（签名验证贯通 → 返回 0x10004）
trackb/so_emulator.py extracted/assets/libjiagu_a64.so --fn 0x2c5b88 --java \
  --arg x0=0x620000030000 --sig-file sigs/cert_1.der --utf8-file pkgname.txt

# 3. SM4 离线解密（RK 先经黑盒固化；IV=s1=MD5(包名)，--iv 参数化）
trackb/so_emulator.py ... --fn 0x2c677c --arg x0=<out> --arg x1=<MD5(cert) 区> --dump-mem ...
trackb/sm4recon.py dec <密文> --rk rk.bin --iv <s1 hex>          # CFB 解密（反馈=输入块）
trackb/sm4recon.py scan <容器> --rk rk.bin --iv <s1 hex> --form all   # 块 1 常量 = E(s1) 全偏移扫描

# 4. 变体 RC4 参数空间搜索（第一战形态一行命令）
exuvia hunt --carrier <切片> --rc4 76565734239123535674 --rc4-stride 2 --rc4-seed 3:5 --rc4-jbias 1

# 5. 内存写/调用现场取证
--watch-write 2e40a0:100     # 写入者 PC+值
--watch 2c5830               # x0-x7 调用现场
```

### 0.5.4 动态采集线 P1：exec 真机双轮收口（2026-12-24，OPPO PGX110 / Android 15 / KernelSU(SukiSu Nova) + ditPro KPM 1.4.2）

样本 = 自研开源应用（detect.screenshot）加固对（私有持有，零第三方样本纪律不变）。桌面机械剖析定性：**非抽取族**——壳桩 dex（4 类）+ 明文原 dex（2284 类 = 原 2278 + 壳增 6）+ 646KB 加密配置容器 + 四架构 libexec.so；family.id = `unknown`，证据全机械事实。

**Round 1（17.4s，工单 perms=r--p 全图）**：机械链真机首通（闸门→握手→锚核对→拉起→直扫→判稳→carve→去重→打包→逐件对账），43 载荷 = 系统/boot dex 逐字节准确（意外的 carve 正确性语料）。三个真机事实落地：

- **驱动返回值语义跨构建漂移**：SukiSu Nova KPM 加载下成功读 ret=0（11 月三轮实证为 ret=1）——channel.rs 按 §9 教义根治：返回值只作 syscall 级失败信号（负值），成功与否的终审永远是字节比对（握手金丝雀 / carve 头校验 / sha256 去重）。probe drv 同批实测 bytes_match=1 为证。
- **base.apk 映射 = r--s**（MAP_SHARED），非 r--p；APK dex 条目不整段入图。
- **应用运行时 dex 在 `oat/arm64/base.vdex`**：rw-p 图 2.06MB（= 壳 dex 14512B + 应用 dex 2107652B + vdex 开销），正是 ART 安装期 dexopt 的产物。

**Round 2（2.4s，工单 perms=rw-p + max_size 4MB 尺寸窗）**：目标双载荷命中（vdex 图内 0x72f2f07044 / 0x72f2f0a8f4）：

- 壳 dex 14512B：与 APK 条目 sha256 逐位一致（f1825eb8…）。
- 应用 dex 2107652B：string_ids/type_ids 计数与桌面一致（9515/3066）；非字符串区逐位一致；字符串数据区 38.3% 清零 = **Android 15 vdex 字符串去重共享**（string data 外置进 vdex 共享段）。dex_identify 如实报空串（诚实负事实，非缺陷）。对本族无碍（原 dex 明文在 APK 静态可得）；对真动态战场无影响（InMemoryDexFile 不走 dexopt/vdex 路径）。
- 156B 假载荷（anon:libc_malloc 图内，自洽 156B dex 头）：真机在场的诚实负事实，如实入册。

**扫描调参方法论（AGENT 生成工单的操作课，暂未入 SKILL——§9 现行"载荷可落 r--p 匿名图"的表述不完整，载荷还可落文件承载图 r--s / rw-p vdex；方法论级变更留维护者裁决）**：首轮 maps.txt 取证 → 按图调 perms 与尺寸窗 → 二轮命中，两轮收敛正是"采集器零内置扫描策略、工单参数由 AGENT 按族给出"设计的预期工作形态。

**runtime-log 证据流水修复**：初版 runtime-log 工件只含定位事件（318B，真机暴露）；直扫/判稳/身份/归属事件现统一经 log_ev 入工件（2941B）；engine_done 在 tar 打包后触发，如实留在裸 ev 不入工件。

测试门禁：eclosion Linux（WSL Alpine）全套件绿（exec 两案 + fixture 锚定 + sim 全链）；Windows workspace 89 用例绿（本批变更全在 cfg(unix) 门内）；真机双轮 manifest errors 字段皆空。证据与工单存档：`workspace/exuvia-device-rounds/`（round1/round2/facts-handoff/wo-passive-001/wo-passive-002）。

### 0.5.5 动态采集线 P3：E2EE 通信轮真机收口（2026-12-24，手机热点真局域网，载体 4.2.1）

**会话全链（35.9s，23 事件）**：守护经热点 WiFi 反拨主机 10.169.95.52:43190 → 接线 → 工单派发（锚 3b9413b7…）→ ack accepted → 事件流（锚定/pid/直扫/判稳/身份/归属）→ done + manifest → tar.gz 文件族 45507B 收讫 → 逐件 sha256 验货通过 → 5 工件落 `exuvia-device-rounds/collect-001/`（tar.gz 原包 + 逐件解开 + manifest.json + events.jsonl）。传输与控制面全程 E2EE 加密会话；adb 仅开发期拉起守护用（产品形态 = Termux+su 手动启动，铁律 5 的"无 adb"约束传输面，如实标注）。校园网 VLAN/AP 隔离先期排除了公共 WiFi 路径（nc 超时实测），真局域网路径一次通。

**vdex 字节漂移定性（新设备事实，方法论级）**：本轮壳 dex sha（e31971af…）≠ 昨日 round2（f1825eb8…，当时与 APK 条目逐位一致）。字节对直方图定性：全部差异为（原字节→0）清零对，无 opcode 改写对——**跨 dex 轮的字符串去重外置扩散了**（昨日仅应用 dex 清零 38.3%，本轮连壳 dex 也清零 38.9%，应用 dex 42.4%）。结论：vdex 内 dex 副本字节形态跨 dexopt 周期不稳定，"与 APK 条目逐位一致"不是稳定不变量；稳定不变量 = 头自洽（magic/file_size）+ 计数表一致（string_ids/type_ids）+ **会话内 stable_rounds 逐轮 sha256 一致**——poll.stable_rounds 的设计意义被设备事实反向坐实。字节级忠实副本的来源是 base.apk 本体（r--s 图承载），vdex 副本是 dexopt 的派生品。对真动态战场无影响（InMemoryDexFile 不走 dexopt/vdex 路径）。

**守护生命周期动词真机裁决**：status/stop 在真机全部正确（status 报 alive:true + 状态回读；stop SIGTERM 优雅退出 + 状态目录零残留）；缺 ECLOSION_SECRET 时响亮拒绝且不留状态目录（真机实证）。一处环境插曲定性：首场会话结束后守护死于非优雅路径（状态目录残留、状态文件 mtime 与会话切换时点吻合）——根因是开发侧 adb shell 宿主被端时 SIGHUP 波及子进程，非守护缺陷；`nohup setsid` 脱离会话形态复测：守护存活（PPID=1）、生命周期动词全绿。开发期正确拉起形态入档：`ECLOSION_SECRET=… nohup setsid … &`（生产形态不受影响）。

**里程碑状态（2026-12-25 更新）**：P1（exec 直采）+ P2（载体 4.2.1）+ P3（通信轮）+ P4（主动回路 B 层）全部收口——passive 双形态真机毕业（§0.5.4/0.5.5）；active 机械链真机走通 + 真壳载荷采集成功（§0.5.6 Battle-4：在线检查线程破案 + race 双载荷，大 dex 与 12 月壳自交答案逐位一致）；**采集→修复→真机一条龙毕业**（race5 双载荷自采自修，真机装机启动主界面全功能渲染零 crash——流水线两线首次在单一语料上闭环）。**SKILL §10 契约 DRAFT v0 → v1 转正（维护者 2026-12-25 裁决，SKILL 1.16.0）**。真壳 active 写配方试刃 = 按外包循环按需生成（不阻塞，无真机窗口压力）。

### 0.5.6 抽取重建族战役档案：设备竞态受挫 → 桌面判型收口（2026-12-25，样本 = 第二战修复线毕业同一加固对）

**战略背景**：tosks 加固对（私有语料）在静态时代经"第三方 dump + 修复管线"已毕业（§0.5.1 v12 双真机 + §0 里程碑），外循环 7 笔欠账列而未销（handoff 产物存 `workspace/exuvia-device-rounds/tosks-facts/handoff-tosks/`，attempts.log 空 = 无人认领）。12 月设备窗口重开该样本作 P4 触发线第一战场（§8 裁决钦定"抽取族修复战役样本"），三轮竞态采集受挫后转桌面。

**设备竞态受挫事实（12 月，OPPO PGX110）**：壳严格启动来源检测——am/shell/root 拉起后数秒内静默退出（stay=0、无崩溃日志）；进程 init 中途改 argv0（cmdline 匹配扑空，引擎已加 uid 兜底修正，441f81d）；反复折腾后疑毒标记落盘（用户亲手点图标亦退出；重装+清数据复位假说留待设备窗口验证）。app 在无 root 进程活动时经真实点按可正常存活。

**桌面判型（2026-12-25，零设备，so_emulator）**——`libtosks_a64.so`（1.37MB）生命周期全通：

- **装载-生命周期链**：init_array 11 条 → JNI_OnLoad（0x97c6c，返回 1.6）→ 注册唯一原生入口 `native_attach(Lcom/tosks/jiagu/StubApp;)V` @0x8a6a8 → 会话模式连跑全通，logcat 桥捕获壳自述：`SDK_INT = %d` + `init done! quick_on_stack_replace = %p, quick_on_stack_back = %p`（tag=NDK_JIAGU）。
- **重建引擎**：so 静态链接 **LSPlant v2**（Hook/UnHook/IsHooked/MakeClassInheritable + shadowhook）+ **startop::dex 全套 DexBuilder**（MakeClass/CreateField/CreateMethod/AddInstruction/CreateImage——Google dexbuilder）+ **slicer/dex::Writer/ir** 三件——运行时**合成** dex 非"还原明文 dex"。重建产物经 `art::DexFile::OpenMemory`（三签名枚举，dlsym）→ InMemoryDexFile → `DexFile_setTrusted`（MakeDexFileTrusted）。
- **解密器全坐标（紧凑流 → 明文）**：`0x961b0(buf, len, &outlen)` 主函数；双 16 字节密钥经全局指针表 0x16e7b0/0x16e7b8 装载（q 寄存器）——指针表由 **RELATIVE 重定位装载期物化**（`.rela.dyn[1680/1681]`，addend 直指 .rodata 明文 ASCII 钥：`"bajk3b4j3bvuloa3h"` / `"mers46ha35ga23hn"` 案例实证——12 月"运行时构造"系 .bss 视角误判，修正为**密钥静态在案**）；0x96020 解密主体（16B 块循环，密文反馈式：keystream = 0x959e0 由当前密文块+双钥轮换现场派生，**原位解密**）；末字节 padding 校验（528→512，pad 16B）；失败走 `[-]decrypt failed`。密文输入来自壳 dex 未申报区头 0x210 字节（其余为明文直拷）。
- **trampoline 现场合成**：init done 前用 movk 序列现场拼 8 字节 `ldp x29,x30,[sp],#0x10`+`ret` 写入两个跳板 buffer——quick_on_stack_replace/back 两跳板 = **惰性回填层**（LSPlant 挂方法入口，首调时经跳板走解密回填）。
- **壳的 ART 写函数清单（dlsym 目标 = B 层写配方的镜像坐标）**：ArtMethod::RegisterNative/UnregisterNative（多签名）、ClassLinker::SetEntryPointsToInterpreter/FixupStaticTrampolines/RegisterNative、instrumentation::UpdateMethodsCodeToInterpreterEntryPoint/InitializeMethodsCode、mirror::Class::SetStatus（4 签名）、jit::JitCodeCache::MoveObsoleteMethod/DoCollection、ScopedSuspendAll C2/D2、Runtime::instance_/SetJavaDebuggable、jni::JniIdManager::EncodeGenericId + 三入口点符号（art_quick_generic_jni_trampoline 等）——覆盖 ART 4.x~14 命名空间三版本跨度。
- **环境侦察面**：SDK_INT/preview_sdk 属性、**SELinux 上下文自检（`tcontext=u:r:init:s0` 常量在 so）**、dlopen("exynos9810") 设备探测（真机上亦失败，无害）、Java 反射 fallback 链（ArtMethod/accessFlags/AccessibleObject——dlsym 失败时的备用布局获取路径）。

**B 层判型结论（P4 教义 B1/B2/B3 分类，本族定型）**：**B2 重加密型为主 + LSPlant 惰性回填层**——密文静态恒在（未申报区），密钥运行时构造（.bss 指针表），每轮启动解密确定性 → 采集窗内多轮 sha256 一致性预期成立（stable_rounds 设计适配）；回填决策点 = ArtMethod.entry_point 写位（壳 RegisterNative/LSPlant hook 现场与内核写同构）。**无 B1 全局开关位**（不存在"已解密"标志可翻）；B3 现场派生不成立（密钥非运行时随机派生）。写配方目标候选：翻壳 .bss ART 句柄槽中 ArtMethod 指针 + entry_point → 令全量方法走"已调用"回填路径——Phase 2 工程输入。

**诚实边界**：native_attach（attachBaseContext 阶段）已全通；**紧凑流消费链第一段桌面走通（2026-12-25 后续轮）**——消费器 `0x8d9f0(JNIEnv*, x1, jbyteArray)` 定位（GetByteArrayElements/GetArrayLength 双 vtable 槽实证）：数组布局 = `[桩 dex][未申报区: 0x210 加密头 | 明文流 | 0x14 尾][4B BE32=桩长]`；解密 0x210 头（双 ASCII 钥原位解密，outlen 512）→ 输出 = 解密头 + 明文流原样 memcpy → **记录流现形**：`[len][分片]` 序列 = 原 dex 重排材料（"android.app.Application" 目标类名 + 35B dex 头片段 + map 段 + 索引段 + 数据段……）——解密器 0x961b0 经 so_emulator --load/--arg 黑盒直调全跑通（真实密文→明文落盘实证）。**消费链陪跑桌面收口（同日终轮）**：拦截回调现场定位 @0x8d154（前置初始化 0x95310 → 检查链 → 0x8d948 取 jbyteArray → consumer → 后处理 0x97a24/0x98328）；陪跑至 0x9665c 崩于 `[x19+0xf8]` 虚调用，x19 来自全局槽 **0x16f050 = ART/Java 运行时对象槽**（四重排除：无静态写入者/无重定位条目/init_array 不填/前置初始化 0x95310 不填——真机生命周期填充物）——**桌面假世界对"需真运行时对象"的链有结构极限**，伪造该槽 = tosks 特制假对象（精确解病症，维护者 2026-12-25 警告的 A/B 问题）；轨道 C 第二级以此为诚实边界：陪跑覆盖"壳自有逻辑"，止于"ART 运行时消费点"。配方目标位（ArtMethod entry_point 写位）桌面实证不可达，留待真机窗口（B2 判型不依赖它）。

**引擎修正同批入册**：so_emulator 三修 7cd3360（R_ABS64 数据重定位 S+A——libc++ 静态链接壳 vtable 拼接零处理根治，1826 条实证；logcat 桥——壳自述成仿真证据；--dump-mem 盘符切分）+ memio uid 兜底 441f81d（probe_pid 三用例入 tests/，WSL Alpine cargo test 全套件绿，selftest ALL GREEN）。

**Phase 2 写配方全链（2026-12-25 桌面闭环，B 层触发线从教义到可执行）**：

- **工单 v5 协议批 f88c479**（SKILL 1.15.0 同 commit）：`extraction.recipe` 动作序列进协议（active 必填/passive 恒 null；每动作六字段全必填零默认——name/locate[module+offset+指针链，不收裸 VA]/write.hex/expect 写前核对谓词/interval_ms/window_s）；mode 语义重写 active=B 层内核写触发（FART 进程内调用语义废除）；seed_plan 删除；B3 = 外循环欠账零协议表达；羽化闸门 v5 语义门（passive 带 recipe 拒/active 缺 recipe 拒/未要求 phys_write 拒）。
- **phys_write 接线批 7902b9c**：Channel trait 增 write（写后回读对账 = 引擎行为常量）；profile write op 升 OpWrite+Write40V1（与读同构假设，真机轮钉死）；引擎 recipe 执行器（locate 指针链解引用→expect 重试→写→回读对账→recipe_write 事件）；recipe_exec 三用例（全链正例 + 闸门双负例）WSL 全绿——**模拟环境全链自走通**。
- **fence 族知识批 4b8f0fe**（SKILL 1.15.1 同 commit）：§8 第三条族知识"抽取重建族·B2 写配方推导"入册——形态级方法论（形态双证/B2 判型语义/桌面推导三步/recipe 字段映射/自校验覆盖区生成侧拒绝），诚实标注真机验证未发生。
- **B 层基础轮真机收口（2026-12-25 下午，adb 全程无人操作手机）**：
  - **验① Write40V1 钉死**：`probe drv` 新步骤 `drv_self_write` 真机 PASS——写 8B 新值→驱动读回比对→驱动写还原→再读回比对，`bytes_match=1`+`restored=1`（返回值 ret=0 如实记录不作判据）；读金丝雀双 flags 依旧全对。
  - **无壳基础判断（wo-b-basic-001，active 模式）全链 PASS，1.87s**：目标 = 无壳原包（base.apk 与工单锚逐位一致）→ am start 拉起（无壳无启动检测，am 路径畅通）→ **recipe 双动作真机执行**：libc.so EI_PAD（基址+8 规范填充位）写标记 `EXUVIA01`→回读对账→写零还原→再对账（maps 交叉验证：libc 首图 0x745c28d000 + 写址 0x745c28d008 精确命中；app 全程健康存活 = 零伤害实证）→ 收割直扫（vdex rw-p 图 0x72f2e25040，1853556B dex039）→ 判稳 2 轮 → 身份识别（android.view/java.lang 前缀 + 9450 string_ids）→ tar.gz/manifest 齐套 errors=[]。
  - **收割 dex 与原包 classes.dex 逐字节一致**（sha256 bc2ee3bf… 双同）——本样本本轮 vdex 副本零漂移（P1 期 packed 样本的字符串去重零化未再现，跨 dexopt 状态不稳定已知，§0.5.5）。
  - **踩坑入档**：首轮 scan 误选 r--s（47 轮零命中）——wo-passive-002 evidence 里早有设备事实"base.apk maps are r--s and **carry no dex**"，选参前未查旧账；教训：工单 scan 参数必先对照同设备已记录 evidence，不凭直觉。
  - **裁决点（维护者）**：主动回路**机械链**（协议 v5→闸门→定位→expect→phys_write→回读→收割→manifest）已在真机走通（良性靶+良性配方）；SKILL §10 转正条件"passive+active 双回路真机验证"是否以机械链达标即可转正、还是要求真壳样本 active 命中，待裁决。剩余真机项 = 手册②（tosks 重装+真实点按，需人手）与③（tosks 配方实机）。
  - 设备现场：原包已装（tosks 版已卸——手册②本就要求重装）；新二进制（含 drv_self_write，sha 9bf8c162…）在设备；产物档 `exuvia-device-rounds/basic-b/`（runtime-log/events/maps/tar.gz/manifest + 桌面对账脚本）；剩余作业手册 = `exuvia-device-rounds/B层触发线设备窗口操作手册.md`（验①与基础线已完成打勾）。
  - **tosks race 重试（同日下午，race-002 工单 = v5 升级版，全部 adb 无人操作）**：① **uid 兜底真机验证 PASS**——12 月三轮 race 的实际死因实证为 cmdline 匹配扑空后引擎从未找到 pid（旧 events 流水 target_launch 后零事件）；新二进制 target_pid 命中，修复生效；② **am start 秒死复现**（拉起后 6 秒内进程死亡并被回收）；race2 的"900 轮扫描"系**僵尸进程空 maps 误读**（read_maps 对已死未收尸 pid 返回空表不报错——引擎层事实，诚实入档；改进候选：maps 为空连续 N 轮报 target-died，留待需要时）；③ **payload 死于物化前**（桌面逆向已证 ZygoteDetector 在消费链中途，击杀先于重建完成）——am start 竞速结构性必输，非时序问题；④ input tap 与 scrcpy 点击（同为合成输入）同样闪退（用户实证 scrcpy）——检测面对 am/合成输入/进程注入三类启动全部免疫，**唯一存活路径仍是手指触控**（12 月实证）；维护者判断当前设备环境异常（scrcpy 也闪退），真机调好后再交测试——手指通道验证 + payload 采集留待用户窗口；⑤ tosks 已重装（毒标记假说随卸载复位——但三类合成启动全死说明复位与否不影响这些通道，手指通道是否受影响待用户验证）。
  - **🎯 Battle-4 毕业（同日夜晚，联网窗口一击全通）**：**"毒标记"假说彻底推翻，真凶 = 在线检查线程**——崩溃现场 logcat 破案（壳自述 tag NDK_JIAGU/ZygoteDetector 全程可读）：检查线程 @0x8538c 每 2 秒 socket+connect(114.114.114.114:53) 探公网 DNS，失败即 abort（SIGABRT，tombstone #01 = libtosks.so+0x853d8 与桌面反汇编逐位闭环）；`[0x16f048]≠0` 分支 = exit(0) 静默退出——**12 月"静默秒死"与今日"硬崩"同源双形态，毒标记从未存在**；换设备/改日期/关开发者全不奏效的谜底 = 设备断网。12 月初"手指存活"（有网）与月末"手指也死"（断网）时间线全对上。签名钥插曲：用户误装 `jiagu_tosks_signed.apk`（5ff0203a，非官方钥 be974b1d）必死于签名校验——两文件不可混用。**联网后 am start 竟然存活**（ZygoteDetector 日志"扩展PID范围触发: 400-1200"在场未杀，推测其判决依赖在线状态）→ **race 工单一击全通（436ms 零错误）**：大载荷 2355188B @0x731ed82000 r--p [anon:dalvik-DEX]（B2 判型设备坐实）——**与 12 月 2.apk 壳自交答案逐字节一致**（sha 40dace84 同，罗塞塔闭环：两条独立采集路径互相验证）；race-003 降 min_size 至 4096 补采**第二载荷 2336B 小 dex = 被抽走的 `Ldetect/screenshot/MainActivity;` 运行时物化体**（onCreate/onResume/dispatchTouchEvent 生命周期全家桶，61 字符串 1 类）——tosks 抽取形态全貌定型：全 app 重建大 dex（2277 类）+ MainActivity 单独迷你 dex 物化。**采集毕业 = 修复线 --dump 直接可吃（dump 来源不可知教义），Battle-4 全战役目标达成**。工单教训入档：PowerShell Set-Content utf8 带 BOM 击碎设备端 JSON 解析（设备侧无 BOM 前提——跨环境交付常识补齐）。产物档：`exuvia-device-rounds/tosks-race4/`（+race5 双载荷）/`crash-capture.log`（破案现场）/`device-libtosks.so`（设备解压版 = assets 版逐位）。
  - **🎯 采集→修复→真机一条龙毕业（同日深夜，全链自采自修自验）**：race5 双载荷喂 `exuvia repair` 重修 tosks——首次全链"自采自修"，与 10 月（第三方脱壳器供料 v12）形成对照。**v1 翻车教训（通道纪律实证）**：迷你 dex 误喂 `--dump`（还原来源、永不进成品）→ 装机 `ClassNotFoundException: MainActivity`——抽取族的"抽取"正是入口 Activity 整类从大 dex 抽走（宇宙对照实证：大 dex 2277 类 = 原包 2278 − MainActivity 恰差一），真身只在物化迷你 dex 里 → **成品 dex 必须走位置参数通道**，方法体来源才走 `--dump`，两条通道不可互换（SKILL §7 契约的行为级实证）。**v2 全链战果**：dexlib 工具链 WSL Alpine 复活（openjdk21 + Maven 五 jar + 仓内 Restore/StubSafe/DonorMerge 编译；`EXUVIA_DEXLIB` 指路）；迷你 dex 开膛实证 7 生命周期方法 = native 桩（code_off=0，tosks 方法级惰性抽取铁证，10 月 #11 同形态）+ `<init>`/dispatchTouchEvent 真体；restore 从原包（语料 `app-release.apk` classes.dex，--dump 生产通道语义 = 任何携带方法体的来源）**merge 7 个真体**（onCreate/onDestroy/onMultiWindowModeChanged/onPictureInPictureModeChanged/onResume/onStop/onWindowFocusChanged，0 合成 0 残留 native），大 dex 354 方法体与源逐位同 identical-skip + 8 合法 JNI 保留 + 297 nop-wall kept；StubSafe 收尾 dexlib2 标准布局；surgery 剥 StubApp + 4 壳资产清零 + classes/classes2 双 dex + v2 签名（1532825B）。**真机毕业**：卸装 v1 → 装 v2 双 Success → am start → **pid 1093 存活零 crash** → 首启用户协议页真实渲染（onCreate 真体跑业务逻辑，合成契约体只会白屏——真体 vs 合成的判决性证据）→ 主界面全功能渲染（潜在风险/权限状态/重新检测/更多 + 检测业务状态卡）。**运行时宇宙与原包宇宙同名实证**（类名全一致，--dump merge 无需映射）。移植性副产：sandbox rlimit 类型坑两连修（u32 红 musl → c_int 红 glibc——RLIMIT_* 常量类型随 libc 目标漂移，终态=常量直传 setrlimit 不经 helper 转手；cfg(unix) 代码必须双 libc 验证：musl=WSL 构建 / glibc=clang 交叉 cargo check，CI 教训 2026-12-26）；修复线原生环境 = Linux（classpath `:` 分隔 + `/workspace/tools/dexlib` 默认路径），主机侧 exuvia musl 静态构建首次全绿。产物档：`exuvia-device-rounds/repair-self-dump/`（v2 APK + 首启/主界面截图 + v1 崩溃对照 log）；配套脚本 `run-repair-v2.sh`/`build-host-exuvia.sh`/`provision-dexlib.sh`。
  - **修复正确性审计（维护者之问"原包无 JNI 是否不够正确"触发，baksmali 全量对账）**：**8 native kept 全量开膛** = `androidx.graphics.path` 库面（ConicConverter 1 + PathIteratorPreApi34Impl 7——Pre-API34 路径迭代 native 实现），与原包逐条同形；实现者 `libandroidx.graphics.path.so` 在 v2 产物四 ABI 原样保留 → StubSafe"合法 JNI 保留"判定正确——原包无**应用自有** JNI 是事实（业务纯 Java），但有**库 JNI**（androidx 生态标准形态：库自带 so），两者不可混淆。**指令层全量对账**（baksmali 双开 + 过滤 .line/.source debug 信息后 diff）：大 dex 2277 类 vs 原包——2276 类逐位同、1 类（ea1）仅静态字段显式 `= false` vs 默认零值（语义等价）、MainActivity 单侧独有（抽取已知）→ **壳的"全 app 重建大 dex" = 原包忠实重打包（仅剥 debug info）**，罗塞塔闭环（采集器正确性）之后新增原包真值对账（重建忠实性）——修复产物语义正确性证据链闭合。审计脚本 `native-audit.sh`（baksmali 权威解析器，手滚 class_data diff 链不可靠——字段/方法 diff 链跨子列表共享 prev，教训入档）。
  - **🎯 爱加密（ajm）一条龙毕业（2026-12-26，流水线第二语料 + 首个方法级容器族实证）**：维护者问"爱加密完成了吗"触发——采集 12 月已毕业（passive 双形态真机，§0.5.4/0.5.5），本日补修复端到端。**判型新发现（三件套）**：① **同 app 跨壳语料实锤**——`jiagu_aijiami_sign.apk` 工单锚（sha 1a2af84a）= detect.screenshot 的爱加密加固版，`app-release.apk` 原包直接可用；② **APK 明文骨架形态**——classes2.dex 2284 类静态完好（2278 = 原包全集 + 6 壳注入；fidelity L5 成员结构零差异），但 L6 bodies identical=344 / **mismatch=9498**（94% 方法体抽空成 nop 墙）+ both_stub=363——真体只存于 `assets/ijiami.ajm`（646KB 加密容器）；③ **运行时 class_defs 炸平反取证**——采集件（运行态 2107652B）与 APK 内件同尺寸不同 sha，验尸：class_defs 数组 2284 条**全部 class_idx=0**（指向空名类）——内存 dump 出来也无法解析类结构，**这就是"第三方脱壳器拖不出来"的真身**（fulldump 捞到的都是炸平版；tosks 时代罗塞塔闭环的姊妹篇：ajm 上采集器的 dump 被壳反取证废掉）。**修复路线（与 tosks 对照）**：tosks = 纯自采（运行态物化 dex 进成品）；ajm = **静态骨架（壳自己的交付物）+ 原包方法体 restore**——运行态 dump 不可用是壳赢的半局，但骨架明文随包是壳输的整局。战果：`exuvia repair jiagu_aijiami_sign.apk <APK classes2.dex> --dump <原包 classes.dex>` → **8750 个 nop-wall body replaced from source**（修复线史上最大规模单次 restore；9498 mismatch - 297 非生命周期墙保留 - 池重排 = 账目闭合）+ 8 native kept（androidx 库面，同 tosks）+ `s.h.e.l.l.S` 外科剥除 + **10 件壳资产清零**（ijiami.ajm 容器/ijm_lib 四 ABI/af.bin/signed.bin/伪装 png 族）+ v2 签名（1583647B）。**真机毕业**：verify_device 第二次实弹一击 **PASS**（install Success / launch Complete / pid 存活 / 协议页真实渲染——"同意并继续(25)"倒计时按钮 = onCreate 真业务逻辑跑通，8750 方法体的判决性证据）。**流水线广度结论**：采集→修复闭环从单语料（tosks 整类抽取族）扩到第二语料（ajm 方法级容器族）——两条路线（自采物化 vs 静态骨架+原包）同一管线出口；诚实边界：ajm 语料的原包可得是内部测试待遇，无原包生产路径 = ijiami.ajm 容器解密（密钥链桌面侦察，外循环欠账候选）。**无原包假设验尸（维护者之问"没有原包怎么办"触发）**：round1 小件群（0x746xxx 段 20 件）开膛 = framework binder 接口桥 dex（IDeviceConfigManager/ImsManagerExt 等系统 API 接口定义，壳 hook 系统服务的注入物），零 app 类零方法体；巨型件（8573 类）baksmali 拒绝解析——**运行态 dex 全家无一携带方法体物化**（与 #11 "32 个 fulldump 零命中"互证）：方法级回填写 ART 运行时结构（ArtMethod entry_point/code_item），不落 dex 文件——dex 扫描通道对方法体结构性失明。产物档：`exuvia-device-rounds/repair-ajm/`（v1 APK + verify 截图）+ `run-ajm-repair.sh`/`ajm_triage.py`/`ajm-autopsy.sh`。
  - **🏆 提炼批（维护者标准"先审成熟替代"裁决，SKILL 1.16.2）**：一条龙战役战利品三件入册。**① fidelity L0→L6 扩层**：方法体指纹层（code_item header+insns 字节 sha256，debug_info_off/try 表排除=文档边界）——identical=强证据 / mismatch=弱证据（**池重排实锤**：重打包器池序漂移，同指令字节引用不同池索引（`6e 10 063f` vs `0647` 实证），字节层 mismatch 而符号层全同——baksmali 解析索引进名字故 diff 为零；big-vs-orig 8547 mismatch 全数池重排）/ dump 侧桩+ref 侧体=**方法级抽取签名**（mini-vs-orig 7 连开火）。**同批修复 fidelity 全部 walk 的 idx-diff 链语义**：真实 039 上跨子列表共享链越界（x0 类 mid 23197≥12794），权威语义 = per-sub-list 独立 prev（独立链 2124 真实类验证零越界；baksmali 接受同字节背书）——L5 members 层同步修复（tosks big-vs-orig same=2277 diff=0 RELIABLE，此前 039 上恒 UNRELIABLE 的老病根治）；合成 035 三变体锚（identical/mismatch/extraction），selftest `_mk_dex_bodies` 两遍法合成器（真实 code_item + native 桩）。**② verify_device.py 入册**：五重门后的第六门——真机终验自动化（install -r 签名冲突响亮报安装器原话永不擅自卸载 / am start -W / settle 窗后存活探针 / 截图留证 / FATAL 块崩溃扫描——W/D 级系统噪音带包名 Exception 字样不是崩溃，OplusScrollToTopManager 实弹教训）；响亮退出码（0/1/2 无 traceback）；**实弹 PASS**（tosks 自修 v2 全流程一击通过）——10 月 12 轮人肉真机确认时代收口。**③ tools/dexlib/provision.sh 入册**：修复线环境供给一条命令（七 jar Maven-Central/阿里云兜底 + 三 Java 编译 + DonorMerge selftest，幂等；十月遗产 `/workspace/tools/dexlib` 隐性环境假设文档化）。成熟替代审查记录：jadx 1.5 diff / diffoscope / androguard diff 各覆盖一角但无修复线语义（宇宙对照 / 池重排弱证据分层 / 抽取签名 / 三通道对账）——不重造轮子判据 = **语义层缺失非内核缺失**（内核复用 dexclean/baksmali，零新解析器）。手滚解析器两次翻车的教训（diff 链语义 + header field_ids 段）全部沉淀为 selftest 合成锚。门禁：selftest ALL GREEN（新两锚绿 + dexlib 三锚环境缺失响亮 SKIP）+ skill_doc 5/5 + lib 12/12。
  - **P5 方向裁决讨论档案（2026-12-26，维护者"注入系统"之问 + LSPosed API 102 调研）**：方法体无原包采集的路线之争——维护者提出"注入系统框架而非目标 app"（现代 LSPosed scope 语义：目标 app 进程内零模块代码，成立）；调研结论（libxposed API 102 文档 + LSPosed 架构资料 + FART/FDex2/DexHunter 脱壳实践族谱）：① libxposed 102 = 纯 Java 方法 hook（拦截器链），模块运行在被 scoped 的进程；② LSPosed 进程模型 = 框架核心（lspd+LSPlant）经 Zygisk 注入 zygote，模块 dex 在 fork 后目标进程特化时按 scope 加载，"android" scope = system_server（GhostShare 实证），zygote 本身不在作用域；③ **物理边界铁律：方法体在 app 进程内存解密，不流经 system_server——系统侧 hook 结构性失明**（历史脱壳实践 FART/FDex2/Frida+FART 全部走 app 进程内路线，无一例系统侧成功先例，非无人想到而是物理不可达）；④ 裁决结论：LSPosed 系统侧注入的合法位置 = **触发编排器**（hook AMS/ATMS 观察生命周期，驱动覆盖增量——不碰目标进程）+ IPC 层取证；方法体采集主路线维持 **P5 ArtMethod 收割器**（内核读 + per-level 偏移表——"注入系统"的终极形态是自有内核驱动，比 zygote 深一层零框架依赖）；⑤ FART 方法论印证：主动调用 + dump CodeItem 可拿到方法体（app 进程内做 = 有检测对抗），P5 = 同一信息的**进程外**抵达（触发覆盖 + 内核读 ArtMethod——无检测面）；⑥ 两个真机未知待钉死：entry_point 指向体形态（dalvik 字节码=可直接还原 / native 机器码=另开战场）、ArtMethod 表定位路径（11 月压缩指针旧坑是否影响此路径）。P5 立项待维护者裁决。
  - **🏆 P5 侦察第一轮全链手动走通（2026-12-26 设备窗口，LSPosed v2.2.1 环境在位未用——零注入零模块，process_vm_readv 外部只读）**：装回 ajm 壳包（jiagu_aijiami_sign.apk 原包，LSPosed 环境下正常运行无对抗触发）→ 自研 memdump 侦察件（10 行 C，process_vm_readv，zig aarch64-musl 静态编译）→ 三个关键区定位 + ArtMethod 实体发现 + 方法体形态定案。**战果（P5 两问全答）**：① **ArtMethod 表定位**——la2 区（`72c0000000` app 自有 LinearAlloc）+0x601cc 处，**sizeof=0x20/方法**（实测 idx 间距 0x80 = 4 方法×0x20），onCreate 实体（idx=3606, access_flags=0x10380011——native 位被壳运行时清除，高位为 ART runtime flags）。② **entry_point 指向体形态 = dalvik 字节码（code_item 形态）**——执行链定案：`entry_point(0x73c9a696c0)=libart.so 解释桥 → 解释器读 data_(0x73218f11b4) → [anon:dalvik-DEX data] code_item → dalvik 字节码`——onCreate code_item 头与原包**逐字段一致**（regs=10 ins=2 outs=6 insns_size=294），insns 首指令同为 invoke-super→super.onCreate，差异仅为**池重排**（与 tosks big dex 同构，fidelity L6 弱证据语义再实证）——**非 native 机器码、无 VMP，可直接采集还原**。**判型修正**：ajm 回填机制 = "运行时物化 code_item 进 DEX data 区 + ArtMethod.data_ 改写 + 清 native 位 + 解释执行"——LSPlant 变体（改 data_ 走解释器而非改 entry_point 跳 native——更轻，不需可执行内存）——**dex 魔数扫描失明的真因**：方法体散装在 DEX data 区（无 dex 头），永远不构成可扫的 dex 文件。**P5 蓝图技术可行性全链实证**：外部读→LinearAlloc 定位 ArtMethod→data_ 解引用→code_item 采集→池重排还原→完整 dex——每一步本轮手动走通；无原包生产路径从"欠账候选"升格为"已验证蓝图"。侦察工具沉淀：memdump.c + p5_artmethod_scan.py + 侦察产物 p5/ 目录。**（档案勘误：侦察初记的 ArtMethod 字段序有误——正确布局 declaring@0/flags@4/idx@8/method_index+hotness@0xc/data_@0x10/entry_point@0x18（Android 15 精简版，dex_code_item_offset 字段已删，data_ 直接寻址）；语义不变，P5-1 工程化已按正确布局入表）**。**（档案勘误 II，2026-12-27 第五战补：本条"dex 魔数扫描失明……永远不构成可扫的 dex 文件"系散装物化区视角的绝对化——完整 dex 镜像与散装区并存（第五战三轮命中同尺寸 dex\n039；静息态镜像=墙版，结构完好可扫但无真身价值，重度交互后回填真身）——魔数扫描**不失明于镜像**，失明的是未交互会话的镜像价值；散装区"无 dex 头"事实不变）**。
  - **P5-1 收割探针工程化入册（2026-12-26 立项批第一件，SKILL 1.16.3）**：`probe artmethod` 子命令——侦察轮手动链的机械件化，**通用化红线全程贯彻**（维护者立项裁决"通用化工具而非某个壳的精确解"逐条落实）：maps 全部 `[anon:dalvik-LinearAlloc]` 区命名发现（零硬编码地址）/ 布局 per-(arch,api) 表（0x20 精简布局首条入表；表未入库大声拒绝不猜）/ 表自证门（密度/通过率>0.5，不符拒之）/ 只跟 data_ 指针 + code_item 头自洽验证（指向哪都行，不认地址区间——壳把方法体放哪都收割）/ method 域锚（--method-count 或 --dex-begin 运行时读 dex 头）/ 产物 = method_body 事件流（idx→code_item hex；语义映射桌面侧解析——采集器零语义，与"dump 来源不可知"教义同构）。桌面自走通三向锚（合成世界：4 方法 LA + 独立 code_item 区）：正例全量命中（idx 序 + ep 保留 + code_item 自洽）/ 域验证门（3608 域恰 2 根）/ 错布局锚。**设计教训入档（本轮最值钱）**：① 测试首版"错布局必须零命中"被合成世界打脸——0x28 错表在 8B 滑窗下系统性地产出伪窗口（伪 idx 恰好域内的垃圾值，实测 idx=115=ep 指针最低字节）——**修正为分层设计**：scan 纯函数 = 机械件（诚实扫描不裁决），信任判据全在 run() 自证门（密度语义需真实 LA 规模，合成小世界 pass_rate 门失效 = 已知边界）；② 泛型闭包按值 move 三用 = E0382（引用化 `&read` 一行根治）。门禁：aarch64-musl 交叉构建绿 + WSL eclosion 全套件绿（含 artmethod_scan 2/2）+ Windows lib 12/12 + skill_doc 5/5。**P5-1 剩余**：真机首验（probe artmethod 全量收割 ajm——方法体库 JSONL 应覆盖 onCreate 族）、方法体库 → 修复线 --method-bodies 来源通道（协议 v6 候选）。
  - **🏆 P5-1 真机首验毕业（2026-12-26，probe artmethod 对 ajm 全量收割）**：**4927 个方法体收割入库**（5343 hits / 10426 候选 / pass_rate 0.512 自证门通过；remote_rejects 5083 = 噪声窗被 code_item 自洽验证拒掉——自证层实战工作）——**52 万页全扫零跳**（2GB 双 1GB LA 区 + 128KB×2 小区）、distinct_ep=2（全解释桥，零 native 零 JIT——判型一致）。**onCreate（idx=3606）收割验证**：604B code_item 头与原包逐字段同（regs=10 ins=2 outs=6 insns=294）+ insns 池重排同构（侦察轮运行时 dump 同字节）+ MainActivity 全家族齐（dispatchTouchEvent 140B/onDestroy 200B/onResume 38B）。**无原包路径最后一环实证**：零注入、纯进程外读、物化方法体全量收割——触发覆盖增量与收割面同构（app 调用过多少方法就有多少体）。dup_idx=416 如实计数（跨 dex idx 冲突语义：多 dex 进程各 dex 的 method_idx 各自编号，方法体库按 idx 收集、桌面侧解析归属——采集器零语义纪律）。**真机三连教训链（诊断事件化的价值实证）**：① 64MB 整区读 EIO 灭 → ② **64MB 区长上限把 1GB LA 区整个跳掉**（maps 语义误判：0x40000000=1GB 不是 64MB；pages_read=64 全来自小区——诊断事件 artmethod_pages 一击定位；修=4GB 上限+全零页快跳）→ ③ **PowerShell `Select-Object -First` 掐管道杀进程**（430 = 截断假象数，实际 4927——adb 长命令输出禁用 -First 截断，教训入档）。产物档：`exuvia-device-rounds/p5/p5-harvest2.jsonl`（4927 体，1.6MB）。**P5-2 剩余**：方法体库 → 修复线 --method-bodies 来源通道（桌面侧 JSONL 转 restore 输入 + idx→方法名映射，协议 v6 候选）。
  - **🏆 第五战：P5 修复侧闭环毕业（2026-12-27，SKILL 1.16.20/21——ajm 无原包方法体供体的端到端修复，镜像供体路线）**：**与前条"爱加密一条龙"（12-26）为同一样本（jiagu_aijiami_sign.apk）的两条毕业线，命题不同**——一条龙走 `--dump 原包 classes.dex` 供体（8750 体 restore，"原包可得是内部测试待遇"的快速毕业）；本战验证该边界另一侧：**无原包生产路径**的方法论（P5-1 收割 4927 方法体但 `--method-bodies` 通道未建，改走**内存镜像供体路线**一击闭环）。**判型深化（与 P5-1 散装收割互补的双通道实证）**：ajm 惰性解密两路并存——执行过的方法**回填内存 dex 镜像**（dex\n039 完整结构、9927 code_offs 早晚逐位一致、baksmali 可开）+ ArtMethod.data_ 散装改写（P5-1 已在档，物化进 DEX data 区无 dex 头——散装区事实不变）；镜像路线打捞的是完整树而非散装体，无需 idx→方法名映射。**档案张力如实入档（待考）**：12-26 一条龙验尸的运行态采集件"class_defs 全炸平"（同 2107652B 尺寸、sha 不同于 APK 内件），本战三轮 dump 的同一尺寸镜像 class 结构完好（早 9s/交互后/agree 后三时点一致）——同尺寸不同内容，成因未考（候选：壳多副本 / 采集时点状态 / 采集通道差异），不虚构调和、留待下个设备窗口考证。**三轮交互分级收割（"会话执行集=供体集"判例定型）**：T1 协议页重度滚动（手势 lambda 链 h5.o 等 **191 法回填**）→ T2 全 agree 流程（tap 链：j 双 ctor（SuspendLambda）/o3 ctor/o3.g/ye.B）→ T3 主页滥用（滚动+refresh=markReset+startAllDetections 检测链全启+权限面板+菜单对话框+75s 检测轮询：gk/yb1.r/n4.z/u8/k31/ik/gy0.S/fg0/eg0）——**晚 tier 方法级严格超集**（零回填零冲突，解密会话确定性坐实）；多 dump 并集 = 最新 tier 为基座、旧轮保险（smali 树 merge；墙判定须剔除注解块/全部 .xxx 伪指令含 `.catch`/标签行——**try-carrying 墙也是墙**；dexlib2 指令层天然免疫此三坑）。**晚 dump baksmali 前置**：壳回填后 debug_info_off 陈旧 → 早/晚 code_offs 交叉验证后清零（否则 "Invalid debug offset"；ART verify 不读该字段——dexlib2 主线工作流无需此步，仅 smali 树路线需要）。**残墙三分法（修复侧方法论核心，判例三段入 SKILL §7）**：① **打捞**（零翻译优先）；② **合成**（ctor 墙：参数→字段 iput + super 链；六条 ART verify 纪律全部真机毕业——Z 字段必须 iput-boolean / 墙 `.registers` 是壳占位强制重设为精确参数槽 / 4-bit 高槽 scratch+2 桥接（阈值 vidx>15 非 slot≥16）/ invoke-direct ≤5 寄存器连续可 range / s21 SuspendLambda arity 按 implements 接口查 instance-of 链 / 保守墙判定——真身 ctor 可合法等于"iput 参数+Object init+return"，模板识别重修会丢同类型第二字段（eg0 判例）→NPE）；③ **语义绕过**（**entry 改写残留=诚实不可打捞**——l5.<init> 三轮均墙而 caller gk.<clinit> 真身 = 真身永不进镜像；`META-INF/services/fk→l5` 定位 = kotlinx AndroidExceptionPreHandler，其 handleException 真身 = 紧凑 return-void no-op → gk.clinit 数组清零手术零损失；**nf(Object,B) 包装器 B 参数模式敏感**（1=迭代器/0=列表→加载期 CCE）不可挪用。**毕业证据**：`repair-ajm/ajm-final4-v139.apk` 装机闭环——协议页滚动 → 同意 tap → **主功能页真实渲染**（检测业务卡"窗口显示不完整"= 检测链真实运行，与 HomePage.kt 源码布局一致）→ 60s 重度交互存活 → 零崩溃。**收口裁决（维护者）**：命题 = 斧头可行性验证非全功能还原（"验证斧头，不必砍倒树"）；授予媒体权限即闪退 = 结构必然（T3 会话未走 mediaPermLauncher→MEDIA_LIBRARY.start→FileObserver 注册链）——**未走路径的崩溃栈即下轮收割指针（T4）**，全功能收口 = 同一循环的无界工程重复、不购新方法，出范围。**工具决策入档（半斧不工具化裁决）**：战场半斧（find_memdex_* 交互收割/merge_dumps/fix_ctor_walls2）= 样本手术记录不入库——交互坐标/arity 接口映射表皆样本具名，工具化 = 假通用 + 维护负债；判例法自洽（判例入 SKILL，下个同族样本照判例重写——本战 fix_ctor_walls.py→v2 演化即活例）。StubSafe 六纪律逐条查证：五条已覆盖或天然安全（iputOp 全类型映射/寄存器计划式分配/dexlib2 指令层天然免疫文本坑），唯一真边界 SuspendLambda arity=0 哑元入 javadoc（9d6d4d9）；dexdoctor 的 debug_info_off 撤销（工作流差异非病理缺口）。产物档：`exuvia-device-rounds/p5/`（三轮 dump + smali 树 + 全部手术脚本 + 闭环截图）+ `repair-ajm/ajm-final4-v139.apk`；开源 repo（Huai-Tian/ScreenshotDetector）仅作语义文档辅助（l5/nf/gk 判定），**零方法体供体取自原包**——无原包生产路径修复侧首次端到端实证。
  - **🏆 第六战：E1 Chrysalis 靶场全链毕业（2026-12-29，自有靶子照缺陷价值首验——加固方视角的缺陷探照灯）**：**战略**：Chrysalis（维护者自研加固器，github.com/Huai-Tian/Chrysalis，四 profile：dex2c/dex-vmp/hybrid/method-extract）作为合规自有靶子接入——"完成加固方可以让我们更好地发现现有工具的缺陷和可优化的地方"。E1 = `pack --profile method-extract` 加固 ScreenshotDetector（**7826 方法抽取入 CHRY v1 档案**：AES-256-GCM `assets/chrysalis_bodies.bin` + 独立 .key，AAD=头+行+体前缀——开箱器 chry_harvest.py 桌面全解）→ Exuvia 全管线修复 → 真机闭环。**判型侧记**：method-extract 无 ART 恢复适配器——加固包自身启动即崩（`vz0.<clinit>` NPE，学术隔离样本）；壳层几乎零副作用（manifest/resources.arsc/so 与原包逐字节一致，仅多死数据 assets——对照实验 B 实证外壳无害）。**四缺陷批已入库**（642eed5：Windows java 输出 GBK decode 三处 / classpath pathsep / dexdoctor P12 判据收窄 ins>regs / StubSafe domainBlown 35c 编码寄存器检查 / bodies_to_donor 21t reads——详见 commit）。**本批第五缺陷（E1 悬案终局）**：修复版真机仍崩 m61.r Compose null NPE——对照实验矩阵锁定唯一变量（A 墙版崩更早=嫁接有效、B 原dex+壳 PASS=壳无害、C 原dex过dexlib2重序列化+壳 PASS=重序列化无害）→ **Restore.java donor 索引 `!isNopWall(m)` 把"真身恰好长得像墙"的方法拒之门外**（Lap0.getSubCompositionView 真身= lone `return-object p0` 返回 this，墙形谓词命中；骨架的 `const-4 0; return-object v0` null 桩存活 → Compose attach 链拿 null → 崩；共 8 法同族：Lap0/Lb4×2/Lbi0/Lc9/Lzh0/Lds.p/Lew0）。修复：donor 全量索引（墙形真身可捐），嫁接时三门把关——identical-skip（墙==墙诚实跳过，不虚报计数）/ 墙形 donor 只换墙 target（不碰 forwarding shell=防删活 invoke、不碰无体 native 桩=防合法 JNI 被覆盖）/ universe 引用门。自测三锚（wallnull 嫁接 + shellguard/stubguard 拒绑）ALL GREEN。**审计方法论判例（本轮最值钱，SKILL §7 入册）**：① **对账对象必须是成品 vs 原包，不是 donor vs 原包**——run6 时代 symdiff 全绿的错觉正是对错了对象（donor 是档案真值当然绿，成品里 8 墙没换掉没人看见）；② **baksmali 符号层 diff 三盲区**：pN 渲染掩盖 ins/参数窗口错位、`.registers` 过滤掩盖 regs 漂移、outs/tries 完全不渲染——墙桩替真身在错误过滤表下读作 identical；③ **二进制 code_item 域级 diff 是终审工具**（code_diff.py：regs/ins/outs/tries/insns 全字段），字节差异须分类：池重排等价（同 opcode 流+引用索引恒定偏移）/ 寄存器窗口平移（regs+delta 且 ≥param_base 引用全体平移——bodies_to_donor `_rehab_domain` 对合法 outs>regs R8 体的归一化，pN 层恒等语义保持；档案本体逐字节忠实已证：Li40.y 档案存 orig 形态）/ 真语义 bug（桩替真身）。记分牌：49 原始差异 → 8 真 bug + 41 等价；修后 33 差异 → 0 bug。**同批顺修 restore_count 断链**：Rust 解析器匹配已消亡格式 "methods merged"（实际输出 "method body/bodies merged"）→ JSON 恒 0 而日志在嫁接（run7 判例）。**终局战果**：7547 体嫁接 + 327 identical-skip + 8 native kept + 297 nop-wall kept → **真机 PASS**（pid 存活零 crash，协议页真实渲染——截图确认非白屏）。产物档：`chrysalis-lab/`（战地工具 code_diff.py/dump_method.py/pattern_check.py + CHRY 开箱三件，不入库）。**E2-E4 排队**：dex2c 实弹（jnitrace 对干净 JNI 桥——自研壳的 JNI 形态完全已知）、CVM 判型首战（so_emulator 对 per-build 置换 opcode）、--verify-integrity 忠实还原验证。
  - **🏆 E2 Chrysalis dex2c 毕业（2026-12-29 深夜，第七战姊妹篇——干净翻译形态对合成线的十一连缺陷照出）**：`pack --profile dex2c --filter detect.screenshot`（类级 mini 弹：26 native 桩 + classes2.dex 双壳类 + manifest 双属性）→ Exuvia 修复线首跑即拒（"no shell .so assets/*.so"——翻译体在 lib/）→ 逐缺陷迭代修复 → **18/18 native 全填 → 真机 verify_device PASS + 协议页真实渲染**。**十一连缺陷链（详见 CHANGELOG 1.16.24）**：①pick_shell_so assets/ 单区 → lib/ 候选零样本证据打分（hollow 触发集宿主类描述符/方法名命中——合法 JNI 库不注册生命周期覆写，androidx 零分排除、libchrysalis_native 满分当选）；②hollowfill.py GBK errors='replace' 第四处 + ③classpath os.pathsep 第五处（E1 repair_all 同族漏网）；④fill set 全 dex native 误伤合法 JNI → --trigger 触发类级收窄（native+生命周期名=整类翻译铁证，触发集外 native=App 合法 JNI 保留不报）；⑤LIFECYCLE 表缺 listener 族八名（onListenerConnected 等——DetectorNotificationListenerService 整类漏触发）双端同批补齐；⑥trace2smali 非 V 返回恒 return-void（"[0x8] return-void not expected"——tosks 7 方法全 V 从未暴露）→ 尾 move-result 忠实返回；⑦this 识别单源 NewLocalRef → jnitrace 头部直供 `this = 0x...`（分配者知道答案却没写）+ 三源识别；⑧jnitrace CallNonvirtual mid 丢失（参数位 obj,clazz=x2,mid=x3,args=x4 被当 obj,mid=x2,args=x3——super 与 ctor 混为一谈，onCreate 九个 CallNonvirtual 只 1 个是 super）+ 槽位实测修正（NonvirtualVoid=91-93 非 141-143，首修写错被 trace 复验抓出）；⑨max_arity 预扫描不覆盖 mid= 形态 → SCRATCH band 与常量槽重叠（"[0xDD] copy1 v2<-v4 type=Precise Reference" int 读对象槽）；⑩IsInstanceOf 恒返假 token 被 C 端当 JNI_FALSE → check-cast 翻译形态全线 ThrowNew(ClassCastException)、trace 异常态乱跑 → JNI_TRUE=1（假世界对象皆真身）；⑪顺修 jnitrace 无 import re（NameError 炸仿真、trace 静默截断 179 行——emu stop 行是唯一线索）。**分支保真度缺口（本轮最值钱，⑪之核心）**：假世界 getChildCount 恒 0（"falsy=冷启动"旧设计）让翻译体走了真机走不到的分支——真机 decor 含 content 孩子≥1，fake 0 导出含死路径的 JNI 序列（content.getChildAt(0) NPE 链）；修 = ViewGroup 最小状态机（addView 记账/childCount/childAt 反映真值/getDecorView 预置 content/findViewById(0x1020002) 命中同 token——PhoneWindow 结构事实零样本）→ C 端走真机分支，trace 从 460 行死路径变 416 行干净序列收尾 setContentView → 合成体真机 PASS。**流程判例**：59MB 单体翻译 C 单核 clang 35+ 分钟被任务系统后台回收静默杀（无报错无日志，对策=Start-Process 分离进程 + Debug -O0 + 幸存 temp C 源回收）；PowerShell 内嵌 `;` 参数必须引号包住；Chrysalis 侧 bug 记档（--emit-c+--ndk 仍全编译 source-only 未兑现）。**E1/E2 对照价值**：E1 照出修复线墙嫁接缺陷、E2 照出合成线 OLLVM 假设——两战 16 缺陷全部干净加固器实弹暴露（传统混淆壳语料暴露率为零）。产物档：`chrysalis-lab/`（ssd-dex2c-mini.apk + e2-work 全套现场）。
  - **🏆 E3 Chrysalis dex-vmp 判型首战（2026-12-29 深夜，第七战续——CVM 谱系分层定案 + 修复线对指令编码级 CVM 免疫实证）**：`pack --profile dex-vmp --filter detect.screenshot`（五字母表 per-build 随机置换 opcode，C 解释器循环编译进 so，241KB vs dex2c 221KB）→ Exuvia 修复线**零代码改动原样跑通**：jnitrace trace onCreate = 416 JNI 调用与 dex2c 完全同形（同收尾 setContentView）——**CVM 的"V"只对 dalvik 静态分析者成立，bridge() JNI 面不变，行为级工具全透明**→ 18/18 填体 → 真机 PASS 一击 + 协议页渲染。**判型判据两条**：① RegisterNatives VA 分布（Chrysalis CVM 每方法独立薄 stub ~0x84 间距共享解释器 / dex2c 独立大函数 / ijm_vmp 二进制表驱动派发[1.16.13 判例]）；② trace 同形性（CVM 与线性翻译 JNI 序列等价 = 虚拟化只在指令编码层）。**CVM 谱系分层（族知识方法论，判型先看 JNI 面是否原样暴露）**：指令编码级 CVM（Chrysalis：对 jnitrace/修复线免疫）vs 二进制解释器级 CVM（爱加密 ijm_vmp：方法体进 VM 字节码 + 派发表后藏行为，修复线必须破译 VM——1.16.13 老战场）——同为 "VMP" 对修复线难度相差一个量级。
  - **🏆 E4 Chrysalis --verify-integrity 毕业（2026-12-29 深夜，第七战收官——签名绑定防御对修复线结构性失效实证）**：`--verify-integrity`（.so 绑定签名证书+包内容摘要：native_key=SHA256(header+cert+digest+salt) 作常量掩码钥，assets/chrysalis/integrity.v1 48B 落 pin，Chrysalis 自验 Verified native signing identity）双端实验：加固原包真机 PASS（绑定完整，翻译体经 .so 正常跑）+ **修复版（fresh cert+内容改动，pins 全失配）真机 PASS + 协议页完整渲染**——绑定检查永不执行：完整性校验活在壳自己的运行时里，surgery 摘 factory 后 .so 无人加载，防御与执行点同灭。**结构性结论（族知识）**：bind-to-signature 类防御对"换执行基底"（native→Dalvik 重物化）的修复线天然失效——它防的是"篡改但保留壳"，修复线是"去壳换心脏"。产物残留 integrity.v1（48B 死数据，名单外无害）+ dormant .so（lib/ 零样本纪律永不剔除）。**E1-E4 四战总账**：三个 profile + 一个防御开关全部实弹毕业——E1 五缺陷 / E2 十一缺陷全修，E3/E4 零缺陷免疫实证，16 缺陷全部干净加固器暴露（传统混淆壳语料暴露率为零）。产物档：chrysalis-lab/（ssd-dex2c-integrity.apk + e4-integ-restored.apk）。

---

## 1. 项目身份

| 项 | 值 |
|---|---|
| 名称 | Exuvia（中文名：蝉蜕） |
| 维护者 GitHub | https://github.com/Huai-Tian |
| 许可证 | **AGPL3**（选它而非 GPL3 是故意的：堵住"封装成付费 API 不开源修改"的口子） |
| 定位 | 非商业、安全研究用途、**通用脱壳** |
| 战略主攻 | **新一代企业级加固壳**——成本高、无先例、且没有同行（旧壳赛道拥挤，后期才适配） |

**与 REA 的关系**：REA（Reverse Engineer Anything）等分析层工具是**下游消费者**。Exuvia 解决"代码被藏起来了怎么先拿回来"，REA 解决"没有源码怎么理解"。

**法律姿态（不可妥协）**：本项目不针对任何特定加固厂商。壳的**识别**可以做（行业惯例），但指纹、SOP、处理器一律按**技术族**命名（如"整体加密-单段型"、"JNI 翻译习语"），**永不写厂商名**。参考 BlackDex 的声明措辞。零样本政策：仓库中永远不出现真实商业 App 的加壳样本；CI 语料 = **私有持有的"原包 + 加固包"对**，仓库只放 hash 清单与获取指南；比对逻辑（`ci/verify/` 工具）公开，样本本体不公开——公开方法，私有数据。

---

## 2. 问题定义与立项依据

**成本模型**：所有混淆/加固都只是提高成本，没有绝对不可破解。当前破解成本 = 分析员时间 + LLM token 费用。

**价值定位（精确表述，勿混淆）**：任何 LLM 工作流都能在第一次分析后沉淀 SOP 降低**第二次**的成本——那是 LLM 生态的通用能力，不是本项目的差异化。**本项目降低的是第一次分析的成本**：把机械性分析全部交给零 token 的确定性二进制，把智能需求压缩到卡点最小集外包给外部 LLM。

**零学习曲线（项目哲学）**：不负责把第一个 APK 的经验传递给第二个 APK。要做的是**让第一个 APK 被服务得像有经验总结加成后的第二个 APK 一样**——判断力通过架构注入（结构化起点、预置常识、卡点工作包、双锚验证），而不是靠历史积累。性能从第一次就达到峰值。新代壳没有历史可依赖；依赖经验积累的产品在那片战场价值趋零，本架构的价值恰与历史无关。

**实证依据**（接手者应知道的三个事实）：
1. Carleton 大学 2025 年论文（12,341 App 测评）：现存开源脱壳器（BlackDex、frida-dexdump 等）面对现代商业加固**已全部失效**——赛道有空窗。
2. FreeBuf 2026-10 MiniMax 静态脱壳实测：LLM 纯静态可脱壳，首例约 2 小时 / 80M token；沉淀为 SOP 后同类样本"游刃有余"。**贵的是首次探索，不是解密本身。**
3. 360SRC 的 VMP 分析文章：JNI trace 蒸馏后交 LLM 可还原 VMP 方法，简单函数可完美还原。

**已接受的宿命**：这是猫鼠游戏。工具火了之后壳厂商会加反 Exuvia 检测——但本架构不靠知识库吃饭（判断力在架构里，不在积累里），新壳出现就是又一次"像第二次一样的第一次"。

### 2.1 终点定义（产品验收的最终形态；2026-10 桌面化修订）

Exuvia 的终点：**桌面可判定的代码恢复完成度**（桌面三重验收）。不追求字节级一致——字节只是手段；也不依赖装机运行——**真机/模拟器已从验收链摒弃**（成本高，且企业壳反检测使真机路线在主战场不可行；维护者拍板）。

桌面三重验收（全部机械可判或外包循环可判）：

1. **结构对账**：class/method coverage 对账（repack 产物 vs L1 骨架清点——ci/verify 与语料占位演练已达 100% 模式）；
2. **DEX 全量可解析**：recovered DEX 经 `exuvia analyze --dex` 全表 parse 自洽（magic/header/方法表零失败）；
3. **语义复原判定**：关键方法（goal 声明的 targets）由下游 LLM 按反编译证据判定语义复原——外包循环既有能力，工具不做终审。

- `recovered`（原始字节可得：一/二代壳）：恢复原始字节是达成验收的**最可靠手段**（字节回来了，结构对账天然全绿）；
- `equivalent`（原始字节不存在：四代壳）：等效实现 + 行为差分覆盖证明（差分在沙箱桌面跑，不上机）；
- 装机运行降级为**可选增强档**（用户自愿复核，不进交付必选链）；原包字节对账降级为 `ci/verify/` 的内部开发指标，不是产品验收标准。

**终点合成阶段 `repack`**（debt 清零或 goal 满足后触发；四组件按三次法则逐件生长，不预写）：

```
① DEX writer     还原/等效的方法体 → 合法 DEX（现有 parser 的镜像工程）
② 重组器          资源搬运 + Manifest 修复（loader 移除、Application 还原）——AXML 解析届时上桌
③ zipalign+自签  用户自愿装机时的硬前提（v2/v3；桌面验收不依赖）
④ 装机冒烟        可选增强档（用户自愿；不进桌面验收链）
```

**签名自校验条款（已拍板：忠实还原原则）**：Exuvia 是恢复器，不是 patcher。签名自校验逻辑与任何其他逻辑**同等对待**——`recovered` 忠实恢复，`equivalent` 忠实等价其机器码行为（含校验分支）。自签重包若因校验逻辑退出，这是忠实还原的**正确表现**，不是产品失败：装机复核（可选档）携带环境谓词（原厂签名物理不可复制，此项差异如实标注，不算还原缺陷）。恒真 patch 属于使用者的修改行为，永远不在 Exuvia 的功能面——这条线同时是"研究恢复"与"破解"的法律分界线。

**校验二分条款（维护者 2026-10-20 拍板，补充上一条款的归属范围）**：签名/环境校验按**归属层**二分——
- **App 层校验**（原包自己带的签名校验/环境校验）：App 自己的代码，**忠实还原对象**（上条款原文适用：自签退出是正确表现）；
- **壳层校验**（壳自身的签名校验/环境校验——第一战形态即此类：s1/s2 签名哈希喂壳内密钥派生）：**属于壳、不属于 App**。脱壳输出同功能 APK 时**随壳剥离**，不计入忠实还原范围，也无需等义复刻——壳的防御死在壳上，这是脱壳的定义而非 patch 行为。

终端交付物由此钉死：**同功能 APK**（repack 终点段产物）。原理上不可还原的方法（四代壳/VMP：原始字节码不存在），交付**等义判定**——从汇编反推功能相同的代码（L3 路径），"是否等义"与还原代码同为一等输出（工具不做语义终审，判定走下游 LLM 证据审）。

---

## 3. 架构

### 3.0 本体论：躯体 · 灵魂 · 接口

```
躯体  = exuvia 单二进制（Linux musl + Windows exe）
        · 轨道 A 引擎、闸门与判定、编排
        · 内嵌 Python 胶水 runner（字符串资源，stdin 喂给系统 python3，零落盘）
        · 内嵌修复工具链（include_bytes!，repair 子命令运行时提取）
灵魂  = SKILL.md 单文件
        · 方法论 · 格式示例（示例 = CI fixture）· profile fence · 族知识 guidance
接口  = 三条协议数据流：handoff / goal / proposal
        · 无独立 schema 文件：机器事实源 = Rust serde 类型；语义解释 = SKILL 格式章节
        · 机器可读形式按需派生：exuvia schema --dump
```

release = 两个平台二进制 + SKILL.md + checksums。**纯文件，无目录**。仓库同构：`src/`（Rust 单工程）、`SKILL.md`、`trackb/`（轨道 B 用户侧 Python 工具）、`tools/dexlib/`（Restore/StubSafe Java 源码）、`ci/`、`README_AGENT.md`、`LICENSE`。

**零发行纪律（结构三次法则）**：生态已有的东西一概不发行——系统有 python3 就不捆运行时；PyPI 有 qiling/frida 就不打包依赖；serde 类型能定义格式就不放 schema 文件；单文件装得下的判断就不拆目录。任何新结构元素（文件/目录/发行物）需要"同一需要出现过三次"的实证，不接受"将来可能有用"。

### 3.1 三轨道（2026-10 桌面化修订：真机/模拟器全面摒弃出验收链）

```
轨道A 静态分析   —— 解包、指纹、so 切片、解密例程定位与离线复现
轨道B 模拟执行   —— Unicorn 离线跑 so 里的解密函数（桌面级，trackb/ 工具）
轨道C 定点动态   —— 桌面级 mini-loader：Unicorn 模拟 linker + JNIEnv 桩跑 JNI_OnLoad，
                    截获 RegisterNatives 注册表（替代真机 hook 的运行时事实获取）
```

优先级永远 A > B > C。**新代壳战略下，轨道 B/C 是主路径而非推迟项**，L2/L3 从"可选层"升格为主交付物。轨道 B/C 的重依赖（unicorn、capstone）不进发行物，用户侧安装，缺席 = `unavailable`（功能级语义，与 jadx/ghidra 同类）；**核心闸门依赖的系统 python3 缺失 = `installation-broken`（拒绝运行）**。

**轨道 C 桌面化的第一级已内置**：`exuvia hunt`（L2 参数空间搜索器）——算法与 key 已知时（facts / LLM 复现），密文段起点/长度是机械可搜的有限空间。双谓词族：**流臂**（rc4 标准/变体、xor——keystream 从零对齐模型 × 全空间 offset × 判据链自决长度：zlib 流边界 / DEX file_size）；**块链容器臂**（aes-128-cbc-tail——trailer BE32 自述起点，头块长度 PKCS#7 + dex::parse 扫描自决，子容器长度前缀走查 + XOR 前缀剥离，与 trackb/dexcontainer.py 双实现互锚）。真机 frida hook 从主路径移除；**fence 族知识里的 hook 剧本重定义为桌面 Unicorn 桩剧本**（同一份截获逻辑，两种执行环境）。

**trackb/ 工具总表**（21 个 + protocol.md；工具本体随仓库分发 = 产品的一部分，重依赖用户侧安装）：

内嵌修复链（`include_bytes!` 随二进制发行，`exuvia repair` 运行时提取；含空壳填体四件 hollowfill/jnitrace/trace2smali/so_emulator）：

| 工具 | 职责 |
|---|---|
| repair_all.py | 单命令管线编排：doctor → clean → deweave → restore → stubsafe → surgery → zipalign → sign |
| dexdoctor.py | dump 病理分诊与急救（P0–P11：校验和/截断/map 布局/注解污染/type_list 分裂…） |
| dexclean.py | 壳/异源 class_def 清除（manifest 组件可达性，R8 混淆感知） |
| deweave.py | 壳织入字节码原位恢复（桥 invoke → 原框架调用 opcode 翻转；探针 → nop） |
| repair.py | 外科 + 装配（Manifest wrapper Application 移除、壳资产剥离、classes.dex 置换） |
| axmltool.py | 二进制 AXML 解析（Manifest 手术的基础件） |
| sign2.py | 最小 APK v2 签名器（RSASSA-PKCS1 + SHA2-256，python-cryptography） |
| hollowfill.py | 空壳自动填体编排（静态 JNI 表定位 → jnitrace → trace2smali → baksmali 拼接重组；jnitrace/trace2smali/so_emulator 随同内嵌） |

用户侧脱壳/分析工具：

| 工具 | 职责 |
|---|---|
| so_emulator.py | so 黑盒执行器（unicorn：ELF64 映射 + RELATIVE/ABS64 重定位 + bionic libc 语义层 + JNI 假世界（RegisterNatives 捕获/SDK 喂值）+ --fs/--poke/--load 跨文件桥 + --sig-file/--utf8-file 喂值通道 + emutls 契约仿真（TLS 字符串离线物化）+ logcat 桥（壳自述捕获）+ `--record` **现场录像**（argv+完整结果落证据切片，成功/崩溃双路都录——维护者 2026-12-25 裁决，流水线证据形态） |
| jnitrace.py | JNI 语义追踪器（fake JNIEnv + token world：`--init` 运行时预热 / `--seed-dex` clinit 静态域播种 / `--arms`/`--arms-max` 空值守卫递归枚举——翻转集 BFS，守卫套守卫深度覆盖）——dex2c 族方法体恢复的前半 |
| trace2smali.py | trace → smali 编译器（`--sigs`/`--sigs-dex` 签名来源；ART 校验三规则内建：hex jvalue=字面量、check-cast 对齐 receiver、4-bit 寄存器低刮擦带+invoke-interface）——dex2c 族的后半 |
| dexcontainer.py | 尾部容器 dex 重建（profile 驱动：[stub dex][加密头][dex 体][子容器]；per-dex sha1+adler 自校验 oracle，不可能假阳性） |
| disasm.py | 反汇编流生产器（PT_DYNAMIC 运行时视角符号解析，L2 evidence 标准附件，capstone 用户侧） |
| crypto_recon.py | 密文侦察（熵定位 / ECB 指纹 / AES 指令扫描 / hash-scan IV 扫描 / RC4 变体族扫描 / dxor Dalvik 字符串解密） |
| sigx.py | APK 签名链证书提取（喂 so_emulator --sig-file） |
| sm4recon.py | SM4 侦察/解密（GB/T 32907：CFB dec/enc、材料格点/zlib/dex 全偏移扫描、textbook rkexp） |
| elfrecon.py | 内嵌 ELF 恢复（从 dump/容器里捞完整 ELF） |
| fidelity.py | dump-vs-reference 保真报告（L0–L6，L6=方法体指纹层：identical/mismatch/抽取签名，池重排弱证据语义；内部校准用"产业问题"度量） |
| verify_all.py | **五重验收门**（V1 zip / V2 病理 P0–P13 / V3 dexlib2 严格反编译 / V4 内容残留·多 dex 并集 / V5 apksigtool 验签） |
| verify_device.py | **第六门真机终验自动化**（install -r → am start -W → settle 存活探针 → 截图留证 → FATAL 崩溃扫描；响亮退出码，实弹 PASS） |
| bodies_to_donor.py | 收割体库→修复线 donor 重建器（P5-2：骨架字节保真+尾部三段序追加+三重绑定门——debug 清零/域门/签名对位/首指令未初始化读检测/dup 仲裁；v100–v134 判例链） |
| covdebt.py | 覆盖率债务结构化（成品 dex→债务 JSON；纯 Python 墙谓词与 Restore.isNopWall 语义逐条对齐；hot 标记=被真代码可达的墙） |
| upxunpack.py | 纯 Python UPX 壳 ELF 解开器（NRV2B/2D/2E × LE32/8/LE16 九变体 + arm64 过滤器 0x52 逆变换；族 3 实证壳自带 libexec.so 为 stock UPX） |
| repack.py | 终点合成装配器 v0（§2.1：恢复 DEX + 原 Manifest + 基准资源 → 未签名 APK） |
| exuvia_repair.py | task.json 协议版修复入口（protocol.md：unpacker ↔ repairer ↔ agent 交换格式 v1.0，pending_decisions 由 agent 填答续跑） |
| selftest.py | 合成 fixture 自检（零样本纪律） |

### 3.2 分层交付（每个方法声明它到达的层级）

| 层级 | 产物 | 成本 | 说明 |
|---|---|---|---|
| L1 | 骨架 DEX：类/方法签名齐全，方法体为 native stub 指向原 so | 极低 | **性价比最高**，App 结构立刻可导航（jadx 可开） |
| L2 | 伪代码还原：Ghidra headless + JNI 语义标注 + trace 交叉验证 | 中 | **主交付物**（新代壳战略） |
| L3 | 可重编译源码：语义还原 + 差分验证 | 高 | VMP 的"等价语义"归宿 |

覆盖率报告按 L1/L2/L3 分层统计。

### 3.3 v0.1 MVP 竖切（窄而完整，勿扩大）

```
安装校验（python 探针[python3 → python → py -3 序，商店占位拒认] · SKILL fence 校验）
→ APK 解包 → 壳指纹（技术族命名）→ so 函数切分 → 解密例程候选定位
→ 切片与常量扫描喂卡点外包 → 离线解密 → DEX 修复 → L1 骨架
→ debt 清单 → handoff + 静态脱壳脚本
```

- 目标壳：**一代壳（整体加密）作为协议自检的脚手架**——用最便宜的壳把 handoff / 闸门 / 回流 / resume 整条流水线打通；产品叙事从第一天立在新代壳上。**主攻方向和工程第一步是两件事，后者为前者服务。**
- 验收语料：20 个"原包 + 加固包"对（私有持有），原包即 ground truth。
- **静态脱壳脚本本身是一等交付物**：可复现、可审计、自验证，是 handoff 里最强的证据形式。

---

## 4. 剖析包与 handoff 契约（项目灵魂）

### 4.1 两段式目标

**第一阶段无 goal**：`exuvia packed.apk` 全量机械分析，产出**剖析包**（= handoff v1）。剖析包是"goal 作者的地图"——类清单、native stub 分布、难度信号都在其中。

**goal 是格式化的（不是自然语言）**：

```json
{
  "$schema": "exuvia.goal",
  "goal_version": 1,
  "targets": [
    { "kind": "method", "class": "com.example.LoginManager", "method": "sign" },
    { "kind": "category", "profile": "network-entrypoints" }
  ],
  "levels": { "default": "L2" },
  "tracks": ["A", "B"],
  "accepts_equivalent": true,
  "stop": "targets-satisfied"
}
```

- **语义定位发生在消费侧**（人或下游 LLM 读剖析包元数据后写 goal.json），工具只执行格式化目标——**系统里没有任何一个环节是"二进制假装懂语义"的**，语义只存在于协议物的生产侧。
- goal 的每个字段必须机械可判定；类目引用 profile fence 里定义的 API 集合（查表，非语义魔法）。
- stop 条件 = targets 全部销账的**事实**（audit trail 记"验证通过"，不承诺"语义正确"——工具连"还原质量"都不做终审）。

### 4.2 handoff 结构

```
handoff/
├── workspace/        # 已完成产物：dex、修复结果、符号、切片（按方法组织）
├── debt.json         # 欠账清单：事实 + 难度信号 + 分类（blocked-solvable / out-of-scope）
├── evidence/         # 证据切片：JNI trace、opcode 流、反编译片段（按方法索引，manifest 带 hash 锚定）
├── attempts.log      # 尝试日志（按"将来会被重新阅读并蒸馏"的标准记录）
├── verify/           # 验证工具：差分测试脚本、动态对账 hook
└── REPORT.md + .json # 人类可读摘要 + 机器可读索引
```

debt 语义不变：**事实 + 难度信号**，不给"预估成本"字段（价格由下游 AI 估）。分类标注：`blocked-solvable`（可外包的卡点）vs `out-of-scope`（轨道 C / L3 范畴——**新代壳战略下这是"主战场地图"而非残渣**）。

### 4.3 卡点外包循环（全流程唯一烧 token 处）

```
exuvia next --goal goal.json   → 工作包（切片 + manifest + 按 goal 注入 guidance；建议排序，不替用户决定）
外部 LLM 解卡点                 → proposal 包（唯一 token 消耗处）
exuvia unpack merge proposal/  → 四层闸门 → 销账 → exuvia --resume 批量推进（0 token）
```

循环的驱动者永远在外部（人或编排 Agent）——**核心绝不内置 LLM 调用**，工具是确定性二进制，不知道也不该知道 token。

**proposal 包格式**（JSON 清单 + 独立产物文件，避免长代码的转义地狱）：

```
proposal/
├── proposal.json    # 指针 + 声明 + hash（不含时间戳等影响产物字节的环境字段）
├── artifacts/       # 算法代码 / 还原的方法体（自然文件格式）
└── tests/           # .in / .out 测试对
```

**四层闸门**：

| 层 | 检查 | 失败时 |
|---|---|---|
| ① 语法与格式 | Rust serde 类型解析，未知字段拒绝 | 结构化错误码 + 定位 |
| ② 对账 | **范围闸**：只能认领 debt 中存在且未锁定的条目，不得触碰 workspace 已有产物；hash 与切片匹配 | 拒绝，报不匹配详情 |
| ③ 语义验证 | **判定权在 Rust**（见 4.4）：结构断言 × 沙箱测试对 | 报差异（实际 vs 期望） |
| ④ 结果 | 通过 → 销账落盘；失败 → 结构化错误回 LLM 修复重提（小循环，几十 token） | 机器可读，报错是给 Agent 看的 |

### 4.4 语义验证与 Python 执行（安全核心）

**不发行任何 Python**。系统 python3 是前提（IDA 模式）。胶水 runner 以字符串资源住在 Rust 二进制内，**通过 stdin 喂给沙箱中的 `python3 -I -`，零落盘**——无缓存管理、无平台路径差异、无"自我释放执行"模式（安全工具不得长得像恶意软件，会被分析机上的 AV/EDR 盯上）。

**三防线**：

1. **隔离注入**：`-I` 隔离模式（忽略 PYTHONPATH / 用户 site-packages / sitecustomize 自动加载）+ 最小环境变量表。installation 阶段 probe（stdin 喂已知输入校验解释器真实性——顺带挡掉 Windows 的假 python.exe）。
2. **判定权不外包**：runner 是纯执行器（加载 entry、喂 .in、吐**原始输出**），**对比与判定是 Rust 的确定性代码**；退出码 / 超时 / 资源熔断由 OS 沙箱直接报告 Rust。python 层无权宣布"通过"。
3. **双锚**：结构断言（解密产物是合法 DEX、magic 正确、类数对账 L1 骨架）**永驻 Rust 可信侧**；数值测试对走沙箱。两个锚永不同时依赖不可信层——防 proposal 撒谎（自洽错误），也防环境撒谎（被污染的 python）。

OS 沙箱按平台分文件实现（单一接口 `run_sandboxed(code, args)`）：Linux = setrlimit + 网络 namespace + chroot 最小 rootfs + seccomp 白名单（musl 静态无碍，系统调用层）；Windows = Job Object + 受限 token + AppContainer（可选加强）。配套：entry 签名收窄为纯函数 `decrypt(data, key) -> bytes`、import 白名单、超时熔断。

**威胁模型边界（文档声明，勿越）**：`-I` 挡现实注入面；stdlib 被直接篡改 = 系统已 root 级沦陷 = 超出任何分析工具的防线（IDA/Ghidra 同样死），"一次性快照环境"声明兜底。

---

## 5. CLI 契约

**默认体验 = 拖入即用**：`exuvia packed.apk` → 剖析包。全程零提问（非交互是硬约束，任何交互式 prompt 都直接杀死 Agent 场景）。

| 参数 / 命令 | 语义 |
|---|---|
| `--version` | 版本 + 支持的协议版本（skill/handoff/goal/proposal 四锚点） |
| `--profile <file>` | **覆盖** SKILL fence 内嵌的默认判断（判断外置通道；默认判断长在 SKILL.md 的 profile fence 里） |
| `--goal <file>` | 格式化目标文件（goal.json，见 4.1）。**自然语言 goal 已被推翻，勿改回** |
| `--json` | CLI 就是 API（不做 MCP 的代价） |
| `--resume` | 幂等、可断点续跑 |
| `exuvia next --goal <file>` | 打包当前最值得外包的卡点工作包（按 goal 相关性建议排序，工具不做终审） |
| `exuvia schema --dump <name>` | 按需派生机器可读格式（handoff/goal/proposal；handoff = report/debt/workpackage/evidence 联合视图；无静态 schema 文件） |
| `exuvia analyze --dex <file> [--out <dir>]` | 洋葱二次分析：解卡产物回注 → 下一层欠账地图（与 first_pass 协议同构；默认 handoff-2/） |
| `exuvia collect --run --workorder <wo.json> [--listen <addr:port>] [--out <dir>] [--timeout <s>]` | **采集会话主机端**（SKILL §10.4 词表消费端）：监听等羽化守护反向拨号 → 工单闸门（schema/版本/卫生对齐，不符响亮拒绝）→ 派单 → 事件流水落 events.jsonl → done 回显核验（order_id/工单锚）→ 文件族收讫 → tar.gz 逐件对账 manifest.artifacts（sha256/尺寸/齐套，不符非零退场）；配对秘密经环境变量 EXUVIA_SECRET 出示；Ctrl+C = workorder.cancel 实发（3s 宽限）；落点 = artifacts.tar.gz + 逐件解开 + manifest.json + events.jsonl（默认 collect-<order_id>/） |
| `exuvia hunt --carrier <file> [--rc4 <hex>]... [--xor <hex>]... [--rc4-stride N --rc4-seed A:B --rc4-jbias N] [--aes-cbc <key>]... --aes-iv <iv> [--aes-xor-prefix 0x70 --aes-xor-key 0x66] [--out <dir>]` | L2 参数空间搜索：已知算法族 × 未知密文段参数 → 机械命中（hunt.json + hits/；变体 PRGA 参数修饰所有 --rc4 谓词；--aes-cbc 走 aes128cbc-tail-v1 容器臂：trailer 锚点 + 头块长度扫描自决 + 子容器走查，key/iv 支持 hex 或 16 字节 ASCII；负事实按谓词族诚实） |
| `exuvia repair <packed.apk> [dumped.dex]... -o <out.apk> [--dump <dex>]... [--extra-dex <dex>]... [--reference <dex>] [--from-handoff] [--allow-hollow]` | **产品线 b**：单命令 dump→可运行 APK 修复管线（SKILL §7）——doctor→clean→deweave→restore→stubsafe→surgery→zipalign→sign v2；JSON 输出全阶段统计；`--from-handoff` 源头通道把闸门产物（handoff/workspace/*/recovered.dex）直接收进发货通道；发货 dex 检出 native 生命周期桩（族 2 空壳）自动填体发货（hollowfill 四步：表定位→jnitrace→trace2smali→重组），`--allow-hollow` 仅分诊调试 |
| `unpack validate <dir>` | 下游自检 handoff |
| `unpack merge <dir>` | proposal 回流（四层闸门） |

`ci/verify/`（workspace member，不进发行物）：`ci-verify register <corpus-dir>` 语料登记 / `ci-verify check <orig.apk> <packed.apk> <handoff-dir>` 原包对账——内部开发指标，比对逻辑公开、样本私有。

**不存在 `--baseline`**：原包对账是仓库内 CI 工具，不是产品功能。产品面上永远只有加固包这一个输入——用户手里不需要有任何他不该有的东西。（repair 的 `--reference`/`--dump` 是方法体**还原来源**，不是对账基准——来源由用户自愿提供，来源缺失时 StubSafe 契约兜底，产物如实标注统计。）

**repair 的启动校验例外**：`exuvia repair` 跳过 SKILL fence 启动校验（`install::check`）——它是独立修复工具，不消费外包循环协议；系统 python3 仍是硬前提（内嵌工具链的运行时）。

**退出码二分语义**：

- `installation-broken`：系统 python3 缺失 / 版本不符 / probe 失败、SKILL.md fence 不可提取或不可解析——**拒绝运行**。自身组件没有"缺席"状态，只有"装坏了"状态；**不存在降级模式**。
- `unavailable`：jadx / ghidra / unicorn 等外部能力缺席——降级标注进 REPORT，相关层级照常标注，不 fail。这个词只属于外部工具。
- 有 L1 即返回 0（欠账是正常产出不是失败）；只有连 L1 骨架都产不出来才非零。**别用退出码惩罚架构上鼓励的行为。**

**Agent 人体工学**：`--json` 全覆盖、稳定退出码、无 TTY 假设、幂等、机器可读的错误输出（报错是给 Agent 看的）、格式文档与示例随 SKILL.md 分发。

---

## 6. 接口与灵魂先于代码

**第一个 commit 是 spec，不是源码**：

1. **SKILL.md**：30 秒版 → 工作流决策树 → 格式章节与示例（**示例 = CI golden fixture**）→ profile fence（TOML 代码块，info string 为 `toml profile`）→ 族知识 guidance → 动态脱壳理念（§9）→ 采集契约三件套（§10）→ 版本锚点（§11）。SKILL 版本 = 文档内容 + fence 快照的联合版本。
2. **三条协议**（handoff / goal / proposal）：格式的初始事实源 = SKILL 格式章节，实现期翻译为 serde 类型，此后**双向锚定**——SKILL 示例必须能被 serde 类型解析通过，CI 强制执行（tests/skill_doc.rs）。
3. **默认 profile**：就在 SKILL fence 里（判断外置 = fence + `--profile` 覆盖通道）。

**schema 文件不存在（勿新增）**：schema 是视图不是实体——格式的机器事实源是 serde 类型，语义解释在 SKILL 格式章节，`--dump` 按需派生。两份独立描述必然漂移；**文档即测试**（SKILL 示例 = CI fixture）比 schema 文件的单向声明强得多。

**版本锚点三向绑定**：SKILL.md §11 锚点节 ↔ src/version.rs 常量 ↔ `exuvia --version` 输出。**升版纪律：SKILL_VERSION 变更必须同一 commit 修改 version.rs**（1e5b601 漂移致 CI 连红的教训——测试替文档站岗，红得正确）。

---

## 7. 设计原则（⚠️ = 反直觉，最容易被"好心破坏"）

1. **⚠️ 工具不做终审，且不做任何语义理解。** 方法层：debt 只给事实和难度信号；工具层：判断进 fence、不确定度一等输出；生态层：goal 的语义定位在消费侧。**系统里没有任何一个环节是"二进制假装懂语义"的**——每一处需要理解的位置，都被一道格式化接口推给了有智能的那一侧。

2. **⚠️ 无学习曲线，不负责经验传递。** 没有提炼流水线、没有指纹库自动增长、没有"第二次便宜"的机制承诺。判断力通过架构注入每一次第一次（结构化起点 / 预置常识 / 卡点工作包 / 双锚验证）。沉淀是 LLM 生态自己的事；attempts.log 和 proposal 历史按"将来会被重新阅读"的标准记录，下游想蒸馏随时可以，但**工具不做提炼厂**。指纹与族知识只作为 SKILL fence 的**显式配置**存在（版本化、可 diff、随 release 发布），社区贡献走清洗规则。

3. **⚠️ 判定权不外包。** 执行可以发生在不可信环境（沙箱 python3），"通过"两个字只有 Rust 有资格说。双锚永不同时依赖不可信层。这是对"proposal 撒谎"（自洽错误）和"环境撒谎"（被污染的 python）的双重防线。

4. **⚠️ 静态优先，不选 Frida 路线是故意的。** Frida 把主战场放在对方防御最强的地方。dump 核心写成与注入方式无关的纯模块，MVP 是纯静态轨。

5. **⚠️ MCP 不做。** 引擎和集成层分离是生态常态（Ghidra/JADX 从没做过 MCP server，被第三方 wrap 是荣誉）。社区 PR 的 MCP wrapper 收进 `contrib/` 单独维护。

6. **⚠️ SKILL 是灵魂且是单文件。** 方法论、格式示例、profile、guidance 全在一个文件里——profile 以 fence 嵌入（参数值与参数解释必须同地生长，消除漂移）。guidance 按 goal 注入工作包（按需抽取，不撑爆上下文）。修改 fence 追加族知识 = minor（清洗规则 + CI）；修改方法论 = major（人工确认）。

7. **⚠️ 参数极少，结构也极少。** 参数三次法则；**结构同样三次法则**——任何新文件/目录/发行物需要"同一需要出现三次"的实证。不重复发行生态已有的任何东西（运行时、依赖、格式描述、配置目录）。每个被砍掉的候选结构（--baseline / sop-distill / schema 文件 / py 目录 / runtime 捆绑）都死于同一个测试：**它在为假想的场景付费**。

8. **技术族命名，永不写厂商名。** 内部研究逐厂商看，产出的 SOP、指纹、处理器按技术命名；社区贡献必须清洗厂商名。

9. **交付物是"可续作状态"，不是"完成度"。** 停止条件由格式化目标决定；很多方法对目标无关，全脱完是浪费。

10. **验证闭环先于功能扩张。** 语料 = 私有"原包+加固包"对（自己加固自己的 App，完全合法）；比对逻辑公开（`ci/verify/`），样本不公开。主验收指标 = **未知新样本的首次卡点密度**；CI 必含故意构造的未知技术族样本——**零样本是主线场景，不是异常路径**（指纹未命中 = 产品高光时刻）。

11. **敌意输入与脏环境预期。** 分析机常态是脏的：python 环境可能被污染（`-I` 防注入）、proposal 可能恶意（纯函数接口 + import 白名单 + OS 级隔离）、APK 必然敌意（唯一进口 Rust）。文档写清"在一次性快照环境中运行"。

**v0.1 验收线**：20 个原包+加固包对、类级恢复 ≥90%、产物可解析率（jadx 能开）、与原包 DEX 的字节一致性（`ci/verify/` 内部指标）、下游 AI 拿 handoff 完成 3 个规定任务（"找到 Application 子类"、"列出网络请求入口"、"恢复指定方法"）、未知族样本的卡点密度达标。

---

## 8. 决策日志（已被推翻的方案——别改回去）

| 曾计划 | 现结论 | 推翻原因 |
|---|---|---|
| Frida 形态 MVP | 纯静态轨 MVP | Frida 被厂商盯着打；静态路线已被 MiniMax/Huli 实测验证 |
| debt.json 给欠账"标价" | 只给事实 + 难度信号 | 确定性二进制不知道 token 成本。**不要过度承诺工具给不了的东西** |
| v0.1 做 MCP server | 不做 MCP | 见 7.5 |
| GPL3 | AGPL3 | 非商业定位下堵商业化包装的口子 |
| 名字候选 molt / cicada / unearth | Exuvia | 撞名与法律姿态（含 crack/break/unlock 的词全排除） |
| Python 作为可选卫星层 | 演进至**零发行** | 链条：可选→绑定→py/目录→内嵌释放→stdin 喂入。**绑定 ≠ 捆绑**：绑定的本质是版本锁死 + 前提假设；"自我释放执行"会被 AV/EDR 盯上 |
| 捆绑 Python 运行时（runtime/） | 依赖系统 python3 | 分析机 python3 是基础设施级前提（IDA 模式）；捆绑全负担零收益，是"重复发行生态已有物" |
| 硬编码单一解释器名 "python3" | 启动器按 python3 → python → py -3 序解析，探针逐个实跑 | Windows python.org 发行版只有 python.exe / py.exe，商店占位 python3.exe 探针拒认——单名硬编码在 Windows 上等于断言装坏；探针与运行时（merge 沙箱 / repair 工具链）共用同一候选表，自检不撒谎 |
| 自然语言 goal（如"搞清支付签名算法"） | goal.json 格式化 | Rust 读不懂自然语言，其消费必然走私 LLM 或硬编码启发式进二进制——确定性死亡 |
| `--baseline <apk>` 产品接口 | 不提供 | 真实用户没有原包；法律姿态（不引导不当获取）；分析者信任。对账是 `ci/verify/` 的内部职责 |
| 自研一代壳模拟器做 CI 语料 | 私有"原包+加固包"对 | **循环论证**：模拟器要先验理解壳，而理解壳正是要产出的东西 |
| 提炼流水线 / sop-distill / 经验传递机制 | 彻底取消（非遗留债务） | LLM 生态自己会沉淀第二次的便宜；差异化在第一次。指纹 = 显式配置而非系统记忆（运行时自动积累 = 行为随历史漂移 = 确定性死亡） |
| 独立 schema 文件 | 不存在 | schema 是视图不是实体；schema 文件与实现是两份必然漂移的描述；文档即测试（SKILL 示例 = CI fixture）替代单向声明 |
| profiles/ 目录、多 profile 文件 | 单文件 fence 嵌入 SKILL.md | 判断是文档量级不是数据库量级；参数值与参数解释必须同地；文件系统拆分在为假想的未来付费 |
| "引擎缺失时降级运行" | installation-broken / unavailable 二分 | 绑定组件没有"缺席"状态只有"装坏了"状态；unavailable 只属于外部工具 |
| v0.1 "一行 Python 都没有" | v0.1 即依赖系统 python3 | merge 闸门的语义验证层就是 python3 沙箱，而 merge 是 v0.1 契约的一部分——"纯 Rust MVP"与"卡点外包是核心协议"不能同时成立 |
| L2/L3 是可选层 | 主交付物 | 新代企业壳战略：原始字节码不存在，交付"等价语义" |
| 轨道 B/C 是推迟项 | 主路径（roadmap 期工程化） | 同上；四代壳处理原则从边界条款升格为主战场规则 |
| 签名自校验恒真 patch（候选立场之一） | 忠实还原原则（恒真永久排除） | Exuvia 是恢复器不是 patcher；恒真是使用者的篡改行为，不属于工具功能；此线同时是"研究恢复"与"破解"的法律分界 |
| 目标壳从一代壳起步 = 产品定位 | 一代壳 = 协议自检脚手架 | **主攻方向（新代企业壳）与工程第一步（便宜壳打通协议）是两件事**；验收语料直接用真实"原包+加固包"对 |
| 终点 = 字节级一致（隐含理解） | 行为一致的可运行 APK（§2.1） | 字节只是手段，行为才是验收；recover 是最可靠手段，equivalent 是直接实现；原包字节对账降为 ci/verify 内部指标 |
| 真机/模拟器为轨道 C 运行时事实的主路径 | 桌面化：L2 参数搜索内置（`exuvia hunt`）+ L3 桌面 mini-loader 候选 | 真机成本高且企业壳反检测使其在主战场不可行；算法与 key 已知时密文段参数是机械可搜的有限空间（判据链自决长度，零猜测） |
| 装机运行对比为验收线 | 桌面三重验收（结构对账 + DEX 全量可解析 + 语义复原判定） | 摆脱真机依赖；沙箱双锚哲学不变；装机降为用户自愿的可选增强档（真机只做最终确认，不做调试器） |
| 修复管线用 Rust 重写（候选立场之一） | **Rust 壳 + `include_bytes!` 嵌入 Python 工具链** | 12 轮真机验证的 Python 工具链重写 = 引入新 bug 的风险 > 语言统一收益；"不发行 Python"纪律不破（发行物是单二进制，工具链是其内嵌资源） |
| `--reference` 作为生产还原来源 | **`--reference` 内部测试专用；生产主路径 = `--dump`（第三方 dump/脱壳产物，多来源互补）** | 维护者拍板：生产场景没有原包；第三方 dump 是还原被抽取方法的最大助力（时机对了就携带解密后的方法体） |
| 无原包时"等义生成一切壳痕迹" | **契约兜底 + 必要残留直接复用** | 第一优先 = 移除壳的保护（hook 织入/签名检测/被抽取方法）；无生命周期契约的 native = lib/*.so 支撑的合法 JNI，无副作用复用即可——**不为等义而等义**（维护者拍板） |
| 契约等价体 = 完整还原 | **契约体只保证框架契约（可安装/可启动/不崩），不含业务逻辑——白屏边界如实标注** | 无来源时被抽取方法体不在任何可得载体（信息论边界）；伪造业务逻辑比白屏更糟（宁可白屏不可崩） |
| dex2c 翻译族"无 dump 不可恢复"（初判） | **JNI 语义即行为骨架：模拟执行原生函数记录 JNI 调用序列 → 直线 smali 体重建（jnitrace→trace2smali），全程桌面、无 dump、无参照** | 第二战实证毕业（维护者真机确认 2026-10-21/22）；方法体翻译出包≠信息消失，它活在 .so 的 JNI 边界的调用序列里 |
| SKILL 版本锚点只靠人工同步 | **SKILL_VERSION 升版必须同一 commit 改 src/version.rs**（CI 锚点测试强制执行） | 1e5b601 只升文档锚点（1.4.0）漏改常量（1.3.0）→ 每次 push 皆红；测试替文档站岗站得对，纪律写死 |
| 主动触发形态占位待裁（"触发器形态另行立项"） | **B 内核写触发为主战场 + A 外部输入地基（不扩兵）**，2026-12-24 维护者裁决 | 先行者调研：FART 式全量主动调用是领域共识但全部进程内实现（ROM/Xposed/Frida，违注入否决令，壳按 /data/fart 等指纹反查）；BPFDex（TIFS 2025）与 Purifire 均选内核立足点但止步被动观测与规避；**内核侧主动触发至今无人占位**（B 层做完即补领域地图空格，TIFS 级选题）。B1 全局开关型翻位全量 / B2 重加密型翻位累积 / B3 现场派生型诚实欠账；写配方走外包循环主工作流（静态定位 → fence 存配方 → 羽化机械执行），写位避自校验区 |
| 触发器三层纵深（推演初版：A 输入 / B 内核写 / C 克隆并列） | **B 单主战场，C 出册为远期备选** | 专一裁决（维护者 2026-12-24）：C 唯一独有价值 = B3 未执行方法，但存活率最低（BlackDex 被壳点名包名实证）、工程量最大（user 99/宿主 + 多开检测持续对抗）；重返条件 = 真实样本同时满足 B3 型 + 目标方法输入不可达 + 必须拿到（三次法则） |
| 采集线覆盖全谱壳 | **只攻新一代企业级壳，旧壳不进场** | 旧壳赛道拥挤（BlackDex 等一~三代数秒脱，免 root）且已被点名反制；项目生态位：修复线对 dump 来源不可知（第三方工具产物喂 --dump 照收）承接旧壳生态，采集线只在无先例的新代战场立足——这也是立项原文（§1 战略主攻）的重申 |
| encrypted-payload 三机械来源已足（盲区未自觉） | **第四机械来源：声明区域内未申报尾区**（良性 dex 的 file_size − (data_off+data_size) ≥ 0x70 → 卡点 + 尾区头切片）+ **hunt 块链容器臂**（aes-128-cbc-tail：trailer BE32 锚点、头块长度扫描自决、子容器走查；0x70 = dex 头最小量噪声地板） | 族 2 全链彩排实证：stub 把 file_size 抬高到整文件，尾容器对前三来源完全隐形——但 data_off+data_size 字段对如实自报边界（恰等于 trailer L）；同形态在族 1（360）样本回溯复现 = 跨族共用；块链谓词无 keystream 概念（链接态依赖前块），故 hunt 双臂分派 |

**语义等效还原（通用恢复策略，非四代壳专属）**：每个方法有两条产出路径——`recovered`（还原原始字节）与 `equivalent`（读 L2 反编译的机器码，写出功能等效实现）。路径选择按**成本比较**，判断者是下游 LLM（工具只给难度事实，不做终审）；goal 的 `accepts_equivalent` 字段声明目标是否接受等效销账，proposal 的 `claims[].kind` 路由闸门验证（recovered → 结构断言×字节测试；equivalent → 行为差分）。**差分证明的是覆盖行为上的等价，不是全面等价**——audit trail 只记事实。

---

## 9. 范围边界（诚实清单，勿过度承诺）

静态/模拟**解决不了**的（进 debt 清单，标注 out-of-scope / 需轨道C）：
- key 从设备环境派生（IMEI、build fingerprint——模拟可伪造枚举但组合爆炸；第一战容器 key 即此类运行时构造的实证案例）
- 网络拉取的 payload
- 流式拼装的 DEX
- VMP 的完整语义还原（轨道 C 定点动态 + L3"等价语义"范畴）

**四代壳处理原则**：原始字节码从不存在于内存，dump 原理上无解。两个亚型分别已有出路——**dex2c 翻译亚型**：方法体以 JNI C++ 形态活在壳 .so 里，JNI 调用序列 = 行为骨架，桌面模拟执行即可重建直线 smali 体（jnitrace→trace2smali，第二战毕业，SKILL §8 族 2）；**VMP 亚型**："汇编分析还原同等功能"不是退而求其次，是换了一个正确的问题定义——交付物从"原始字节"变成"等价语义"（.NET 的 OldRod 反虚拟化是先例）。残留物是机器翻译的汇编，有固定习语（JNI 边界调用、寄存器约定、模板化控制流）——精度可以很高，且"同等功能"对分析场景是低标准（要的是 API 序列和逻辑，不是指令级一致）。

---

## 10. Roadmap（工程顺序）

- **v0.1**：一代壳脚手架打通全协议（next / merge / resume / validate）+ 闸门沙箱（双平台）+ `ci/verify` 原包对账 + 语料生成脚本 ✅
- **已落地（v0.1 内追加）**：洋葱二次分析（`analyze --dex`）、轨道 C 桌面化第一级（`hunt` L2 参数空间搜索器，含变体 RC4 参数）
- **已落地（修复战役 + 产品化，2026-10）**：修复工具链（trackb/ 内嵌十一件：repair_all/dexdoctor/dexclean/deweave/repair/axmltool/sign2 + 空壳填体四件 hollowfill/jnitrace/trace2smali/so_emulator）+ 五重验收门 + `exuvia repair` 子命令（SKILL §7，--dump 多来源 / StubSafe 契约兜底）——**12 轮真机反馈闭环，v12 双产物真机成功**
- **已落地（第二战 dex2c，2026-10）**：dex2c 翻译族全链桌面工具链——dexcontainer（尾容器重建）/ jnitrace（--init/--seed-dex/--arms）/ so_emulator emutls TLS 物化 / trace2smali（--sigs-dex，ART 校验三规则）/ verify_all V4 多 dex 并集；闭环 APK 真机确认；SKILL §8 族 2 入册
- **已毕业（P5 收割战役 + 第五战修复侧闭环，2026-12-26/27）**：无原包生产路径（dump 无有效信息时从运行进程收割方法体重建 donor）——P5-1 收割探针毕业（probe artmethod：特征扫描零指针链 + per-(arch,api) 布局表自证门 + data_ 指针 code_item 自洽收割，4927 体真机实证，SKILL 1.16.3）；P5-2 donor 重建器全链入册（bodies_to_donor 三重绑定门 + dexdoctor P12/P13 两项新病理 + StubSafe 引用审计/寄存器计划/平台 jar oracle 三件 + 探针拒因流/dup 全量发射/双判据自证门 + 冻结收割 SIGSTOP + autoheal 装机验证自动回流，SKILL 1.16.4）。九轮真机迭代战果：全类 dexopt verify 通过 + 5304 真体绑定 + 执行深入 MainActivity.onCreate 链；**第五战镜像供体路线闭环毕业（2026-12-27，SKILL 1.16.20–22）**——交互分级晚 dump 三轮收割 + ctor 墙合成六纪律 + entry 改写残留语义绕过，修复 APK 主功能页真实运行 60s 存活零崩溃（§0.5.6）；残余边界诚实入档：trampoline/entry 改写残留内存侧不可达 = 采集契约真实边界非工具缺口；未走路径的崩溃栈 = 下轮收割指针（T4 权限链，会话执行集=供体集）
- **其后**：轨道 B 工程化（qiling 适配 JNI 环境）、轨道 C 桌面化第二级（L3 桌面 mini-loader：Unicorn 模拟 linker + JNIEnv 桩）、L2/L3 主交付物化、多 Android 版本适配、evasion、指纹 diff 工具化、更多壳样本回归（修复管线的零样本泛化）、容器解密（低优先级增强）
- **永久不做**：MCP（社区 contrib）、经验传递机制（哲学级取消）、指纹库自动增长（显式配置 only）、`--baseline` 产品接口、真机/模拟器进验收链（桌面化拍板，2026-10——真机只做最终确认）

---

## 11. 术语表

| 术语 | 含义 |
|---|---|
| handoff / 剖析包 | 交付给下游的可续作工作区；第一阶段的 handoff 即剖析包（goal 作者的地图） |
| debt / 欠账 | 未完成方法的事实+难度信号+分类（blocked-solvable / out-of-scope）；正常产出，不是失败 |
| goal.json | 格式化目标（选择器 · 层级 · 轨道 · 停止条件），消费侧语义定位后产出，工具机械消费 |
| proposal | 外部 LLM 的回流包：清单 + 产物 + 测试对，过四层闸门 |
| 工作包 | next 打包的卡点外包单元：切片 + manifest + guidance |
| 闸门 | merge 的四层校验（语法格式 / 对账 / 语义 / 结果）；判定权在 Rust |
| 双锚 | 结构断言（Rust 可信侧）× 数值测试对（沙箱执行）——两锚永不同时依赖不可信层 |
| guidance | SKILL fence 里写给 LLM 的族知识（战术指引）；next 按目标注入工作包 |
| fence | SKILL.md 内的 TOML 代码块（info string: `toml profile`），可执行判断的容器 |
| installation-broken / unavailable | 自身组件损坏（拒绝运行）/ 外部能力缺席（降级标注）——严格二分 |
| 卡点外包 | 把智能缺口压缩成工作包交给外部 LLM 的循环模式；全流程唯一烧 token 处 |
| 语义等效还原 | 产出路径 `equivalent`：读机器码写功能等效实现，按成本比较选择；差分验证覆盖行为等价 |
| 桌面三重验收 | 终点标准（§2.1）：结构对账 + DEX 全量可解析 + 语义复原判定；装机降为可选增强档 |
| hunt / L2 参数空间搜索 | `exuvia hunt`：已知算法族（rc4/xor 流臂、aes-128-cbc-tail 块链容器臂）+ key × 未知密文段参数 → 全空间机械搜索；流臂判据链（zlib magic → inflate → DEX magic → 全表 parse）自决段长，容器臂链（trailer 锚点 → 结构判据 → 头块扫描 → 全表 parse）自决全部段参数；命中 = 机械事实（不销账），负事实按谓词族诚实落盘 |
| repack | 终点合成阶段：方法体 → DEX → 重组 → 自签 → 可运行 APK；四组件按三次法则生长（dexlib2 DexPool 标准布局重序列化已落地为 stubsafe/restore 阶段的序列化器） |
| repair / 修复管线 | 产品线 b（SKILL §7）：`exuvia repair` 单命令 dump→可运行 APK——doctor→clean→deweave→restore→stubsafe→surgery→zipalign→sign |
| 方法体来源 | 被壳抽取方法的还原载体：--dump（第三方 dump，生产主路径，多来源互补）/ --reference（原包，内部测试专用）/ StubSafe 契约兜底 / dex2c 源（JNI trace → smali） |
| StubSafe | 无来源时的兜底等义生成器（tools/dexlib/StubSafe.java）：native+框架生命周期名 = 壳抽取铁证 → 合成 invoke-super 契约体并清 native 位；框架载体类上的生命周期 nop 墙（抽取+nop 填充族孪生铁证）同样合成；其余 native 保留（合法 JNI 复用），非生命周期墙保留（可验证空操作）；兼作最终 DexPool 标准布局重序列化 |
| 五重验收门 | trackb/verify_all.py：V1 zip / V2 病理 P0–P11 / V3 dexlib2 严格反编译 / V4 内容残留·多 dex 并集 / V5 apksigtool 验签——ALL GREEN 才 ship |
| dex2c 翻译族 | 四代壳亚型：方法体被翻译为 JNI C++（常加 OLLVM 平坦化），原 Dalvik 不在包内；恢复 = JNI 语义 trace → smali 合成（第二战毕业，SKILL §8 族 2） |
| jnitrace / trace2smali | dex2c 恢复前后半：fake-Emulator JNI 调用序列追踪器（--init/--seed-dex/--arms）/ trace→smali 编译器（--sigs/--sigs-dex） |
| --seed-dex / --arms | jnitrace 自动化：`--seed-dex` 从任意 dump 扫描 clinit sput-object 目标并预置非空（设备真相，可推导）；`--arms`/`--arms-max` 枚举 token 空值守卫（CBZ/CBNZ——设备上环境相关的 JNI 结果）并按翻转集 BFS 递归 fork（v2：翻转臂上的新守卫继续翻，预算 = 翻转 trace 总数，去重 + 耗尽响亮报告） |
| emutls 契约仿真 | so_emulator 对 `__emutls_get_address`/`__cxa_thread_atexit` 的契约级模拟：TLS 编码字符串离线物化，不再依赖设备 |
| dexcontainer | 尾容器 dex 重建器（profile 驱动；per-dex sha1+adler oracle，不可能假阳性） |
| fidelity | dump 与参照的保真报告（L0–L6，L6=方法体指纹层；内部校准度量） |
| task.json 协议 | trackb/protocol.md v1.0：unpacker ↔ repairer ↔ agent 的交换格式；pending_decisions 由 agent 填答后续跑（exuvia_repair.py 为入口） |
| 零学习曲线 | 不依赖历史积累，性能从第一次即峰值 |
| 结构三次法则 | 新文件/目录/发行物需"同一需要出现三次"的实证 |
| 躯体 / 灵魂 / 接口 | 二进制（含内嵌 runner 与修复工具链）/ SKILL.md 单文件 / 三条协议数据流 |
| 轨道 A/B/C | 静态 / 模拟执行 / 定点动态 |
| L1/L2/L3 | 骨架 DEX / 伪代码还原 / 可重编译源码 |
| 技术族命名 | 按加固技术特征（而非厂商）命名指纹与 SOP |
| 一代壳~四代壳 | 整体加密 / 方法抽取 / 动态解密+SO混淆 / VMP·dex2c |

---

## 12. 给接手 Agent 的行为准则

1. **动手前**：读完本文档；对照第 8 节确认你要做的事不在"已推翻"清单里——每条都是数轮讨论（或真机事故）换来的结论。
2. **写代码时**：判断逻辑进 SKILL fence，不硬编码；每个判断写 audit trail；不确定就输出不确定度；**判定权永远在 Rust**。
3. **想加东西时**：参数过三次法则；**结构也过三次法则**（新文件/目录/发行物）；先问"这是不是接口或灵魂的变更"——是的话先改 SKILL.md 再写代码。
4. **想"优化"时**：对照第 7 节 ⚠️ 条目。如果你觉得某条原则"明显更好"，大概率它已经在第 8 节被推翻过一次。
5. **涉及 Python 时**：不发行（发行物是单二进制）、不判定（"通过"只有 Rust 有资格说）。两类内嵌 Python 语义不同：merge 闸门的沙箱 runner = stdin 喂入 `python3 -I` **零落盘**；修复管线的工具链 = `include_bytes!` 内嵌、运行时提取到 `<temp>/exuvia-repair/<hash>/`（幂等）——两者的共同点是不随发行物携带任何 Python 发行物。
6. **改 SKILL.md 时**：fixture 与版本锚点是活契约（tests/skill_doc.rs 三向锚定）——改示例先想 serde 类型，**升 SKILL_VERSION 必须同一 commit 改 src/version.rs**（漂移 = 每次 push 皆红，1e5b601 实证）。
7. **跨环境交付文件时**：二进制交付物（dump/产物/补丁附件）一律 tar.gz + SHA256SUMS——文本化管道会把 ≥0x80 字节污染为 U+FFFD（根因 #1，一次签名层冤案的教训）。
8. **修改本文档**：可以补充事实和进度；修改原则/决策日志需要人类维护者确认。
9. **交付给下一个 Agent 时**：更新本文档的"当前状态"，像 debt.json 一样诚实记录你做了什么、什么没做完、为什么。
