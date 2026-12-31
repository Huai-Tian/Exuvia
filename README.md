# Exuvia

[简体中文](README_ZH.md) | English | [AI collaboration doc](README_AGENT.md)

## 📖 What it is

**Exuvia** (蝉蜕 — the shed shell of a cicada) is a research tool for **Android packed-app recovery**: given a packed (hardened) APK and a memory dump, it produces an APK that **installs, launches and runs** — with the shell's protective markers removed and the application's method bodies restored.

The name is the thesis: what we care about is the *exuvia* — the shell left behind after the app molts out of it. It is built as a deterministic pipeline for AI agents, but every command works for a human at a terminal just as well.

> **Using an AI assistant for development on this project?** Read [README_AGENT.md](README_AGENT.md) first — it carries the project's counter-intuitive design decisions and hard red lines.

> **This tool is dual-use.** It exists to recover and study apps **you legitimately hold** — your own apps, or samples you are authorized to analyze. Using it to crack, pirate or redistribute someone else's software is misuse the author explicitly condemns.

## 🎯 Why this exists

Commercial Android packers (protectors) wrap an app in a self-defending shell: the real code is encrypted, extracted at runtime, or translated into native machine code. This is a legitimate industry — apps ship packed every day.

But the research side has a gap. Unpacking tools (third-party dumpers, FART, frida hooks) can pull a DEX out of a packed app's memory — and then it stops. Repairing that DEX back into an APK that actually launches is not an open pipeline anyone can run: it is **expert knowledge — scarce and expensive**, living in paid-service niches, with no public tooling for the people who legitimately need it. The shell's markers — the wrapper Application in the manifest, the stub dex, the native loader assets, the woven bytecode, the frozen native stubs — are still in the package, and the repaired result dies on install or on the first lifecycle call.

Exuvia closes that gap. It exists for the people who legitimately need it: security researchers analyzing hardened samples, engineers verifying how recoverable their own app's protection really is, educators teaching packer/antipacker adversarial engineering, and anyone studying how shells work from the inside.

Two boundaries define the project's spirit, and they are enforced in the code, not just the docs:

- **A recovery tool, not a patcher.** Exuvia restores or faithfully reproduces behavior; it does not tamper. An "always-true" signature bypass is permanently outside the feature surface — that line is also the legal boundary between research recovery and cracking.
- **Every validation sample is the author's own open-source application**, packed by the author. The repository distributes no sample binaries and publicly analyzes no third-party app.

## 🧭 How it works — the methodology

One pipeline, four lines of work, one doctrine: **family first**.

**1. Classify.** A packed app is dissected mechanically (`exuvia packed.apk`): what the package carries, where the payloads sit, what protects them. The shell is typed into a *technical family* — whole-file encryption, method-level extraction, JNI translation, runtime dex re-synthesis — never a vendor name. A standing precheck then routes every case into one of three repair lines: **structural repair** (the real dex is not in the package — donor grafting, woven-bytecode restoration, manifest surgery), the **immune gate** (the real dex ships intact alongside honest native machinery — everything is kept, nothing is cut), or **native transparency** (pure-Java obfuscation — the triage rules cover it with zero special handling).

**2. Collect.** Where plaintext only exists at runtime, a standalone collector lifts it out of the live process — shell-family agnostic by design. For lazy-decrypting shells (methods decrypt at first execution), the doctrine is **interaction-tiered harvesting**: scroll, walk the app's real flows, abuse its deep features, then dump — because *the set of methods a session executed is exactly the set a dump can carry*. For the hardest shapes there is also a kernel-write line: flipping the shell's own decision bits so lazy decryption materializes everything at once — designed, protocoled, and closed end-to-end on a live, fully-defended commercial shell.

**3. Repair.** `exuvia repair packed.apk dumped.dex -o out.apk` — dump triage and pathology healing → shell class cleaning → woven-bytecode restoration → method-body restoration from every body-carrying source (third-party dumps, traces, harvested mirrors) → contract-body synthesis for what no source carries → manifest surgery → zipalign → fresh v2 signing. Genuine intelligence gaps are compressed into work packages for an external LLM and settled back through four merge gates — verdicts are Rust's to say, never a model's.

**4. Synthesize — the road when no body exists.** Salvaging a real body is only one of three disposals. When no carrier holds a method's body, Exuvia synthesizes it: **contract bodies** for framework lifecycle callbacks (a minimal legal body that guarantees install + launch + no crash), **constructor synthesis** for wall constructors (parameter-to-field writes plus a legal super chain, built to ART-verifier rules), **JNI-trace synthesis** for the translation family (bodies rebuilt from recorded JNI call sequences), and **donor synthesis** hardening harvested fragments into graftable dex. When even synthesis is impossible, an evidence-proven no-op is bypassed instead. A synthesized body is a survival guarantee, never a semantics one — and the output JSON reports exactly what was synthesized, so the boundary is auditable.

**Honest boundaries, stated up front:** a synthesized contract body guarantees *survival* (install, launch, no crash), never business semantics — when no carrier holds a method's body, its logic is simply absent and the output JSON says so. Device-environment-derived keys, streamed assembly and full VMP semantics are recorded as honest debt instead of being pretended away.

**Replay-locked, battle-tested.** Every campaign against every protector shape ends the same way: its full judgment log is frozen into the repository as a golden sample, and the whole suite is replayed after any pipeline change — twenty battles' behavior cannot silently drift because a new target broke an old one. The full battle records live in [README_AGENT.md](README_AGENT.md) §0.5 and [CHANGELOG.md](CHANGELOG.md); the AI-facing operating manual (tools, contracts, disciplines) is [SKILL.md](SKILL.md).

## 🚀 Quick start

From a [Release](https://github.com/Huai-Tian/Exuvia/releases) — choose the executable for your platform and verify its SHA-256 against `SHA256SUMS.txt` (`sha256sum` on Linux, `Get-FileHash -Algorithm SHA256` on Windows). Or build from source with stable Rust (edition 2024):

```bash
cargo build --release
```

You need a system `python3` (sandbox executor; bound, never bundled — missing = the tool refuses to run) and, for the repair pipeline, user-side `java` + dexlib2 jars (`tools/dexlib/provision.sh` bootstraps them in one command).

```bash
# The most common path: repair a dump into a runnable APK
exuvia repair packed.apk dumped.dex -o restored.apk

# Dissect a packed app (zero tokens, pure mechanics)
exuvia packed.apk
```

Full command reference: [SKILL.md](SKILL.md) §1.

## ⚙️ Requirements

- **OS**: Windows x64 or Linux x64.
- **Build**: Rust stable (edition 2024).
- **Runtime**: system `python3`; `java` + dexlib2 jars for repair (sources ship in-repo; absent → the pipeline degrades honestly and reports it, never silently).
- **trackb/ toolkit** (31 tools: emulator, JNI tracer, synthesizers, replay lock — sources ship with the repo): heavy deps install user-side via pip; absence = annotation, never failure.

## ⚠️ Project status

Research-grade, v1.0. The repair pipeline is closed through twenty device-confirmed battles against real packed samples spanning two commercial protector vendors' full ecosystems plus in-house packers: nine protector shapes end-to-end (string encryption, dex-level VM, method-extraction shell, JNI translation, APK-level VM, control-flow obfuscation, renaming obfuscation, combined stack, resource-encryption live shell), three VM layers proven immune, one recovery **with no dump and no original reference**, one from **runtime-harvested memory mirrors alone**, and one collector campaign against a live, fully-defended commercial shell. Each campaign ended in a device-confirmed, runnable APK; each also ended with its residual debts honestly listed and its judgment replay-locked. Expect hostile inputs by default; run analysis on samples in an isolated environment.

## 🚫 Non-commercial statement

**How to read this section and the license together:** the AGPL-3.0 license grants *code rights* (copy, modify, redistribute, and their conditions); this statement expresses *the author's stance and the project's positioning*; responsibility for how any user applies the software rests with that user. The three are separate layers and do not contradict each other.

This project is initiated by the developer out of personal interest and for technical research purposes, and is **non-commercial** in nature:

- **Permanently free**: no paid features, memberships, subscriptions, or in-app purchases. All features are fully accessible to all users.
- **No sponsorship channels**: the author has never opened any sponsorship channel and accepts no financial donations — to maintain the project's neutrality.
- **Non-profit**: the project involves no commercial operations; the author derives no direct or indirect financial benefit from it.
- **Research-oriented**: the project is positioned for security research, packer adversarial research, software testing and education — a research tool for the community, not a commercial product. Any commercial use is the user's own initiative and is unrelated to this project.
- **License is AGPL-3.0-only — no commercial exceptions.** AGPL was chosen over GPL deliberately: it closes the "wrap it as a paid API without releasing the modifications" loophole. The author does not offer, and will not negotiate, dual licensing, commercial exceptions, or proprietary redistribution. Reselling this project for profit while ignoring AGPL obligations is copyright infringement.
- **Attribution and statement integrity (AGPL section 7(b) additional term):** redistributing this project (modified or not) requires preserving this non-commercial statement and the author's attribution; removing, altering, or obscuring it is a license violation. This is not a further restriction on AGPL rights — it is the notice-preservation channel AGPL itself provides (see LICENSE for the full terms).
- **Official channels only:** obtain this project only from this repository or other officially designated channels. Builds from any other source are unofficial, unverified, and used entirely at the downloader's own risk.

## ⚖️ Disclaimer

> **This tool is dual-use. It exists to recover and study apps you legitimately hold. Using it against software you do not own or are not authorized to analyze — to crack, pirate, or redistribute third-party applications — is misuse the author explicitly condemns.**

- **Purpose limitation:** this project is intended for security research, packer/protector adversarial research, auditing applications you own or are authorized to test, and educational purposes only. Do not use it for any illegal purpose, including but not limited to software piracy, cracking and redistributing third-party applications, or circumventing technical protection measures to infringe copyright.
- **Analyze only what you legitimately hold:** the user is responsible for having lawful access to any sample analyzed. This project does not target any specific hardening vendor — packers may be *identified* (industry practice), but fingerprints, SOPs and processors are named by technical family, never by vendor name, and community contributions are held to the same rule.
- **No vendor code:** this project contains and distributes no packer vendor's code, library, or SDK — shells are analyzed, never bundled; shell components in repair output are removed, not redistributed.
- **A recovery tool, not a patcher:** Exuvia restores or faithfully reproduces behavior; it does not tamper. Signature self-check logic is treated like any other logic and faithfully restored — an "always-true" patch is permanently outside the feature surface. That line is also the legal boundary between research recovery and cracking.
- **No telemetry, no backdoors:** Exuvia is a local, deterministic pipeline. It performs no network collection, no tracking, no remote reporting of any kind, and contains no backdoors or malicious functionality. What you analyze stays on your machine.
- **Validation corpus provenance:** every validation sample is the author's own open-source application, packed by the author; the repository distributes no sample binaries and publicly analyzes no third-party app. The comparison logic is public (`ci/verify/`); the samples stay private.
- **Community contributions:** issues, suggestions and code contributed by community members reflect their authors' views, not the author's; the author does not endorse any contributor's use of the project and is not responsible for it. The vendor-neutral naming rule and every clause of this disclaimer bind contributions equally.
- **Jurisdiction warning — not legal advice:** unpacking and repackaging may violate the terms of service of third-party software and the laws of your jurisdiction; the legality of reverse engineering differs across jurisdictions and changes over time. This disclaimer does not constitute legal advice. The developer and contributors are **not responsible for any legal liabilities or other consequences** arising from such use.
- **Research quality:** the pipeline is research-grade and validated against real packed samples plus synthetic fixtures; results may be incomplete (the debt list is a deliverable, not a failure). Run analysis in an appropriate isolated environment.
- **No warranty:** this software is provided under the terms of its license, **without any express or implied warranties**, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement.
- **Limitation of liability:** to the fullest extent permitted by applicable law, **in no event shall the author or contributors be liable** for any direct, indirect, incidental, special, or consequential damages arising out of or in connection with the use or inability to use this software, even if advised of the possibility of such damages.
- **User responsibility:** users assume all legal responsibilities arising from the use of this project.
- **Final interpretation:** the final interpretation of this disclaimer belongs to the author of this project.

## 💬 Contact

You are welcome to submit issues, suggestions, and bug reports via GitHub Issues.

## ⭐ Support the project

If this project is helpful to you, or if you recognize its value in technical research, consider giving it a ⭐ on GitHub. Your support helps more people discover the project, and lets the author feel the significance of continued maintenance. Thank you.
