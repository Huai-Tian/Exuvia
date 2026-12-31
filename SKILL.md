# SKILL — Exuvia

Exuvia: deterministic Android unpacking + repair pipeline. Two product lines in one binary: (a) `exuvia packed.apk` → dissection handoff (L1 skeleton + debt + evidence), zero LLM tokens; (b) `exuvia repair` → one-command dump-to-runnable-APK repair (§7). Extraction doctrine is dual-engine (§9): the static engine keeps reconnaissance and repair; the dynamic engine — a standalone collector binary, never part of this one — does shell-agnostic runtime extraction, coupled to exuvia only by versioned contracts (§10). §3/§4/§10 are format DRAFT v0 (maintainer audits fields); fixtures here are the source of truth for serde types.

## 1. Actions

**NEW-SAMPLE TRIAGE SOP（新样本从零到毕业；五战沉淀的路线决策，Battle-5 定稿）** — face a fresh packed APK in this order:

1. **Recon & type**: run the dissection handoff (`exuvia <packed.apk>` → `REPORT.json` + `debt.json`); classify against the profile-fence families (§8) — the family decides the road, and family guidance injected in work packages outranks general intuition.
2. **Route by family**: wholefile-encrypt → `exuvia hunt` container decryption (fence recipe 1); dex2c-translate → jnitrace + trace2smali desktop synthesis (recipe 2); **extract+nop-fill lazy-decrypt → the dump-donor road below** (Battle-5 discipline; P5-1 ArtMethod harvesting is the complementary channel — mirror-dump carries whole trees, ArtMethod harvest carries scattered bodies without idx→name mapping); extract-rebuild-b2 → collector-contract recipe derivation (recipe 3).
3. **Dump-donor road (lazy-decrypt families; the session-executed set = the donor set — a dump at rest is wall-rich, each dump's true-body set is exactly what the SESSION executed)**: early dump as baseline → **interaction-tiered late dumps** (T1 heavy scrolling wakes gesture lambdas → T2 the app's primary flow wakes the tap/recompose chain → T3 deep-feature abuse — refresh buttons that restart full subsystems, panels, dialogs, long polling — wakes the detection/business chains) → strip stale `debug_info_off` after cross-validating code_offs early-vs-late (smali-tree route only; ART never reads it) → baksmali → union-merge (latest tier as base, older as insurance; a method where ANY side is true wins) → residual-wall audit (covdebt) → **three-way disposal: SALVAGE → SYNTHESIZE → BYPASS, evidence-routed** (the merge wall-predicate pitfalls, the disposal disciplines and the ctor synthesis rules live in §7 — single source) → rebuild → device closed-loop.
4. **Crash-driven loop**: install → walk an un-walked path → the crash stack IS the next harvest pointer (an unwalked path was never decrypted — structural, not a method gap) → targeted interaction dump → rebuild; iterate until the proposition's target paths run green. Every round buys only the session-executed set — coverage comes from interaction, never from waiting.
5. **Graduation gate**: verify_all V1–V5 ALL GREEN → device closed-loop (target features truly running + survival + zero crash, verify_device) → precedents into THIS file (battle scripts are rewritten per-sample from the precedents — sample-named artifacts are never toolified; the fix_ctor_walls.py→v2 evolution inside Battle-5 is the pattern live).

Honest boundaries, stated up front: entry-point-rewritten residue never salvages (synthesize-or-bypass, evidence-routed); a contract body is a survival guarantee, never a semantics one; full-feature restoration is unbounded repetition of one loop — **define the proposition before the campaign (axe feasibility vs felling the tree) and close out deliberately.**

0. REPAIR (independent of the outsourcing loop): `exuvia repair <packed.apk> [dumped.dex]... -o <out.apk> [--dump <dex>]... [--extra-dex <dex>]... [--from-handoff]` — §7. Skip this loop entirely. `--from-handoff` is the loop's EXIT: gate products feed repair directly.
1. READ `handoff/REPORT.json` + `debt.json` (§2)
2. WRITE `goal.json` (§3) — semantic targeting is yours; the tool executes formatted targets only
3. SUBMIT proposal package (§4); on rejection: read error → patch → resubmit (§5)

Hard limits: never modify `workspace/`; never claim debt ids outside your work package; never submit prose where an executable artifact is required.
Work packages may inject family guidance — follow it first; it outranks general intuition.

## 2. Handoff

`REPORT.json` (machine index; CI fixture):

```json
{
  "$schema": "exuvia.report",
  "handoff_version": 1,
  "apk": { "sha256": "…", "size_bytes": 0 },
  "fingerprint": { "matched": false, "family": null, "confidence": null },
  "inventory": {
    "dex": [{ "name": "classes.dex", "size_bytes": 0, "magic_ok": true, "parse_ok": true }],
    "so": [{ "name": "lib/arm64-v8a/libtest.so", "abi": "arm64-v8a", "size_bytes": 0 }],
    "assets": [{ "name": "assets/payload.bin", "size_bytes": 0, "entropy": 7.941 }],
    "android_manifest_present": true,
    "other_entries": 0
  },
  "debt": { "total": 1, "blocked_solvable": 1, "out_of_scope": 0 },
  "unavailable": []
}
```

`debt.json` (entry list; CI fixture):

```json
{
  "$schema": "exuvia.debt",
  "handoff_version": 1,
  "entries": [
    {
      "debt_id": "debt-0001",
      "kind": "method-native-stub",
      "method": { "class": "com.example.LoginManager", "name": "sign", "descriptor": "(Landroid/content/Context;[B)[B" },
      "status": "blocked-solvable",
      "facts": [
        "native stub — body outside DEX (access_flags ACC_NATIVE)",
        "symbol Java_com.example.LoginManager_sign → lib/arm64-v8a/libtest.so (dynsym, st_value=0x1204, st_size=64)"
      ],
      "evidence": ["evidence/debt-0001/"],
      "attempts": 0
    },
    {
      "debt_id": "debt-0002",
      "kind": "encrypted-payload",
      "method": null,
      "status": "blocked-solvable",
      "facts": [
        "claimed-DEX file classes.dex with non-DEX magic (encrypted or renamed payload — mechanical fact)",
        "decrypt-routine candidate JNI_OnLoad → lib/arm64-v8a/libtest.so (dynsym, st_value=0x300, st_size=32) — mechanical locator",
        "init_array: 2 entries at file_offset 0x1180 in lib/arm64-v8a/libtest.so — decrypt-routine candidates, mechanical locator"
      ],
      "evidence": ["evidence/debt-0002/"],
      "attempts": 0
    }
  ]
}
```

- `kind` routes the entry shape: `method-native-stub` (method facts + so symbol slices) vs `encrypted-payload` (hidden original-code container; three mechanical sources — a claimed-DEX file whose bytes are not DEX, auto-generated for every DEX with `magic_ok=false` or `parse_ok=false`; a plaintext DEX found inside any ELF by magic scan, sliced whole as evidence; an assets-resident ELF where the scan found nothing — the shell-engine form, negative fact from absence). ELFs under `assets/` are inventoried as `so` too (ABI from e_machine), so stub symbols may hit shell libraries there. dynsym and init_array are read from PT_DYNAMIC first (the runtime view — a shell can strip the section-header table, not the dynamic segment the linker needs), with the section-header path as fallback; every ELF64 exports its defined symbol names as raw facts (no architecture filter — symbol tables are format facts). No entropy thresholds anywhere; nearby asset entropies are raw facts.
- `attempts` counts rejected proposals for this entry (merge gate increments on rejection; read it before retrying).

`workpackage.json` (output of `exuvia next --goal`; scope-gate source; CI fixture):

```json
{
  "$schema": "exuvia.workpackage",
  "goal_sha256": "sha256:…",
  "handoff_version": 1,
  "accepts_equivalent": true,
  "tracks": ["A", "B"],
  "guidance": [
    "RAW: work on the original objects themselves (apk entries, native libraries — paths appear in facts and evidence references). Slices are coordinates, not the working set.",
    "TOOLKIT: trackb/ ships with the product — disasm.py (full-arch disassembly streams, PT_DYNAMIC view survives stripped section headers), so_emulator.py (black-box execution with JNI/world semantics, --fs file bridge, --sig-file/--utf8-file feeding channels for signature-derived key chains, emutls contract emulation materializing TLS-built strings offline), sigx.py (APK signing-chain certificate extractor; feeds --sig-file), sm4recon.py (GB/T 32907 SM4: CFB decrypt/encrypt, material-lattice/zlib/dex full-offset scan, textbook rkexp), crypto_recon.py (entropy / ecb / aes / rc4 / hash / dxor recon), elfrecon.py (embedded-ELF recovery), dexcontainer.py (profile-driven tail-container dex rebuild, per-dex sha1+adler oracle), jnitrace.py (JNI-semantics tracer on the emulator world: --init runtime warm-up, --seed-dex clinit static-field seeding, --arms null-guard dual-arm enumeration), trace2smali.py (trace-to-smali synthesis, --sigs-dex descriptor import from hollow stubs), fidelity.py (dump-vs-reference fidelity report, L0–L6: L6 body fingerprints — identical = strong, mismatch = WEAK (pool reindexing repacks are byte-different, symbol-identical — confirm with a disassembly diff), dump-side stub vs ref-side body = the method-level extraction signature; per-sub-list idx-diff chains, real-039 verified), verify_device.py (the gate after the five: on-device final acceptance — install -r, cold launch, settle-window liveness probe, screenshot evidence, FATAL-block crash sweep; loud exit codes, one JSON verdict; live-fire PASS on the 2026-12-25 tosks self-repair); the binary itself carries `exuvia hunt` (L2 parameter-space search: when facts establish the cipher family + key, it mechanically recovers the ciphertext segment coordinates — variant RC4 via --rc4-stride/--rc4-seed/--rc4-jbias, AES-128-CBC tail containers via --aes-cbc/--aes-iv (trailer anchor, header-block length scan-verified, sub-containers walked); a hit hands you the decrypt inputs, a negative fact rules out the scanned parameter space). Tools answer your NEXT question; static artifacts only answer the designer's questions.",
    "COORDINATES: evidence slices are entry coordinates. Deep work = tools over raw objects, starting from those coordinates.",
    "RE-ANALYZE LOOP: when a claim settles and a recovered DEX lands (workspace/<debt_id>/recovered.dex), run `exuvia analyze --dex` over it — packers layer their defenses (shell → strings → methods → VMP); each settled debt reveals the next layer's debt map. The handoff map is a per-layer sequence, not a one-shot census."
  ],
  "allowed_debt": ["debt-0001"],
  "entries": [
    {
      "debt_id": "debt-0001",
      "kind": "method-native-stub",
      "method": { "class": "com.example.LoginManager", "name": "sign", "descriptor": "(Landroid/content/Context;[B)[B" },
      "status": "blocked-solvable",
      "facts": [
        "native stub — body outside DEX (access_flags ACC_NATIVE)",
        "symbol Java_com.example.LoginManager_sign → lib/arm64-v8a/libtest.so (dynsym, st_value=0x1204, st_size=64)"
      ],
      "evidence": ["evidence/debt-0001/"],
      "attempts": 0
    }
  ]
}
```

- `allowed_debt` is the scope-gate source: your proposal may only claim these debt ids.
- `guidance` has a fixed four-entry toolkit form (RAW / TOOLKIT / COORDINATES / RE-ANALYZE LOOP — the product's role: pre-analyzer + analyzer + toolkit), followed by fence family knowledge when matched. Family entries outrank general intuition; the fixed four describe HOW to work, not WHAT to conclude.

`evidence/<debt_id>/` (sliced bytes per debt entry; CI fixture):

```json
{
  "$schema": "exuvia.evidence",
  "debt_id": "debt-0001",
  "slices": [
    {
      "name": "lib-arm64-v8a-libtest.so--Java_com_example_LoginManager_sign",
      "source": "lib/arm64-v8a/libtest.so",
      "symbol": "Java_com_example_LoginManager_sign",
      "st_value": 4612,
      "st_size": 64,
      "file_offset": 4628,
      "slice_sha256": "sha256:…"
    }
  ]
}
```

- Each `slices[]` entry is a file `<name>.bin` beside `manifest.json` — the sliced bytes; verify `slice_sha256` before trusting them. A debt may carry several slices (multiple symbol hits, payload-head samples, decrypt-routine candidate bodies); multiple hits never overwrite each other.
- `encrypted-payload` slices carry `symbol`/`st_value`/`st_size` as `null`; `source` is the APK-internal path, `file_offset` the slice start within it. Claimed-DEX files are sliced from byte 0 (first 65536 bytes; the total size is in the facts).

- `fingerprint.matched = false` → unknown-family full exploration. Normal, not an error; it is the default while the fence defines no fingerprint.
- `dex[].magic_ok` false or `parse_ok` false → encrypted/corrupt DEX (hostile-input normal): no method facts from that file; it becomes an `encrypted-payload` debt entry automatically, so the decrypt work enters the outsourcing loop; a high-entropy asset beside it is the classic packer shape.
- `assets[].entropy` = Shannon bits/byte (0..8), a raw measurement — no thresholds applied, interpretation is yours.
- `unavailable[]` → absent external capabilities; related levels annotated, nothing fails.
- `workspace/` L1 skeleton is jadx-compatible — if structure/navigation alone answers the task, read it and stop. A `recovered` claim whose output has DEX shape is archived as `workspace/<debt_id>/recovered.dex` on merge (open it in jadx directly). Onion loop: re-run `exuvia analyze --dex workspace/<debt_id>/recovered.dex` over it — packers layer their defenses; the next layer's debt map is a new handoff, and its debts go through this same loop.
- `exuvia hunt` (L2 parameter-space search; desktop-only runtime-fact acquisition — no device/emulator anywhere in the loop): when your facts establish the cipher family AND the key (e.g. an RC4 key confirmed in read-only data), run `exuvia hunt --carrier <slice or raw object> --rc4 <hex> [--xor <hex>]`. Variant PRGA parameters (stride/seed/jbias — e.g. Battle-1's stride=2, seed=3:5, jbias=1) go via `--rc4-stride/--rc4-seed/--rc4-jbias`; they widen the scanned algorithm space, they are not vendor special-casing. It scans the full offset space under a keystream-zero-aligned model; segment length is self-decided by the mechanical chain (RFC 1950 zlib header check → inflate → DEX magic → full-table parse). A hit gives you exact ciphertext coordinates (`hunt/hits/<n>.dex` is the recovered payload) — your proposal then TRANSCRIBES the decrypt (algorithm + key + segment coordinates), no exploration left. A negative fact is honest: it rules out the scanned parameter space and points at what remains (deeper key derivation — signature-chain material via trackb/sigx.py + so_emulator.py --sig-file/--utf8-file, or variants outside the parameter space — your arena). hunt never settles debt itself; the merge gate stays the sole judge.
- `exuvia hunt` block-chaining arm (aes-128-cbc-tail predicate, profile aes128cbc-tail-v1 — Battle-2 earned family knowledge): when facts establish the tail-container layout AND the 16-byte key/IV (typically shell .so rodata), run `exuvia hunt --carrier <classes.dex> --aes-cbc <key hex|ascii16> --aes-iv <iv hex|ascii16> [--aes-xor-prefix 0x70 --aes-xor-key 0x66]`. The chain is fully self-deciding: the trailer's last-4-byte big-endian value IS the container start (full-range anchor scan as fallback for sliced carriers); the header-block length is scan-verified (PKCS#7 validity → fragment consistency → dex::parse final verdict, family default 0x210 tried first); sub-containers are walked by their length prefixes (payload magic raw first, then XOR-prefix strip with the family defaults). Hits cover dex#1 AND every embedded sub-dex — byte-identical to trackb/dexcontainer.py's rebuild (Rust/Python dual implementation, per-dex sha1+adler oracle on the Python side, dex::parse on the Rust side). The debt that feeds this arm is mechanical: a parse-healthy classes*.dex whose declared file_size exceeds its data-section end (data_off+data_size) by ≥0x70 books an encrypted-payload debt with the tail's head sliced as the carrier coordinate — both battle families share this shape.
- **现场录像** (`so_emulator.py --record FILE`, maintainer ruling 2026-12-25 "要做" — the pipeline's own evidence form, not a plea): every emulation run — success OR crash — writes argv + full result JSON (events, logcat-bridge shell narration, crash registers, dumps index) as one evidence slice. Drop the file in the debt's evidence dir, register its sha256 in the evidence manifest, and the workpackage pipeline carries the live scene to you (the analyzing LLM). The recording IS the runtime half of the story a static slice cannot tell: what the shell did, what it logged, where it died. Read `argv` first (it reproduces the scene), then `result.svc_events` (shell narration via the logcat bridge), then the crash `regs` when present.
- debt entry = facts + difficulty signals, no cost estimates (you price tokens):
  - `status = blocked-solvable` → your arena; `out-of-scope` → spend nothing;
  - `jni_calls` high → JNI idiom lens; `vm_handlers` high → VMP, weigh out-of-scope (§6 step 2) first; `opcode_entropy` high without vm_handlers → control-flow obfuscation, tractable;
  - thresholds live in the fence (§8).
- Two output paths per debt entry, chosen by cost comparison (yours, from the facts above): `recovered` (restore original bytes) vs `equivalent` (read the L2 decompilation of the native code, write a functionally equivalent implementation). When recovery cost far exceeds equivalent-implementation cost, take the `equivalent` path — but only if `accepts_equivalent` is set in the goal (§3).
- `attempts.log`: read before attempting. A path that died twice is dead. Rejected proposals increment `attempts` on every claimed debt that exists in the handoff.

## 3. goal.json — DRAFT v0

Every field machine-decidable. Categories are named lookup tables defined in the fence (§8).

| Field | Semantics |
|---|---|
| `$schema` | literal `"exuvia.goal"` |
| `goal_version` | `1` |
| `targets[].kind` | `"method"`, `"category"` or `"payload"` |
| `targets[].class` / `.method` | exact match, names as they appear in debt.json |
| `targets[].profile` | category name defined in the fence |
| `levels.default` | `"L1"` / `"L2"` / `"L3"` |
| `tracks` | subset of `["A","B","C"]` |
| `accepts_equivalent` | bool, default `false` — if true, debt may be cleared by a `kind = "equivalent"` proposal (§4) |
| `stop` | `"targets-satisfied"` — targets cleared, a fact not a promise |

`kind = "payload"` selects every auto-generated `encrypted-payload` debt entry (claimed-DEX files whose bytes are not DEX). Semantic targeting of which file is the payload stays with the goal author; the tool only matches the mechanical fact.

Example (CI fixture):

```json
{
  "$schema": "exuvia.goal",
  "goal_version": 1,
  "targets": [
    { "kind": "method", "class": "com.example.LoginManager", "method": "sign" },
    { "kind": "category", "profile": "network-entrypoints" },
    { "kind": "payload" }
  ],
  "levels": { "default": "L2" },
  "tracks": ["A", "B"],
  "accepts_equivalent": true,
  "stop": "targets-satisfied"
}
```

Natural language in targets is rejected.

## 4. Proposal package — DRAFT v0

Structure: `proposal.json` (manifest) + `artifacts/` + `tests/`. Rules:

- claims limited to work-package debt ids (scope gate);
- `claims[].kind` routes gate validation: `"recovered"` → structural assertion (legal DEX, magic, class-count reconciliation) × byte-level tests; `"equivalent"` → behavioral differential tests only; an `equivalent` claim against a goal without `accepts_equivalent` is rejected at the scope layer;
- artifacts: pure functions, bytes → bytes, no I/O / network / global state; sandbox enforces an import whitelist;
- test pairs: for `recovered`, expected values from independent format facts (DEX magic = `"dex\n035\0"`), never from your own algorithm's output; for `equivalent`, expected values derived from reading the L2 decompilation of the native code — the differential proves behavior on covered cases, not full equivalence;
- artifact hashes byte-exact; hash before submitting;
- no timestamps or machine names — identical content must produce identical bytes.

Example (CI fixture):

```json
{
  "$schema": "exuvia.proposal",
  "proposal_version": 1,
  "claims": [
    {
      "debt_id": "debt-0f3a",
      "kind": "recovered",
      "artifact": "artifacts/decrypt_a3f9.py",
      "entry": "decrypt",
      "tests": [{ "input": "tests/slice-a3f9.in", "expected": "tests/slice-a3f9.out" }]
    }
  ],
  "artifact_hashes": {
    "artifacts/decrypt_a3f9.py": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "generator": "<agent-identifier>"
}
```

## 5. Merge gate

Layers: syntax/format (serde, unknown fields rejected) → scope + hash reconciliation (including `accepts_equivalent` check for `kind = "equivalent"` claims) → semantic, routed by `kind`: structural assertion Rust-side × byte tests (`recovered`) or behavioral differential (`equivalent`) → verdict.
Rejection = `error code + detail + hint` on stderr, exit 1. The hint outranks intuition.

Documented error codes (this set is authoritative; do not rely on others):

| code | layer | meaning |
|---|---|---|
| `E_JSON` / `E_SCHEMA` / `E_VERSION` | ① | manifest parse failed / wrong `$schema` / unsupported version |
| `E_SCOPE_SOURCE` | ② | workpackage.json missing or unreadable (re-run `next`) |
| `E_SCOPE` / `E_DUPLICATE_CLAIM` | ② | debt id outside `allowed_debt` / claimed twice |
| `E_EQUIV_NOT_ACCEPTED` | ② | `equivalent` claim while goal lacks `accepts_equivalent` |
| `E_HASH_MISMATCH` | ② | artifact bytes ≠ declared hash |
| `E_MISSING_FILE` | ② | artifact or test file absent |
| `E_IMPORT_BLOCKED` | ② | import outside the sandbox whitelist |
| `E_SANDBOX_TIMEOUT` / `E_SANDBOX` | ③ | soft timeout (CPU rlimit is the hard backstop) / execution failure |
| `E_OUTPUT_MISMATCH` | ③ | output ≠ expected test value |
| `E_STRUCT_INVALID` | ③ | output has DEX shape but fails structural parse (Rust-side anchor) |
| `E_READ` / `E_IO` / `E_INTERNAL_STATE` | — | tool-side I/O or handoff state inconsistency |

## 6. Escalation

1. Re-read work-package guidance + attempts.log for this debt id.
2. Signals indicate out-of-scope (vm_handlers high, device-bound key, network payload) → conclude without a proposal; report. Exit.
3. Recovery cost far exceeds equivalent-implementation cost (heavy VMP, aggressive control-flow) → switch to the `equivalent` path (§2), requires `accepts_equivalent` in the goal; goal not set → reorder `targets` next round with it set, or report the trade-off to the user.
4. Need a prerequisite (adjacent method, key derivation) → reorder `targets` next round.
5. Rejected twice → hint holds the reason; one more fix with a different approach. A third identical approach is waste.
6. Still stuck → attempts.log-grade note: tried / why failed / next. Honest debt is a valid deliverable.

## 7. Repair pipeline (`exuvia repair`)

The industry gap this closes: dumpers (third-party services, FART, frida hooks) produce DEX, but repairing the APK so the dumped DEX actually LAUNCHES is scarce, expensive expert knowledge — a paid-service niche, not an open pipeline — and the shell's markers (wrapper Application in the manifest, stub dex, native loader assets, woven bytecode, frozen native stubs) are still in the APK. `exuvia repair` removes the shell's protection and rebuilds an installable, v2-signed APK in one command:

```bash
exuvia repair packed.apk [dumped.dex]... -o restored.apk \
  [--dump third_party_dump.dex]... [--extra-dex gate_product.dex]... \
  [--reference original_classes.dex] [--from-handoff] [--allow-hollow]
```

**Ship channels — three dex roles, not interchangeable** (choosing wrong silently drops code from the output APK): the positional `dumped.dex` is triaged (doctor → clean → deweave) and repacked as `classes.dex`; `--dump <dex>` is a restore SOURCE ONLY — read for method bodies, never ships; `--extra-dex <dex>` (repeatable, order preserved) ships AS-IS as `classes2.dex..classesN.dex` with NO re-serialization — the channel for unpack-stage gate products (e.g. a merge-gate-passed `recovered.dex` / hunt hit) and any complete healthy dex that must reach the output byte-exact. A whole dex that only carries classes absent from the positional dump (the dex2c family's tail-container sub-dex is the case on record: sole `MainActivity` carrier) ships via `--extra-dex`; routing it to `--dump` produces an APK that installs but cannot launch.

**Source channel — `--from-handoff`** (closes the unpack→repair loop, no manual file plumbing): collects every merge-gate product `handoff/workspace/*/recovered.dex` (presence there means the four-layer gate passed, §5) straight into the ship channels. Rules, in order: sha256-dedup against the explicit channels — a gate product already given as positional or `--extra-dex` never ships twice; explicit positionals present → every collected dex appends to `--extra-dex` in debt_id order (gate products ship as-is, never re-triaged); no explicit positional → the LARGEST collected dex promotes to the positional (doctor triage, repacked as classes.dex — the main-dex heuristic: the dex carrying the app's entry classes dwarfs the sub-dexes) and the rest append to `--extra-dex`; no positional AND nothing collected → structured error naming both channels. The one-command form: `exuvia repair packed.apk --from-handoff -o restored.apk` — gate products to a signed APK.

**Completeness precondition (device-earned, tosks 2026-10-22)**: whatever ships must be BODY-COMPLETE for every class the runtime touches. A raw container-recovered dex whose methods are still `native` hollow stubs is NOT shippable as-is — after surgery the shell runtime (`StubApp` + `assets/lib*.so` carrying the translated JNI bodies) is gone, and ART dies with `UnsatisfiedLinkError` on the first lifecycle call. Family-2 translated classes must first pass through the dex2c source (jnitrace → trace2smali synthesis, below); only the synthesized, all-Dalvik dex goes to `--extra-dex`. Container recovery hands you the class/method skeleton and the untranslated classes — the translated bodies come from the trace, never from the container.

**Hollow auto-fill (the precondition's machine execution)**: repair enforces the precondition itself — every ship-channel dex is scanned, and a `native` method whose name sits in StubSafe's framework-lifecycle table marks the dex as a hollow-stub carrier (the family-2 shape: a legal native lifecycle override cannot exist — the template-method contract requires the super chain). Unless `--allow-hollow` (escape hatch for triage/debug — the stub ships and dies on the first lifecycle call), repair picks the shell .so from the packed APK (`assets/*.so`, ELF64 AArch64, largest — `lib/` carries the app's legal JNI and is never selected) and runs the embedded four-step fill (hollowfill.py: static JNINativeMethod-table locate → jnitrace → trace2smali → baksmali/splice/smali reassembly), seeding jnitrace with the other ship dexes (`--seed-dex`); the filled dex replaces the hollow one in its channel, order preserved. The fill set is ALL native methods of the dex — the family translates whole classes, and filling only lifecycle names leaves the next crash point. Missing deps (unicorn / dexlib2) or a locate failure = a structured error naming every suspect method — never a silent hollow ship. Output JSON gains `hollow_filled`.

Stages (all embedded in the binary; output JSON reports counts per stage):

| Stage | Tool | What it does |
|---|---|---|
| doctor | dexdoctor | triage & heal dump pathologies (sabotaged checksums, wiped map_off, page padding, map section anomalies P0–P11) |
| clean | dexclean | drop shell/foreign class_defs (reachability from manifest components; R8-obfuscation aware) |
| deweave | deweave | restore shell-woven bytecode in place (bridge invokes → the framework calls they replaced; probes → nops) |
| restore | dexlib2 Restore | merge method bodies for shell-extracted stubs (native+no-code), nop-wall bodies (extraction+nop-fill family) and pure forwarding shells (the family's gutted-callback shape: exactly one invoke + one return, optional move-result plumbing) from every source that carries them (§ sources below); donor admissibility is by INFORMATION, not shape (finding #11 + E1): every implemented source body is indexed — wall-shaped ones included (E1 Chrysalis 判例 2026-12-29: a lone `return-object p0` is a wall by SHAPE but the truth by CONTENT — indexing it out shipped the packer's const-0 null feed and Compose died on the null at attach); at graft time an instruction-identical source body is skipped (grafting it would only fake the count), a source body whose references dangle against the shippable-class universe + boot classpath is rejected (a packer bridge call must never be imported — better an honest wall than a NoSuchMethodError), and a wall-shaped donor fills ONLY wall targets — never a forwarding shell (would delete a live invoke) nor a no-body native stub (would clobber a legal JNI declaration); shell-SHAPED one-line delegates donate freely — a wall target is already proof of extraction |
| stubsafe | dexlib2 StubSafe | synthesize contract-equivalent bodies for lethal stubs no source could fill (native lifecycle stubs; nop-wall lifecycle bodies on framework-carrier classes; nop-wall CONSTRUCTORS — a wall `<init>` never verifies: "Constructor returning without calling superclass constructor" is a load-time VerifyError shell-free, so the minimal legal `this()/super()` + `return-void` body is synthesized); final standard-layout re-serialization |
| surgery | axmltool+repair | remove `<application android:name="WRAPPER">`, strip shell asset entries, swap classes.dex |
| sign | sign2 | fresh APK v2 signature (RSASSA-PKCS1+SHA2-256) + zipalign semantics (4-byte aligned entries, resources.arsc STORED) |

**Method-body sources, in order** (shell extraction freezes methods as `native + no code_item` — the body lived in the runtime hook; once the shell is gone such a stub dies with UnsatisfiedLinkError):

- `--dump <dex>` (repeatable) — third-party dumps / earlier unpack-stage output. THE PRODUCTION PATH: a dump taken at the right moment carries decrypted bodies; several dumps are complementary (each source is tried; any source carrying a body wins).
- `--reference <dex>` — the unpacked original. INTERNAL TESTING ONLY (production has no original; same merge mechanism as `--dump`).
- no source — StubSafe fallback: `native + framework-lifecycle name` is the shell's tell (a legal native lifecycle override cannot exist — the template-method contract requires the super chain). The extraction+nop-fill family (爱加密-style) leaves the twin tell: a LEGAL code_item whose body is a zero wall (instructions exclusively nops / zero-literal consts / returns, ≥1 return — nop padding NOT required, finding #12: a getter-sized carve is a bare zero-return stub with no nop at all; a genuine zero-shaped body is donor-decidable — identical-skip keeps it byte-exact — and donorless it verifies and stays). A residual try table does not disqualify, this family guts handler code to nops too. StubSafe synthesizes the contract-equivalent minimal body (`invoke-super {pN}, Super.sameSignature` + return, ACC_NATIVE cleared) for native lifecycle stubs AND for nop-wall lifecycle bodies on framework-carrier classes (the superclass chain must reach an external non-`Object` ancestor — a lifecycle NAME on a POJO is not the tell, and delegating there would reference a nonexistent super). Everything else native is KEPT — a legal JNI declaration backed by a `.so` still in the APK is a necessary, side-effect-free leftover we reuse rather than re-invent; non-lifecycle nop walls are likewise kept — with ONE exception: the nop-wall constructor. A wall `<init>` returns without calling any this/super constructor, which the ART verifier rejects outright ("[0x0] Constructor returning without calling superclass constructor") — in the packed app the wall is invisible (the shell re-materializes the body before class load, so verification only ever sees the real body), but shell-free it is a load-time VerifyError landmine, and dexopt's rejection cascades to every subclass. StubSafe synthesizes the minimal legal body for it (`invoke-direct {p0, dummy...}` + `return-void`): prefer a REAL sibling ctor (this-call reuses the original init sequence), else the cheapest accessible ctor found by walking the direct-superclass chain (the ref always names the DIRECT super — resolution walks up on its own; an in-dex super that declares no ctor is legal, Object terminates every chain; a level whose ctors are all too wide for the register plan does not end the search), else the cheapest dex-wide invoke-site reference to an external super's `<init>` (signature proven to exist on-device), else an assumed no-arg super call logged loudly as `ctor-stub-assumed-noarg` (always right for system-instantiated component classes; never worse than the wall it replaces). Dummies are zero/null consts; registers: 35c with fresh locals when ≤5 words, else 3rc over p0..p0+k overwriting the stub's own unused params. Other kept walls verify as no-ops — only a body-carrying source truly refills them (the coverage-debt loop, covdebt/fart_plan/fart_sweep, is exactly that source factory; covdebt counts synthesized ctor stubs in a separate `ctor_stub` bucket so they exit the debt list without inflating `real`).
- dex2c-translate source (trackb/jnitrace.py + trackb/trace2smali.py) — for the translate-to-JNI family (§8 family 2): the body exists as JNI C++ in the shell .so, so it IS recoverable without any dump. jnitrace runs the native function under the trackb emulator against a fake JNIEnv and records the JNI call sequence (= the original method's behavioral skeleton); trace2smali compiles that sequence into a straight-line smali body, spliced over the hollow stub. Operator knowledge is automated: `--init` warms the runtime first (DT_INIT_ARRAY + JNI_OnLoad — runtime-built strings/globals); `--seed-dex` scans any dump for `<clinit>` sput-object targets and pre-seeds those static object fields non-null (the device truth for such fields, derivable from any dump); `--arms`/`--arms-max` enumerate null-guard points on fake tokens (CBZ/CBNZ — JNI results that are environment-state-dependent on device) and write one extra trace per guard with that producer forced null (single-flip v1: guards discovered only on a flipped arm are not recursively enumerated); TLS-built strings materialize offline via the emulator's emutls contract emulation (`__emutls_get_address`/`__cxa_thread_atexit`); trace2smali `--sigs-dex` imports native-method descriptors straight from the hollow-stub dex (translated methods keep their original protos). Synthesized bodies must satisfy three ART-verifier format facts earned from a device VerifyError (2026-10-22): (a) jvalue ints print hex in traces — treat small `0x…` tokens as literals, never as addresses (an address-keyed register that no traced instruction produced is an UNDEFINED register: VerifyError `copy1 vN<-vM type=Undefined`); (b) a receiver whose traced producer type differs from the callee owner (e.g. `getDecorView():View` feeding `ViewGroup.addView`) needs `check-cast` to the owner — sound because GetMethodID succeeded at runtime; (c) 35c/22c forms carry 4-bit registers — copy operands through a low scratch band (v0..vN) with `move*/from16`, escalate to `/range` past arity 5; interface owners need `invoke-interface`.

**Known semantic boundary (honest)**: a contract-equivalent body satisfies the framework contract (installs, launches, no crash) but carries no business logic. If `onCreate` was extracted and NO source carries its body, the activity shows a blank UI — the body is simply not present in any accessible carrier (method-level lazy decryption never writes it back; 32 fulldump dexes verified zero hits on the reference corpus). Body recovery requires a source; the contract body guarantees survival. For the dex2c source the boundary is different: bodies are straight-line modulo `--arms` dual-arm enumeration, and runtime strings depending on live device state surface as `const-string ""` placeholders flagged in the report (TLS-encoded ones materialize offline).

**Truth-audit discipline (E1 Chrysalis 靶场判例 2026-12-29)**: diff the RESTORED PRODUCT against the reference — never the donor. Donor-vs-reference greenness proves the source carries the bodies, not that the graft landed (E1: donor held all 7826 bodies, the product still shipped 8 null-feed walls and crashed). And know the disassembly diff's three blind spots: pN rendering hides ins/param-window mismatches, a filtered `.registers` line hides regs drift, and outs_size/try tables are never rendered at all — a wall stub replacing a real body reads "identical" when the filter list is wrong. The decisive audit is a binary code_item-field diff (regs/ins/outs/tries/insns bytes) over the full method set, with byte diffs then CLASSIFIED: pool-reindex equivalence (same opcode stream, reference indices shifted by a constant — the repacker's pool order, symbol-identical), register-window shift (regs+delta with every ≥param_base reference shifted — bodies_to_donor's `_rehab_domain` normalizing the legal outs>regs R8 form; pN-level identical, semantics preserved), vs true semantic bugs (a stub body where the reference has a real one). E1 scoreboard: 49 raw insns diffs → 8 real bugs + 41 equivalences; after the fix 33 diffs → 0 bugs.

**Runtime prerequisites** (heavy deps stay user-side, apktool-style — the repo ships source only): system `python3`; `java` + dexlib2 jars + `Restore.class`/`StubSafe.class`/`DonorMerge.class` under `EXUVIA_DEXLIB` (default `/workspace/tools/dexlib`; `tools/dexlib/*.java` sources ship in-repo). **One-command bootstrap: `tools/dexlib/provision.sh`** (copy into the target dir, run it — fetches the 7 jars Maven-Central-first/Aliyun-fallback, compiles the three helpers, runs DonorMerge selftest; idempotent). Absent dexlib2 → the pipeline degrades honestly (stubsafe/repack skipped, patched dump layout kept; the run reports it).

Output JSON carries: `doctor_fixes`, `deweave_restored`, `restore_count` (bodies merged from sources), `stubsafe_count` (contract bodies synthesized), `surgery_removed`, `shell_assets_removed`, `hollow_filled` (auto-fill records, one per filled dex), `final_size`, full `log`.

**Acceptance gate (user-side, trackb/verify_all.py — ALL GREEN before any device confirmation)**: V1 zip layer (integrity, 4-byte alignment, resources.arsc STORED) → V2 dexdoctor pathology audit P0–P11 CLEAN → V3 dexlib2 strict full decode → V4 content residue zero (woven invokes restored, components self-contained; multi-dex union — manifest components may live in classes2.dex..classesN.dex) → V5 apksigtool full v2 verification. Repair once, verify locally in full; the device is only the final confirmation, never the debugger.

**Coverage-debt loop (the extraction family's lazy restoration, closed)**: after restore, every remaining nop wall is COVERAGE DEBT — the dump session never executed that method, so no donor could carry its body (family-3 truth: the packer re-materializes a body only at execution time, and materialization precedes the first instruction — so a forced invocation with dummy args plus swallowed exceptions suffices; the call must only START, never succeed). trackb/covdebt.py turns the repaired product dex into a structured debt JSON (class/name/proto/access/kind per wall; the pure-Python wall predicate is Restore.isNopWall semantics-for-semantics, calibrated to dexlib2 counts on the family-3 sample); trackb/fart_plan.py compiles debt into a FART-style invocation plan (static → reflect on a null receiver; instance → `Unsafe.allocateInstance` receiver, no ctor side effects, no no-arg ctor required; `<init>` → construct through that very constructor; `<clinit>` → `Class.forName(name, true, loader)`; abstract classes honestly skipped; hot walls — debt reachable from real code, direct invoke reference or virtual-override dispatch (finding #13) — sort first, manifest components next); trackb/fart_sweep.{js,py} is the device arm — a thin Frida executor that reflection-invokes every entry swallowing ALL exceptions (an NPE inside the target is a success: it proves real code ran), plus the adb runner emitting sweep_report.json. Re-dump after the sweep and feed the new dumps via `--dump` — the wall count shrinks measurably every round (multi-donor restore chains work since 1.10.3). A sweep round produces THOUSANDS of per-dump dexes (one restore pass each would be hours): collapse them first with `DonorMerge merged.dex <dump-dir>` (parallel scan, first donor wins on conflict, walls never survive the merge, shell-shaped genuine delegates survive — Restore's universe gate handles bridge impostors at graft time), then a single `--dump merged.dex` restores everything in one pass. The device half is maintainer-run; the offline half is anchored in selftest (synthetic dex walk + predicate cases + plan actions/tiering).

**Lazy-decrypt donors & residual disposal (Battle-5 discipline, 2026-12-27; battle record in README_AGENT §0.5.6)**: the extraction+nop-fill family decrypts a method at its FIRST EXECUTION and backfills the plaintext into the in-memory dex mirror — **session-executed set = donor set**. Harvest by INTERACTION TIERS (gesture-scrolling → the app's primary flow → deep-feature abuse: buttons that restart whole subsystems, panels, dialogs, long polling); later tiers are strict supersets of earlier (decrypt determinism), so union-merge is trivial: latest dump as base, older as insurance. Wall predicate discipline for tree-level merges: strip annotation blocks, ALL `.xxx` pseudo-instructions (`.catch` included — a try-table wall is still a wall), and label lines. Late-dump baksmali precondition: the shell's backfill leaves `debug_info_off` stale — zero it after cross-validating code_offs early-vs-late (smali-tree route only; ART never reads it). Remaining walls get a **three-way disposal, evidence-routed: SALVAGE (dump truth, zero translation — always first) → SYNTHESIZE (contract bodies, disciplines below) → BYPASS** (semantic no-op proven — e.g. a ServiceLoader-registered handler whose true body is itself a no-op: empty the R8-synthetic registration array, keep the consumer's register plumbing intact, mode-sensitive arguments never repurposed). A wall whose CALLER is true-bodied while it stays a wall across ALL tiers = **entry-point-rewritten residue — never salvages**; route to synthesis-or-bypass with the evidence attached. An unwalked path's crash stack IS the next harvest pointer; full-feature closure is unbounded repetition of one loop — define the proposition (axe feasibility vs felling the tree) before the campaign.

**Ctor-wall synthesis — ART-verifier rules (objective, shell-independent; every rule device-earned in Battle 5, battle record in README_AGENT §0.5.6)**: (1) field-type-STRICT iput forms — a `Z` field takes `iput-boolean`, never `iput` (type-mismatch VerifyError at class load = instant startup death); (2) a wall's `.registers N` is the packer's placeholder, arbitrarily wrong — recompute nregs from exact parameter slots; (3) 4-bit register ceilings: bridge high slots via a scratch band + `move/from16` (the +2 scratch shifts ALL params — threshold is the shifted index, not the raw slot), `invoke-direct` carries ≤5 registers (contiguous ones go `/range`); (4) SuspendLambda supers take `(I arity, completion)V` — arity derivable from the class's implemented Function-N interface, completion = the last Continuation parameter; (5) wall detection stays conservative — a TRUE ctor can legitimately be exactly `iput-args + Object-<init> + return-void` (same-type dual fields both assigned); only nop/zero-const/return/move skeletons are walls, and template-matching "synthesized-looking" true bodies for re-fixing drops fields (NPE at first use); (6) super ctors needing parameters the child lacks are UNSYNTHESIZABLE statically — route to bypass with semantic evidence, never force a wrong super call.

## 8. Profile fence

```toml profile
# anchor: info string "toml profile". Rust extracts + parses at startup;
# TOML syntax error = installation-broken.
# growth rules (binding): sections and fields earned from implementation need
# only (a need x3, including section names); family knowledge only after
# maintainer-validated research, vendor names forbidden (technical-family
# naming); knowledge/value additions = minor, methodology/format = major
# (human confirmation). current state: three family entries on record —
# Battle 1 (maintainer-confirmed 2026-10-20), Battle 2 (device-confirmed
# 2026-10-21/22), Battle 4 (device-confirmed 2026-12-25: payload collected
# from the live process, shape proof on device — pending annotation removed).

# 族知识 1：整块加密-压缩载体族（第一战实测毕业，维护者确认入档；
# 2026-10 桌面化修订：维护者拍板摒弃真机/模拟器，剧本改写为桌面三步）。
# 形态：密文载体（dex 尾部 / so 内嵌段）经壳自有流密码解密器解出
# zlib 压缩流，inflate 后为完整原始 DEX（非方法抽取——repack 无需 DEX writer）。
# 卡点重判：原判定"调用现场（真实密文指针/长度）为纯运行时事实"——算法与
# key 已知时实为机械可搜的有限空间（exuvia hunt）；变体算法仍归外循环。
[families.wholefile-encrypt]
description = "whole-file encrypt+compress carrier: ciphertext container -> shell stream-cipher decrypt -> zlib inflate -> intact original DEX; call-site parameters are a mechanically searchable space once algorithm+key are known (desktop re-verdict 2026-10, maintainer-approved)"
guidance = [
    "static recovery fully solves algorithm/key/containers; the call-site binding was long deemed runtime-only — desktop re-verdict: with algorithm+key known, segment parameters are a mechanically searchable finite space, not a device-only fact",
    "desktop recipe, in order: (1) `exuvia hunt --carrier <container> --rc4 <key>` — keystream-zero-aligned full-space scan, the chain self-decides length (zlib stream boundary / DEX file_size); a hit hands you exact segment coordinates; (2) no hit = honest negative ruling out the standard zero-aligned model — variant ahead: reproduce it in the proposal, or black-box the routine via trackb/so_emulator.py; (3) unicorn-stub interception of the inflate boundary (inflateInit_/inflate via DT_NEEDED) stays the fallback yielding both artifacts (ciphertext stream + original DEX) — same interception logic, desktop execution, no device/emulator anywhere",
    "return flow: a hunt hit (or interception pair) transcribes into a pure-function decrypt proposal — no exploration left; recovered claims verify via structural assertions (DEX parse) x byte tests; the repacked APK then needs only the assembler + user-side zipalign/apksigner (no DEX writer for this family)",
    "L2 evidence: attach disassembly streams next to the byte slices (trackb/disasm.py --symbol, capstone user-side) — Battle-1 proved expectation-chasing and routine-reading need instruction streams as first-class artifacts; PT_DYNAMIC runtime view resolves shell symbols that static views miss",
]

# 族知识 2：dex2c 翻译族（第二战实测毕业，维护者真机确认 2026-10-21/22）。
# 形态：方法体被翻译为 JNI C++（常加 OLLVM 控制流平坦化），原 Dalvik 字节码
# 不在包内任何载体（明文/单字节 XOR/操作数掩码骨架/内嵌 dex 全部证伪）；
# 壳 classes.dex 尾部挂 AES-128-CBC 容器（密钥/IV 在 .so rodata，机械可搜），
# 子容器首 0x70 字节 XOR 单字节密钥。
# 卡点重判：原判定"无 dump 不可恢复"——JNI 语义即行为骨架，模拟执行原生
# 函数记录 JNI 调用序列即可重建直线 smali 体，全程桌面、无 dump、无参照。
[families.dex2c-translate]
description = "method bodies translated to (often OLLVM-flattened) JNI C++; original Dalvik absent from the package; shell tail container AES-128-CBC + XOR-prefix sub-containers; recovery = JNI-semantics trace -> smali synthesis, desktop-only, no dump, no reference"
guidance = [
    "prove absence before recovering: plaintext/XOR/skeleton/embedded-dex searches with a sha1+adler self-check oracle must ALL fail — only then is translate-to-JNI the confirmed shape (extraction and translation need opposite pipelines)",
    "desktop recipe, in order: (1) rebuild every dex from the tail container — binary-side: `exuvia hunt --carrier classes.dex --aes-cbc <key> --aes-iv <iv>` (trailer-anchored, header-block length and sub-containers self-decided, dex#1 + sub-dex hits); Python-side dual: trackb/dexcontainer.py (profile-driven, per-dex sha1+adler oracle — cannot false-positive); the two are byte-identical dual implementations of aes128cbc-tail-v1, and the booking debt is mechanical (file_size vs data-section-end gap ≥0x70 on a parse-healthy classes*.dex); (2) signatures come from the hollow stubs themselves — trace2smali --sigs-dex imports native-method descriptors (translated methods keep their original protos; the JNINativeMethod-like name/sig/fn table in the .so stays the fallback locator); (3) jnitrace.py per function — fake JNIEnv, token world, numeric Call results return 0 to select the cold-start path, field reads keep unique sentinels for dataflow linking; automation: --init runs DT_INIT_ARRAY + JNI_OnLoad first, --seed-dex pre-seeds clinit-initialized static object fields non-null from any dump (the device truth for such fields), --arms/--arms-max enumerates null-guard forks recursively (v2 BFS over flip-sets — a guard revealed on a flipped arm is forked too, budget = total flipped traces, flip-set dedup), TLS-built strings materialize offline via emutls contract emulation; (4) trace2smali.py compiles traces to smali (ART-verifier rules: hex jvalues are literals, check-cast on receiver-type mismatch, low scratch band vs 4-bit register forms, invoke-interface for interface owners); (5) splice over hollow stubs, assemble, repack, v2-sign; acceptance = verify_all.py V1-V5 (V4 audits the multi-dex union — components may live in classes2..N)",
    "honest boundaries: straight-line bodies modulo --arms recursive enumeration (v2 BFS covers guards on flipped arms, depth bounded by the --arms-max total budget — an exhausted budget is reported, never silent); runtime strings needing live device state surface as const-string \"\" placeholders flagged in the report (TLS-encoded ones materialize offline); the cold-path convention fixes which branch a repaired fresh launch takes",
    "cross-validation when a baseline exists (internal calibration only): synthesized sequences matched the baseline nearly 1:1 including exact constants",
]

# 族知识 3：抽取重建族·B2 写配方推导（Battle-4 桌面判型收口 2026-12-25；
# 采集侧族知识——修复侧同形态走族 2/既有修复线，本条目只管 B 层写配方怎么来）。
# 形态：方法级惰性抽取 + 运行时重建（hook 引擎 + 内置 dex 合成器 +
# InMemoryDexFile 落地 + MakeDexFileTrusted）；密文 = 紧凑重排流静态恒在包内
# （壳 dex 未申报区），密钥运行时构造（.bss 指针表），每轮启动确定性解密。
# 诚实标注：判型 2026-12-25 真机坐实（活进程双载荷采集，r--p 匿名图
# InMemoryDexFile 形态设备实证）——待验标注移除；写配方参数仍待首个
# 需要触发覆盖增量的真壳样本按外包循环生成（不阻塞契约转正）。
[families.extract-rebuild-b2]
description = "method-level lazy extraction with runtime dex re-synthesis (hook engine + in-so dex builder + InMemoryDexFile landing); ciphertext statically resident in the shell dex undeclared tail, keys runtime-built in .bss, deterministic per-launch decrypt — B2 re-encrypt shape; device-confirmed 2026-12-25 (live-process payload collection, byte-identical to the shell-provided December answer)"
guidance = [
    "shape proof is mechanical and dual: (1) shell so rodata carries the hook-engine + dex-synthesizer symbol families together (lsplant::v2::Hook / startop::dex::DexBuilder / dex::Writer / slicer::ir with art::DexFile::OpenMemory multi-signature and MakeDexFileTrusted) — runtime synthesis, not plaintext restoration; (2) shell classes.dex = 4-ish stub classes with an undeclared tail ≥0x70 (the fourth mechanical payload-debt source, family-2-shared shape); B2 verdict additionally needs the lazy-refill evidence — a decryptor keyed from .bss pointer tables (runtime-built, absent from the static file) with per-round determinism",
    "desktop recipe-derivation, in order: (1) lifecycle walk — so_emulator --chain JNI_OnLoad→native_attach with --java + real --sig-file/--utf8-file (absolute per-sample parameters from the packed pair); the logcat bridge (r34) collects the shell's own narration as first-class evidence; (2) decryptor coordinates — xref the failure strings ('decrypt failed'-class) into their function, disassemble the key-loading prologue; the .bss global pointer tables the key loads from are the runtime-built decision data; watch-write with --dump-mem on those slots finds the init-time writers; (3) type the target: B1 single global flag (flip = full decrypt), B2 execution-state marker (flip = force every method down the already-executed path so lazy refill materializes unconditionally — the ArtMethod entry_point/handle-slot family is the canonical target class), B3 key derived per-call at the write site with no stable bit to flip (honest out-of-scope debt entry; no protocol expression, §10.1)",
    "recipe fields from recon products: locate = module filename + offset + pointer chain (maps-suffix module match; .bss table → ArtMethod handle slot chains hop off the recon coordinates); expect = nonzero or hex-equal — it IS the timing + self-check-area avoidance executed mechanically (a pre-init slot reads all-zero and retries; a hash-covered region never matches); write.hex = the flip value (LE integers byte-reversed in memory order); interval_ms/window_s from the shell's init timing observed in the lifecycle walk; the write itself goes through the workorder v5 recipe channel (extraction.recipe.actions), collector executes locate→expect→write→read-back verify",
    "self-check-area discipline (§9 doctrine as generation rule): shells hash code sections; config-integrity materials (af.bin/signed.bin-class assets) are the first research suspects for covered data — a candidate write slot inside any covered material is rejected at generation, not at device time; the recipe that cannot avoid coverage is a B3-shaped honest debt, not a赌运气 write",
    "collector-side chain for this family = active-mode workorder: mode=active + recipe (gate-checked) + the usual scan (B2 harvest after the flip rides the passive direct-scan loop — stable_rounds tolerates per-round re-encryption since the plaintext re-materializes deterministically); Battle-4 calibration instance: desktop-classified B2 with lazy-refill layer, first device round pending (fence entry loses its pending annotation after maintainer device confirmation)"
]

# 族知识 4：判型分派谱（2026-12-31 二十战收口总篇；两厂商商业加固器全形态
# 实弹序列 + 自研靶场 + 开源真壳，全部 device-confirmed 汇总而成的分派决策表。
# 谱系回答一个问题：拿到一个加固包，先看什么、走哪条线、各线的判据是什么。
# 厂商名纪律：本条目只谈技术族与形态，永不点名（growth rules 绑定）。
[families.triage-spectrum]
description = "dispatcher knowledge across every device-confirmed protector shape (twenty battles, two commercial vendors plus in-house packers, all device-confirmed): the standing precheck (manifest hijack / shell class / shell asset) routes each packed APK into one of three repair lines — structural repair, immune gate, or native transparency — keyed on what the package actually carries, never on vendor names"
guidance = [
    "standing precheck first (1.16.46): any repair step that removes something must first answer 'is this repair actually de-shelling?' — three faces: manifest hijack (wrapper launch attributes), shell classes, shell assets; all three empty = immune (foreign classes all kept, native stubs all kept, synthesis off); any face hits = shell world, surgery opens — but surgery predicates are PRESENCE-based: a class actually shipped in the dex set is never cut by a name heuristic. The live-shell lesson: a functional shell ships the real dex intact and carries the decryptor itself (Application hijack + runtime machinery) — de-shelling it kills the resource stream; the dead-shell shapes (real dex absent from the package) are the opposite",
    "line 1 — structural repair (dead shells; the real dex is NOT in the package; the shell carries ciphertext / archives / hollow walls): judges = wrapper launch attributes vs the shipped class set (presence outvotes heuristic), nop-wall and bare-zero-value wall bodies, undeclared dex tails >=0x70, dual-container DEX regions (region size != dex file_size), dead meta-data initializers (definitive-absence gate); tools = donor graft with member-level three-predicate surgery (unreadable / shell-private references / member drift), R-class three-absence synthesis (rsynth), meta-data node surgery, DexSplit ids gate (u16 pool limits refuse whole-dex loads with zero logs)",
    "line 2 — immune gate (honest native carriers; the real dex ships intact plus native machinery): judges = precheck three faces empty, native lifecycle stubs + lib .so with JNI_OnLoad RegisterNatives, foreign runtime-bridge classes; protocol = --immune (foreign classes all kept — their reference edges live inside .so machine code, dex-level reachability can never see them) + keep-native (no synthesis, stubs stay live); engine form (real machine code vs any custom ISA bytecode) is NOT a dimension this line needs to understand — three CVM layers proven immune: dalvik opcode-encoding, native interpreter, dex interpreter; combo stacks (multiple engines in one package) need zero extra handling",
    "line 3 — native transparency (pure-Java transforms; obfuscators reorder instructions inside method bodies and emit same-ecosystem helper classes): judges = zero DELTA native, zero no-code, class/method counts unchanged, baksmali clean, Unicode-invisible helper class names hiding in library namespaces; protocol = nothing — the triage keep-set covers naturally (library prefixes + short-name heuristics), the immune gate is not even triggered; renaming engines additionally leave mapping.txt as a first-class analysis asset (identity-reversible)",
    "cross-dex carrier salvage applies on every line (1.16.36): a foreign-verdict dex whose type_ids reference set intersects other dexes' defined classes is a CARRIER dex — kept whole; boot / library / shell names are filtered from the evidence in both directions (no boot shadow may fake evidence, no boot-shadow junk may ride the channel)",
    "zip raw-name fidelity (1.16.46): a packed APK may carry UTF-8 name bytes WITHOUT the 0x800 flag; a naive re-zip re-encodes the name byte sequence (Python 3.13 zipfile resets the flag unconditionally) and silently breaks byte-exact native lookups into the package — repack must preserve raw name bytes in both the local header and the central directory"
]
```

## 9. Dynamic extraction doctrine（动态脱壳理念）

2026-10-24 maintainer 拍板：exuvia 从纯静态扩展为**双引擎**。静态引擎是重资产——每壳都付 token 税（KDF、容器格式、加载链逐壳逆向）；它降级为**侦察 + 修复**：家族分类、工单生成、env-gate 情报，以及两引擎共享的 DonorMerge / `exuvia repair`。动态引擎是轻资产、壳家族无关：壳再硬，最终必须把合法 dex 交给 ART——族 3 实证：爱加密运行时 rodata 含 `openInMemoryDexFilesNative` / `openDexFileNative` / `dvmRawDexFileOpenArray` / 四重载 `ClassLinker::VerifyClassUsingOatFile`——挂住 ART 标准入口即挂住所有壳；且真机环境天然通过全部 env-gate，静态侧的门答案推导问题在动态线整体消失。

**采集器六铁律**（maintainer 原话决定，违反即设计错误）：

1. root 是硬前提——无 root 即不可用，样本应交有 root 的操作者采集；
2. 不重签名——目标默认带强签名校验，重打包路线否决；
3. 采集器（命名**羽化**，`eclosion/`，2026-11-03 维护者裁定命名）与 exuvia **同仓**（workspace 成员，2026-11-03 裁定推翻此前的"独立仓"表述——强绑定于本项目、CI 集中）；产物仍是**独立二进制、独立版本号**，exuvia 仅产出它的参数（采集工单 JSON）——两物的唯一耦合是版本化契约（采集工单 / manifest / 工件卫生 + 会话消息词汇表，§10）；
4. 自包含运行环境；不得不落盘的目录与文件名一律随机（随机长度 + 随机字符），或放应用层无权访问处。打包双形态（2026-11-03 裁定）：核心逻辑同一份代码，**精简包**（bionic 动态链接）为默认、**自足包**（musl 全静态）为备选——精简包缺失运行环境时启用自足包，每次发布两种产物；
5. 无 adb——传输与执行走 E2EE 加密 TCP 会话：守护进程反向拨号主机、设备零监听口，配对共享秘密 + 门闩机钥认证，逐会话新密钥、流量形状混淆；守护进程由用户手动启动、支持关闭；无降级、无备选。载体锚定 **E2EE-Experiment 4.2.1**（2026-11-03 研读落档 4.1.0；2026-12-24 换血升版，消费面 API 签名零变更）：配对秘密**当场**出示（`dial_secret` / 主机侧 `expect_secret_stable` 常备门禁——永不消耗、瞎拨锁不住台，DoS 免疫；暗号链已在 4.0.0 整体废除，延时验证非法、当场验证合法）；工件回传走流式文件族（`file_begin`/`file_chunk`/`file_end`，同意门槛——主机侧 `set_receive(Always)`，认钥不认人与门禁同族；`FileDelivered` 收讫回执；4.1.0 起无大小上限，任意大归档单份直传）；两端同嵌 4.2.1（文件互传与 ≤4.0.0 断代，聊天互通；4.1.0↔4.2.1 互传互通）。**无心跳**（载体哲学性永不提供对端探活）——断线感知 = 载体的线死事件 + 发送方写失败 + 工单 `window_s` 作业死线兜底，不发明周期流量（周期心跳本身即时序指纹）；
6. 非 APK——包名注册表项即 IOC；形态 = 裸 ELF（Termux + su 执行；静态/动态双形态见铁律 4）。

**隐身分级（tell-surface 思维）**：L0 纯用户态（随机工件 + 环回 + 错过 init 窗口 attach）→ L1 用户态强化 → L2 内核辅助。定律：进程内扫描者对进程内 agent 有主场优势（每条用户态隐藏手段本身就是新痕迹），耐久隐身必须比观察者高一个权限层级——观察者在用户态，故 L2 = 内核。反不对称约束升级节奏：采集是**一次性**（拿到字节即赢，所需隐身时长秒级），外挂是持续对抗（月级）——故 L0 先行，L2 是保险不是地基（2026-10-24 精确化：**作为隐身手段** L2 是保险；**作为读传输**，内核物理读写零 ptrace 零注入、in-target 痕迹为零，是被动模式的地基——SELinux ptrace 豁免需求随之消失。同日裁定：**frida 整体移除出采集器架构**——不做 MVP 降级、不留 M4 触发器备胎，任何降级/保底策略均为多余；内核读写作业路径唯一，失败 = 大声拒绝，不静默降档。2026-11-03 维护者裁定：**注入整体否决**——任何向目标进程注入代码或添加映射的手段永久出局（含"注入即分离"等用户态变体，原 L1 枚举随之移除）；根据即主场优势定律，且"读"本不需要注入——纯外部只读之下目标地址空间零我方痕迹，无可过滤之物。主动触发问题归自研主动触发器线另行设计：**触发 ≠ 注入读数**）。内核侧纪律：zero-sample 延伸到内核——内核驱动只做壳无关原语（/proc 过滤、跨进程内存读写、进程隐藏），一切壳特征逻辑留在用户态。

**L2 参考实现已入库**：ditPro KPM 1.4.2（mumulin；读写覆盖内核 4.4–6.12，内置 BTF 解析器自适配结构偏移，故长期免更新）。接口已逆向存档、2026-11-06 设备探针三轮实证钉死：钩 `lookup_dcookie`(18) / `quotactl`(60) 两个死 syscall，调用约定 = `syscall(18, 0x268, req_ptr, cmd)`——0x268 占位 fd，cmd 为独立第三参（0x400 读 / 0x401 批量读 / 0x200 写 / 0x40–0x41 隐藏 / 0x50 查 pid / 0x100 模块基址），读路径无密钥验证、成功以字节比对为准（返回值不作数）；`"nomi"` 为 ctl0 信息串（需 SuperKey，读路径不经过）。（输入事件隐藏与采集无关。）红利：被动采集（加载期整 dex 解密族）全内核侧完成——目标进程零痕迹。原档"maps 自视图过滤缺口"随 2026-11-03 注入否决**消失**——纯外部只读，目标地址空间内无任何我方映射，maps 无可过滤之物。集成面 = profile 驱动的 driver-client（2026-10-24 泛化裁定）：**任何支持读写的内核驱动皆可对接**——不限 KPM，独立 .ko 等形态皆可，通道不限死 syscall（ioctl / proc 节点等由 profile transport 段描述）；对接参数由用户按自设备驱动自调，ditPro KPM profile **内置为默认方案**。op 集由 profile.ops 实例化：`probe`（握手 + 版本）/ `read` / `read_list` / `write` / `hide` / `status`（回读实际生效通道，写入 manifest）；工单要求内核传输而握手失败 = 大声拒绝运行——静默降级 = 裸奔，比不采更糟。

**被动定位通路（2026-11-06 设备实证修正 11-03"走读唯一线"裁定）= 载荷直扫主通路 + 结构走读旁证**：教义"挂住 ART 标准入口即挂住所有壳"的纯读版，三轮上机（Android 15 / arm64 / 族 3 样本）后的落地形态——① **载荷直扫** = 对目标进程可读图做 dex 魔数字节扫 + 版本白名单（035–041）+ header.file_size 自洽，三轮三中（2MB 载荷落 r--p 匿名图），零偏移、与机型无关——裁定#29 通用自证层的直扫形态（自证 = 载荷头自洽校验，不依赖任何预设偏移），为定位主通路；② **反查归属** = 以载荷地址为针反扫可写图定位持有者结构，作元数据旁证；③ **结构走读降级为非关键旁证**——Runtime → DexFile 结构枚举在 Java 堆边界证死：ART arm64 堆内引用为 32 位压缩指针，u64 原生指针走读不可穿越（深度 10 / 20000 节点 / 父链追踪全灭），DexFile 持有者经 Java 侧引用挂接，故走读不进工单、证据入 runtime-log。11-03"magic 扫描删除"针对的是捡游离缓冲的漏式启发式，与带自证的载荷直扫语义不同，非回退；"未注册 = 未运行 = 非采集目标"的收集语义不变——覆盖增量由主动触发负责（族 3 按需解密实证：仅已运行界面涉及的 dex 可扫到）。目标定位：按包名找进程（Android 进程名通常为包名）。诚实成本三则：① ART 内部结构非稳定 ABI——载荷直扫天然免疫（不读结构）；走读快表（按 libart.so build ID 索引的实测偏移数据文件）随走读一同降级为旁证辅助，自证永不跳过、表不符响亮拒绝的纪律不变；② Runtime 单例经 libart.so 导出符号定位（root 读 `/system/lib64/libart.so` 解析，零痕迹）；③ 外部读取活体内存有并发突变风险——复用"连续 N 轮一致判稳"（poll.stable_rounds，§10.1）。协议面（§10.1 scan 段语义重写为载荷直扫）随本裁定落地——路线图分段：探针先行、协议后落。

**主动触发线（2026-12-24 维护者裁决，此前"触发器形态另行立项"的占位就此落定）**：覆盖增量由主动触发负责，其形态钉死为四款：

- **战场边界**：采集线只攻新一代企业级壳；旧壳由既有工具生态服务（修复线对 dump 来源不可知，第三方脱壳器产物喂 `--dump` 照收，生态位由此承接，采集线不与旧壳工具竞争）。按现代商业壳产品档位对齐武器：基础档整体壳 = 被动直扫（已毕业）；进阶档抽取+回填 = B 内核写触发（第一战场）；旗舰档 VMP/dex2c = L3 等义语义（修复线已毕业，采集侧远期）。
- **不变量（注入否决令的根据成文）**：目标进程地址空间内永远不出现我方可过滤之物；判据 = 目标能观察到什么，不是我们在哪按按钮——间接手段以后果论（此不变量同时是"触发 ≠ 注入读数"的裁定依据）。
- **主战场 B = 内核写触发**：经 phys_write（协议合法通道，工单 stealth.driver.channels 在册）翻转壳自身决策数据位。型谱三档：B1 全局解密开关型，翻位即全量；B2 用后重加密型，翻位后执行态明文逐轮累积收割；B3 密钥现场派生型，无位可翻，诚实进欠账清单。写配方 = 每族静态侦察定位（外包循环主工作流）→ fence 存配方 → 羽化机械执行；写位须避开自校验区（壳普遍只哈希代码段，配置完整性材料如 af.bin/signed.bin 类为首要研究点）。先行者定位（2026-12-24 调研入档）：FART 式全量主动调用是领域共识但全部进程内实现（ROM/Xposed/Frida，违本不变量，且壳按 /data/fart、unpacker.config 等指纹反查）；BPFDex（TIFS 2025）与 Purifire 均选内核立足点但止步于被动观测与规避，**内核侧主动触发至今无人占位**。
- **地基 A = 外部输入**：引擎既有 am start 即地基全部，不为触发扩兵（Intent 矩阵等增强一律不立项）；A 的意义是让 B2 型翻转后"目标在跑"从而明文累积。
- **远期备选 C = 克隆替身**（user 99 / 宿主虚拟化，脏手段由替身吸收）：不进路线图；重返条件 = 出现真实样本同时满足 B3 型 + 目标方法输入不可达 + 必须拿到（三次法则），BlackDex 被壳点名包名为其存活率实证。
- **永久否决 D = Zygote/宿主注入**：对字面"未注入目标进程"成立，但继承映射以后果论违不变量，否决。
- **防御补强（卫生目录待生长项，非触发器）**：Purifire 式内核侧结果伪造——对壳的痕迹读取（配置文件探测、反查指纹）返回"不存在"，与 hide_proc 同族，候选入 §10.3 通道集。

**真机验证最小化**（2026-11-06 维护者裁定）：真机测试只在必要时发起、尽可能留到最后、同一问题不重复上机——桌面静态分析、沙箱模拟、qemu 冒烟先行耗尽，每一次真机轮次都必须有新信息增量。

## 10. Collector contracts — v1（采集契约三件套 + 会话词汇表；2026-12-25 维护者裁决转正）

三件套 + 会话消息词汇表（10.4）共四个版本化协议物，是 exuvia 与羽化（采集器）之间的**唯一耦合面**（§9 铁律 3：同仓、独立二进制、独立版本号）。流向：exuvia 静态侦察产出**采集工单**（10.1）→ E2EE 加密会话下发（§9 铁律 5：无 adb；消息形态 = 10.4 词表）→ 采集器执行 → 同一会话回传 **manifest**（10.2）+ 工件（tar.gz 唯一归档形态）；**工件卫生目录**（10.3）是双方共享的 tell-surface 基准——工单按它声明策略与版本对齐，manifest 按它登记残余。机器字段只用技术族名（§8 围栏规则延伸到采集线：厂商名永不出现在本节任何字段）。驱动对接配置（driver profile）属**用户设备侧**：由采集器自定义版本化格式承载（通道形态不限——死 syscall / ioctl / proc 节点等；**任何读写内核驱动皆可对接**，ditPro KPM profile 内置为默认方案），不进工单——工单只声明能力要求（`stealth.driver.channels`），永不出现驱动标识。**转正记录（2026-12-25，维护者裁决）**：passive 双形态（exec 直采 / run+collect 会话）真机毕业（§0.5.4/0.5.5，ajm 样本）+ active 机械链真机走通（无壳 active 工单全链 PASS 1.87s，收割逐字节一致，§0.5.6）+ 真壳载荷采集成功（tosks 抽取重建族，race-002/003 双载荷含 MainActivity 物化体）——DRAFT v0 → **v1**；真壳 active 写配方试刃（配方参数待首个需要触发覆盖增量的真壳样本）不阻塞转正，按教义走外包循环按需生成。

**外包循环五角色——静态/修复线（§3/§4）与采集线同构**：目标 = goal.json（两线同物，targets 指向欠账方法）；派单 = workpackage.json ↔ 采集工单 + 种子计划文件；回包 = proposal.json ↔ manifest + tar.gz；闸门 = 修复门四层（§5）↔ 采集验收门——同四层骨架：①语法 = 魔数 + 结构可解析；②范围+哈希 = 产物 sha256 对账 + deliverables 齐套；③语义 = 驱动通道回读对账（实际生效 vs 工单要求）+ env-gates 核验；④判决 = 覆盖增量进 agent 判定；台账 = debt.json ↔ covdebt 欠账报告（格式各自治）。两门拒绝一律 = 错误码 + detail + hint，大声拒绝。

**10.1 workorder.json（exuvia → 采集器）**

| Field | Semantics |
|---|---|
| `$schema` | literal `"exuvia.workorder"` |
| `workorder_version` | `5` |
| `order_id` | opaque string；manifest 原样回显（建议取工单正文 sha256 派生） |
| `target.package` | 已安装加壳包名 |
| `target.apk_sha256` | exuvia 分析对象锚——采集器动作前必须核对已安装应用，不符 = 大声拒绝 |
| `target.launch_activity` | 采集器 am start 启动的组件名——启动目标恒为采集器职责（铁律 5 会话线）；侦察机械提取 |
| `family.id` | §8 技术族 id（如 `family-3-extract-nop`）；未知 = `"unknown"` |
| `family.evidence` | 分类依据事实串（如 rodata 符号命中），无判断 |
| `extraction.mode` | `"passive"`（加载期整 dex 解密族，零触发纯直扫）/ `"active"`（B 层内核写触发，§9 主动触发线——翻转壳决策位后被动收割；FART 式进程内调用语义已随注入否决废除） |
| `extraction.art_anchors` | ART 标准入口符号（§9 教义集）——挂钩引擎存在时 = 挂钩规范；被动模式 = 计时/侦察提示。只挂 ART，永不挂壳符号 |
| `extraction.recipe` | nullable，**active 模式必填**（passive 恒 null）：写配方——动作序列由 AGENT 按族静态侦察生成（外包循环主工作流；fence 存配方形态，工单是一次执行的参数实例）；B3 现场派生型无位可翻 = 配方无法生成，诚实进外循环欠账清单，协议零特殊表达 |
| `extraction.recipe.actions[].name` | 动作标识（manifest/runtime-log 回报键） |
| `extraction.recipe.actions[].locate` | 写位机械定位链（ASLR 自适应，零语义）：`module`（目标进程 maps 内模块名，后缀匹配）+ `offset`（hex，模块基址起偏移）+ 可空 `chain`（指针跟随跳表——每跳 `{size: 4\|8, offset: hex}`：读当前地址+offset 处 size 字节得下一地址；最终地址 = 写目标）。**不收裸 VA**——生单方在桌面，设备基址未知 |
| `extraction.recipe.actions[].write` | `{hex}`——写值字节串（无前缀 hex，长度即写宽；字节序 = 内存序，LE 整数需逆序；执行后回读对账为采集器行为常量，不符 = 大声失败，不占协议字段） |
| `extraction.recipe.actions[].expect` | 写前核对谓词（时序 + 避自校验区的机器执行）：`"nonzero"`（写位非全零）或 hex 恒等串——不符按节奏重试（防写进壳 init 前的未填充区；自校验覆盖区值恒不符即被挡） |
| `extraction.recipe.actions[].interval_ms` / `.window_s` | expect 重试节奏与封顶（族参数——壳 init 时序由 AGENT 侦察给出）；expect 达窗耗尽 = 错误码退出 |
| `extraction.scan` | **AGENT 按族给出的载荷直扫配置**——载荷直扫 = 通用定位主通路（2026-11-06 设备实证，§9）；采集器零内置扫描策略（zero-sample 从"无壳特征"延伸到"无扫描策略"，2026-10-24 维护者裁定） |
| `extraction.scan.regions` | maps 过滤：`perms`（权限过滤串——按族覆盖载荷实际落地权限，设备实证 dex 载荷可落 `"r--p"` 匿名图）/ `anonymous_only` / `min_size` / `max_size` / `exclude` 路径名排除表 |
| `extraction.scan.magic[]` | `{ name, hex }` 魔数表——族参数入口；hex 为无前缀字节串（dex 魔数含版本字节，白名单区间 035–041），name 供 manifest/runtime-log 回报 |
| `extraction.scan.poll` | `interval_ms` 轮询节奏 / `stable_rounds` 同一命中连续 N 轮 sha256 一致判稳（防解密进行中的半成品快照）/ `window_s` 总窗口封顶；死进程哨兵 = 采集器行为常量（同回读对账纪律，不占协议字段）：连续 3 轮空 maps（活进程 maps 恒非空；僵尸/已退出进程 read_maps 只回空表不报错——race-002 教训）如实报 `target-died` 错误码退出，拒绝空转；单轮瞬时空表容忍，runtime-log 逐轮记 `maps_empty` 事件 |
| `extraction.scan.carve` | `verify_header`（魔数 + file_size 自洽 + map_off 非零）/ `max_size` 单体上限 |
| `env_gates[]` | 环境检查投喂表：`gate` 检查点标识 / `expected` 真机期望值 / `evidence` 侦察依据引用；采集器 preflight 记录用，不做强制 |
| `stealth.tier` | `"L0"`/`"L1"`/`"L2"` 最低档；可超档执行，禁止静默降档 |
| `stealth.driver` | nullable，L2 必填；`required` 为 true 时握手失败 = 大声拒绝运行（§9 冻结面）；`channels` ⊆ `["phys_read","phys_write","hide_proc"]`——任何读写内核驱动同走此字段（KPM / 独立 .ko 等形态），永不出现驱动标识 |
| `hygiene.hygiene_version` | 生单时对齐的卫生目录版本（10.3） |
| `hygiene.random_artifacts` / `.one_shot` | 铁律 4 与隐身教义落下的布尔策略约束（传输唯一线 = E2EE 会话，不再设传输布尔） |
| `deliverables` | subset of `["dex","runtime-log","maps"]` |

Example (CI fixture):

```json
{
  "$schema": "exuvia.workorder",
  "workorder_version": 5,
  "order_id": "wo-20261024-001",
  "target": {
    "package": "com.example.app",
    "apk_sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "launch_activity": "com.example.app/.MainActivity"
  },
  "family": {
    "id": "family-3-extract-nop",
    "evidence": [
      "rodata: openInMemoryDexFilesNative present in shell runtime",
      "rodata: dvmRawDexFileOpenArray present in shell runtime",
      "assets: encrypted container with declared-length header"
    ]
  },
  "extraction": {
    "mode": "active",
    "art_anchors": ["openInMemoryDexFilesNative", "openDexFileNative", "dvmRawDexFileOpenArray"],
    "recipe": {
      "actions": [
        {
          "name": "flip-lazy-decrypt-flag",
          "locate": {
            "module": "libexample.so",
            "offset": "0x16e7b0",
            "chain": [ { "size": 8, "offset": "0x0" } ]
          },
          "write": { "hex": "0000000000000000" },
          "expect": "nonzero",
          "interval_ms": 100,
          "window_s": 30
        }
      ]
    },
    "scan": {
      "regions": { "perms": "r--p", "anonymous_only": true, "min_size": 65536, "max_size": 67108864, "exclude": ["[stack]"] },
      "magic": [
        { "name": "dex035", "hex": "6465780a30333500" },
        { "name": "dex037", "hex": "6465780a30333700" },
        { "name": "dex039", "hex": "6465780a30333900" },
        { "name": "dex041", "hex": "6465780a30343100" }
      ],
      "poll": { "interval_ms": 200, "stable_rounds": 2, "window_s": 120 },
      "carve": { "verify_header": true, "max_size": 33554432 }
    }
  },
  "env_gates": [
    { "gate": "ro.debuggable", "expected": "0", "evidence": "recon: shell reads build props during init" }
  ],
  "stealth": {
    "tier": "L2",
    "driver": { "required": true, "min_version": "1.4.2", "channels": ["phys_read", "phys_write"] }
  },
  "hygiene": { "hygiene_version": 3, "random_artifacts": true, "one_shot": true },
  "deliverables": ["dex", "runtime-log"]
}
```

注：结构走读不进工单——2026-11-06 设备实证降级为采集器内部旁证（§9），证据入 runtime-log，无需族参数。

**10.2 manifest.json（采集器 → exuvia）**

| Field | Semantics |
|---|---|
| `$schema` | literal `"exuvia.manifest"` |
| `manifest_version` | `2` |
| `order_id` / `workorder_sha256` | 工单回显 + 所消费工单字节的 sha256 锚 |
| `collector.name` / `.version` | 采集器身份与独立版本号（铁律 3） |
| `device.abi` / `.android_release` / `.kernel` / `.root` | 运行事实；`root` 例：`"ksu-lkm"` / `"ksu"` / `"magisk"` |
| `stealth_tier_used` | 实际执行档（≥ 工单要求） |
| `driver` | null 或驱动 status 回读：`handshake` + `channels_used` = 实际生效通道（不是请求值，§9 status 动词落点） |
| `anchors_hit` | 实际命中的 ART 锚点——提取路径执行过的证据 |
| `env_gates[].gate` / `.passed` | preflight 观察结果 |
| `artifacts[]` | `{ name, kind, sha256, size_bytes }`；`kind` ∈ deliverables 集合 |
| `errors[]` | `{ code, detail }` |
| `residuals_accepted` | 本次运行适用的卫生目录通道 id（10.3 引用键） |

Example (CI fixture):

```json
{
  "$schema": "exuvia.manifest",
  "manifest_version": 2,
  "order_id": "wo-20261024-001",
  "workorder_sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "collector": { "name": "exuvia-collector", "version": "0.1.0" },
  "device": { "abi": "arm64-v8a", "android_release": "15", "kernel": "5.15.167", "root": "ksu-lkm" },
  "stealth_tier_used": "L2",
  "driver": { "name": "ditpro-kpm-read/write", "version": "1.4.2", "handshake": true, "channels_used": ["phys_read", "hide_proc"] },
  "anchors_hit": ["openInMemoryDexFilesNative"],
  "env_gates": [{ "gate": "ro.debuggable", "passed": true }],
  "artifacts": [
    { "name": "classes_0xd0000000.dex", "kind": "dex", "sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "size_bytes": 4194304 },
    { "name": "collector.log", "kind": "runtime-log", "sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "size_bytes": 4096 }
  ],
  "errors": [],
  "residuals_accepted": ["kernel-hook-residual", "proc-visibility"]
}
```

**10.3 hygiene.json（工件卫生目录，双向基准）**

tell-surface 思维（§9）：一行 = 一个可观察面 = surface（能被看到什么）× observer（谁在看）× L0–L2 缓解 × residual（做满仍剩什么）× 裁定。工单按 `hygiene_version` 对齐目录版本，manifest 按通道 id 登记残余；改目录 = 协议变更，走版本升版。定律不变：进程内扫描者对进程内 agent 有主场优势，耐久隐身必须比观察者高一个权限层级。

| Field | Semantics |
|---|---|
| `$schema` | literal `"exuvia.hygiene"` |
| `hygiene_version` | `3` |
| `channels[].id` | 通道标识（kebab-case，manifest.residuals_accepted 的引用键） |
| `channels[].surface` / `.observer` | 可观察内容 / 观察者位置 |
| `channels[].l0` / `.l1` / `.l2` | 各隐身档缓解手段（不适用 = `"n/a"`） |
| `channels[].residual` | 做满缓解后的残余痕迹 |
| `channels[].residual_accepted` / `.decision` | 残余是否已裁定；裁定原文 + 日期（无 = null） |

Example (CI fixture)——即当前目录全量内容：

```json
{
  "$schema": "exuvia.hygiene",
  "hygiene_version": 3,
  "channels": [
    {
      "id": "fs-artifacts",
      "surface": "释放到文件系统的运行组件（采集器本体、临时目录与文件名）",
      "observer": "in-process scanner + app-layer filesystem view",
      "l0": "目录与文件名随机（随机长度 + 随机字符），或放应用层无权限路径",
      "l1": "memfd 内存文件执行，零文件系统落盘",
      "l2": "内核侧加载执行，应用层无句柄",
      "residual": "memfd 句柄仍见于 /proc/self/fd（随机名承载）",
      "residual_accepted": true,
      "decision": null
    },
    {
      "id": "transport",
      "surface": "主机↔守护进程会话（E2EE 加密 TCP，铁律 5）与采集链路痕迹",
      "observer": "in-process scanner（/proc/net/tcp 枚举、connect 扫描）",
      "l0": "反向拨号：设备零监听口",
      "l1": "逐会话新密钥 + 随机填充，线上无明文、无尺寸指纹",
      "l2": "内核 /proc 过滤隐藏会话条目（壳无关原语）",
      "residual": "/proc/net/tcp 中已建立连接（未过滤时可见；内容恒为密文）",
      "residual_accepted": true,
      "decision": null
    },
    {
      "id": "in-process-agent",
      "surface": "目标进程内 agent 的可观察面：maps 条目、额外线程、hook 痕迹",
      "observer": "in-process scanner（主场优势方）",
      "l0": "n/a——注入整体否决后目标进程内无任何我方 agent",
      "l1": "n/a",
      "l2": "passive 全内核侧读写，目标地址空间零我方映射；active 的触发器形态另行立项（触发 ≠ 注入读数），落定后本行复审",
      "residual": "无进程内驻留窗口——观察面随注入否决整体消失",
      "residual_accepted": true,
      "decision": "maintainer 裁定 2026-11-03：注入整体否决——任何向目标进程注入代码或添加映射的手段永久出局"
    },
    {
      "id": "proc-visibility",
      "surface": "采集链进程对目标与系统扫描可见（/proc walk、进程名）",
      "observer": "system-wide scanner + in-process /proc walk",
      "l0": "argv 随机化、短生命周期",
      "l1": "工作目录与父进程链清理",
      "l2": "内核驱动 hide_proc 通道隐藏采集链全部进程",
      "residual": "目标 /proc/self/maps 视图内无我方可滤之物（纯外部只读）；采集链进程存在本身由 hide_proc 承载，生效前瞬时窗口不可归零",
      "residual_accepted": true,
      "decision": null
    },
    {
      "id": "kernel-hook-residual",
      "surface": "被钩的两个死 syscall：lookup_dcookie(18)、quotactl(60)",
      "observer": "理论信道：应用层对这两个号码做行为探测（构造参数观察返回值）",
      "l0": "n/a",
      "l1": "n/a",
      "l2": "非魔法参数原样透传，行为与未钩内核一致",
      "residual": "钩子本体在内核侧存在",
      "residual_accepted": true,
      "decision": "maintainer 裁定 2026-10-24：即使内核侧有残留，应用层也检测不到，不构成问题——无壳审计 syscall 行为"
    },
    {
      "id": "timing-window",
      "surface": "采集行为的时序暴露（CPU/IO 突刺、启动耗时变化）",
      "observer": "in-process 行为分析",
      "l0": "一次性采集：所需隐身窗口秒级",
      "l1": "错峰执行，错过 init 窗口",
      "l2": "内核侧读写，目标进程内零活动",
      "residual": "秒级窗口无法归零；持续对抗（月级暴露）的隐身标准不适用于一次性采集",
      "residual_accepted": true,
      "decision": null
    }
  ]
}
```

**10.4 session.json（会话消息词汇表，双向共用）**

E2EE 会话控制面的共用语言（2026-11-03 裁定：词汇表进主协议，语言双向共用）。控制面走 `speak()` 加密聊天帧（单帧 ≤64KB，工单 JSON 远在其内）；数据面（tar.gz 工件）走载体流式文件族（`file_begin`/`file_chunk`/`file_end` + `FileDelivered` 回执），不占词表。消息 = JSON 信封：

| Field | Semantics |
|---|---|
| `$schema` | literal `"exuvia.session"` |
| `session_version` | `1` |
| `kind` | 会话词（下表九词，封闭集） |
| `seq` | 发送方单调序号 |
| `order_id` | 工单幂等键；与工单无关的消息 = null |
| `body` | 词义载体——字段约定见词表，逐词随守护进程实现钉死 |

词表（方向硬性，反向收到 = 协议错误）：

| 方向 | kind | body 约定 |
|---|---|---|
| 主机→羽化 | `workorder.assign` | workorder.json 全文（§10.1）；下发即排队执行 |
| 主机→羽化 | `workorder.cancel` | 撤销在跑工单（order_id 指定） |
| 主机→羽化 | `status.query` | 查询守护进程/工单状态 |
| 羽化→主机 | `workorder.ack` | 收讫回执 + 能力核对结论；不符 = 响亮拒绝（`accepted` false + 原因） |
| 羽化→主机 | `progress` | 进度回报（枚举数 / 已挖取 / 已用时） |
| 羽化→主机 | `event` | 结构化证据事件（探针事件流：env / dex_region / dex_object / dex_identify / drv_* / zero_trace 等——事件名表随采集器实现滚动，信封不锁） |
| 羽化→主机 | `status.report` | status.query 应答 |
| 羽化→主机 | `error` | 大声拒绝三件套：code + detail + hint |
| 羽化→主机 | `done` | 完工声明（body = manifest.json §10.2；tar.gz 随后经文件族到达，以 FileDelivered 收讫） |

断线与幂等：无保活帧（裁定 27——周期流量 = 时序指纹）；线死事件即知，守护进程按本机配对配置重拨，主机按 `order_id` 幂等重发；作业死线 = 工单 `window_s` + 富余。

Example (CI fixture):

```json
{
  "$schema": "exuvia.session",
  "session_version": 1,
  "kind": "workorder.ack",
  "seq": 2,
  "order_id": "wo-20261024-001",
  "body": { "accepted": true, "capability_check": "ok" }
}
```

## 11. Version anchors

```text
SKILL_VERSION: 1.16.47
handoff_version: 1    goal_version: 1    proposal_version: 1
workorder_version: 5    manifest_version: 2    hygiene_version: 3
session_version: 1
```

- File version = methodology + §8 fence snapshot. Format changes start in fixtures, serde types follow, CI binds both directions.
- **Anchor discipline (blood lesson, twice earned)**: bumping SKILL_VERSION must edit `src/version.rs` in the SAME commit — a title-only claim leaves the anchor stale and the test green (2026-12-27: 1.16.20/21 claimed in commit titles, anchor stayed 1.16.19 until 1.16.22 restored it here).
- Full per-version history (one battle entry per release since 1.3.0) lives in [CHANGELOG.md](CHANGELOG.md) — kept out of this file on purpose: §11 is an anchor, not a narrative.
- 1.16.22: 1.16.20/21 title-claimed-but-unanchored, restored and merged — Battle-5 precedents into §7 + new-sample SOP into §1 + doc split (SKILL=manual / AGENT=archive) + README bilingual rewrite + StubSafe arity boundary; §11 battle entries moved to CHANGELOG.md.
- 1.16.23: E1 Chrysalis 靶场毕业（第六战）——自有靶子 method-extract 7826 体抽取→全管线修复→真机 PASS；五缺陷链收口（642eed5 四缺陷补锚 + Restore 墙形真身索引修复 + restore_count 解析断链）；§7 增真值审计纪律（成品 vs 原包对账 + baksmali 三盲区 + code_item 域级 diff 等价分类法）。
- 1.16.24: E2 Chrysalis dex2c 毕业——干净翻译形态对 jnitrace/trace2smali 合成线十一连缺陷照出全修（.so 选 lib/ 零样本证据甄别 / GBK+pathsep 同族两漏网 / --trigger 触发类级 fill set / LIFECYCLE 补 listener 族 / 非 V 返回 / this 头部直供 / CallNonvirtual mid= 透传 / max_arity mid= 形态 / IsInstanceOf JNI_TRUE / ViewGroup 状态机分支保真 / import re）；18 native 全填 + verify_device PASS + 协议页真实渲染。
- 1.16.25: E3 Chrysalis dex-vmp 判型首战——CVM 谱系分层（指令编码级 vs 二进制解释器级）+ 两判型判据（stub VA 分布 / trace 同形性）+ 修复线对指令编码级 CVM 免疫实证（零代码改动 18/18 填体真机 PASS）。
- 1.16.26: E4 Chrysalis --verify-integrity 毕业——签名绑定防御对修复线结构性失效实证（绑定锚在壳自己的运行时里，摘壳=防御与执行点同灭）：加固原包真机 PASS（绑定完整）+ 修复版（fresh cert+内容改动，pins 全失配）真机 PASS（surgery 摘 factory → .so 无人加载 → 绑定检查永不执行）；残留 integrity.v1(48B)+dormant .so 无害。E1-E4 四战全毕业总账：E1 五缺陷+E2 十一缺陷全修、E3/E4 零缺陷免疫实证。
- 1.16.27: E5 Chrysalis 真实 multidex Compose App 毕业（第八战）——905 native 桩跨 4 翻译 dex 全填 + 真机闭环（E5Probe 语义输出 / 进程存活 / 零 FATAL）+ verify_all ALL GREEN + E2 mini 回归 PASS；三大定向缺陷（wide[J/D] 返回链 / 跨类同名 trace 碰撞 / 普查触发模型[.so 描述符证据裁决]）+ ~20 衍生判例 23 轮真机实弹；接口判别静态表→全发货 dex ACC_INTERFACE 普查根治（kotlin.Lazy 误派 = 白屏+转屏 FATAL 同根因两形态，1730 接口 vs 静态表 20）；两条合成范式边界入册（纯 Kotlin 计算图零 JNI 观测 / runCatching 控制流不可恢复——壳强度与修复线能力边界的双向实证）。
- 1.16.28: E6 Chrysalis hybrid 混合后端毕业（第九战）——靶场 v1.0.0 CVM 越界修复后的补做：hybrid（465 vmp + 347 dex2c 同 .so 双后端）加固真实 App → 修复 → 真机闭环（E5Probe wide 全链真实语义 / 零 FATAL / pid 存活 / verify_all ALL GREEN / E2 mini 回归 PASS）+ PRE-FIX 验收 v1.0.0 真实尺度 vmp 自身可跑；四判例链（跨 repair 污染[工具链 hash 目录幂等共享 + smali_root 不清空 → 2292 残留类含重复 MainActivity 顶替真类] / CVM Throw 死路径[线性解释无 unwind + jnitrace ExceptionCheck 恒 0 → receiver 错乱 iget 跨家族诚实跳过] / skip 后零值生产[definite-assignment] / Object 宽化透传[checkNotNullParameter null 字面量]）；转屏范式边界第二数据点（三调用方形态一致）。
- 1.16.29: E7 Chrysalis method-extract CHRY 档案毕业（第十战）——白屏范式边界正面突破：CHRY v1 档案（AES-256-GCM，体按 method_idx 键）解密 → 905 真体 donor → restore 嫁接 903 → 真机 E 系九战首次 UI 完整渲染（真 ComposeView + 协议页全文本）+ 转屏三连零 FATAL（runCatching 真体在场）+ E5Probe 真值 + verify_all ALL GREEN + E2 mini 回归 PASS；universe 缺 extra-dex 判例（761/905 系统性误拒，E1 单 dex 无暴露）；场景 B 定案：key 不进 APK，GCM 认证加密对攻击者结构性失效、对加固者可逆（key 即后门）——边界属修复线选择而非绝对能力（合成线受 JNI 观测范式约束，嫁接线无此约束，档案可得时嫁接线首选）。
- 1.16.30: B1 tosks B 层首战·中场（采集线序列首战）——B 层（内核写触发）真壳破荒：tosks 网络探活防线全谱（connect 114.114.114.114:53 失败即 abort，离线设备启动即死）+ 探活伪造链实战击穿（Android 路由层拦截认知：ENETUNREACH 在路由层 DNAT 不触达，多路由表 fwmark 分表 + 32000 兜底；正确链 = lo 路由 + pref 50 规则 + DNAT + 本地监听 → abort 消失实证）+ 壳逆向坐标全谱（解密 0x96020 弱 XOR/轮询收割 0x95664/.bss 决策字段族）；卡点：样本无签名（META-INF 无 v1 证书）——完整 B2 闭环待有签名原始包；教义补强：环境条件伪造是写触发的前置（反环境防线先于解密链）。
- 1.16.31: NV1 tosks So VmProtect native VM 免疫实证毕业（第十一战·CVM 谱系第三层）——VMProtect 血统 native VM 对修复线行为级工具全免疫：判型三连（纯 native VM 化零宿主扰动/VMProtect 劫持模式 per-fn key+跳解释器/导出表边界——内部函数不可保护）+ 免疫双发（单函数 22 行 trace 逐字节同形；自造 5 导出函数靶全 VM 化 5/5 trace 逐行 IDENTICAL，覆盖 4 JNI 操作族）+ 真机行为 PASS；族知识定案：虚拟化只重构执行机制不改行为面——对机器码级仿真透明，VM 防御价值仅限静态反编译与人工调试；CVM 谱系免疫记录：dex 指令编码级 ✓ / native 解释器级 ✓✓ / dex 解释器级（ijm_vmp）唯一未实证层；流程判例：tosks 加固 Pro 产线缺陷（hello-world 探针证全 App 无产出）+ 签名校验×随机签名配置互斥。
- 1.16.32: B1 tosks B 层首战·真壳活靶采集成功（1.16.30 续战）——B 层采集线首次在现役全防线真壳上完成载荷采集：debug 原签名重签（三通道校验过）+ 环境隐藏过全检测 → 壳完整脱壳装载存活；`[anon:dalvik-DEX data]` 映射定位法 + exec-out 管道 dd 直读 → 4+4 区全收 `dex\n039`（226/251 类明文）；B2 抽取证物（n7 墙类载体：MainActivity 10 桩独立 dex 按需装载）；tosks 反 dump 堆抹除实证（320MB+384MB 堆零魔数，唯 DEX data 区存活）；决策位不在 so .bss（双快照零变化）；上靶判例：tosks 回填产品缺陷（DrawScope）+ 抽全类配置触发。
- 1.16.33: B1 修复线闭环毕业（第十二战·B 层采集→修复全链首闭环）——tosks 真壳收割载荷 → 修复管线 → 装机存活 verify_device 五门 PASS + 20s 长尾稳定；七病理全修（AXML UTF-8 池盲区手术失效 / R 类三无合成补丁 / startup meta-data initializer 节点手术[lab 工具] / DEX ids 64K 静默拒载→DexSplit 入仓+repair_all 自动 shard 门 / 双 dex 容器区[21MB 区 = 5.2MB+16.1MB@0x4ef000，旧收割与 doctor P7 trim 双重漏收根因] / StubSafe 工具链双副本版本坑[缺 35c 修复误杀 TrieNode clinit] / dexclean per-dex 可达性盲区误剔 Guava→8s 后台闪退）；诚实边界：app 自家 25 类 dex2c 抽入 native（Java 真体内存零存在）→ 白屏存活 + 库生态全真体恢复。
- 1.16.34: B1 修复链完全工程化（1.16.33 续战收尾）——两个 lab 手工步骤入正式管线：**rsynth.py**（R 类三无兜底自动化：dex R 族引用扫描→arsc mini-walker 提取→smali 合成→extra 通道注入；真 arsc 实测 0x7f0c002b 命中；R$styleable 大数族响亮跳过）+ **meta-data 节点手术**（repair.find_dead_meta_surgery/remove_meta_nodes：value="androidx.startup" 窄标记 + definitive 类缺席判据；A5/A6 双锚）；embed.rs 内嵌表补 rsynth.py；**1.16.33 勘误**：emoji2/ProcessLifecycle 两 Initializer 定义实际在 hidden1——当时的"死链"判型是不完整输入集误诊，definitive 判据在完整输入下自洽放行（meta-data 不摘，capability 更完整）；**零 lab 全自动重放**：原始 b1-target2.apk 直入管线（无预手术/无手动 rpatch）→ 13 dex 成品，11 关键类定义齐备 + ids 全合规；**真机补验 PASS**（五门 + 20s 长尾 + 35s 复探稳定，零 lab 形态装机验收收口）。
- 1.16.35: 回归批次 + 锚过期债清偿——E 系四连真机回归全 PASS（E2 mini/E5/E6/E7——1.16.33/34 大改动对历史毕业能力零回归）；全量 selftest 25 函数首跑抓出 P13 过期锚（1.16.20 v119 判据放宽"界内即可"未同步锚——旧锚断言 must-be-move-exception 时代语义）；锚更新到新语义（合成伤口改界外 0x2E）后 25/25 全绿；锚纪律新形态："判据变≠锚跟"——判据放宽/收紧 commit 必须同步重写合成伤口锚；全量 selftest 升格为战役收尾标准门。
- 1.16.36: NP Dex 虚拟化首战毕业（第十三战·CVM 第三层收官）——纯 Java VM 载体（983 程序类 np.proguard.vmp.programs.* 集中 classes14，零新增 so，类壳保留 + 方法体 VM stub）经管线免疫真机 PASS；新病理 **per-dex 可达性 × 跨 dex 载体**（974 个 type_ids 引用跨 6 个 stub dex，声明级 BFS 边不可见）；**跨 dex 引用回收通用判例**入管线：全 foreign 判决延迟 + type_ids 引用面证据（非空 = 载体保留 / 空 = 垃圾照丢）+ boot/LIB/SHELL 防伪证双向过滤——替代前缀打地鼠（维护者裁决"效率准确率第一，不是必须追求形式"；NP 前缀撤回因遮蔽通用通道的靶上验证）；CVM 三层谱系免疫全收官（dex 指令编码级 ✓ / native 解释器级 ✓✓ / dex 解释器级 ✓✓✓）。
- 1.16.37: 豁免形态正交性判例（知识增补）——撤 guava/lsposed/jspecify 三豁免对 B1 靶静态重分诊实验定案：三豁免全为混合 dex 类级形态（f1 victim=16 而所在 dex keep=2828 → app≠0 → 类级剔除路径，整 dex 回收通道永不触发；跨 dex faces 证据仅 2/16，余 14 类为同 dex 注解/内部类引用）——LIB_PREFIXES（类级）与 cross-dex salvage（整 dex）覆盖域正交互补、豁免保留由实验定案非习惯；dexclean B1 注释勘误（rootless→混合 dex 类级）；MT 管理器 APK 保护功能下架情报入档，侦察线砍除、火力集中 NP 剩余形态。
- 1.16.38: NP Apk函数抽取壳首战毕业（第十四战）——dpt-shell 血统（code_cache/i11111i111.zip 落盘 + dpt-libs + hollow 巨物 dex[9.5KB 活跃结构 + 66.8MB 尾挂] + app 命名空间壳类）；三轮病理闭环：①mmap 页污染 padding（内存收割 dex 原样发货 → ART file-path 拒载，全量重序列化解决）②NP refiller 截断 bug 191 类（donor 整类回退）③**全库注入钩子**——15,082 类被注入 private-static-synthetic 混淆静态方法（PoIf/ynzgWZ/sDRWV 族）+ <clinit> 改写调钩 + XOR const 解密 Class.forName 壳私有类（AppInitializer.sDRWV 实证）→ **成员级手术判据**（np3-only 成员=注入删除；保留方法体调被删钩 → donor 同名方法体替换；共同成员保留 NP 回填真身）——三判据家族（unreadable/壳私有引用/成员漂移）入 lab 工具 ClassGraft.java；新采集法：**静态 zip 基底 + maps 段页替换**文件轴精确重组（优于堆扫描）；真机 PASS（pid 29672）。手写 class_data 解析第三次踩 1.10.8 坑（virtual 列表 mid 跨列表累积）——永久教训：dex 解析一律用工业级工具。诚实边界：donor 依赖为 --reference 内部测试语义；生产无 donor 退路 = 删注入 + nop <clinit> 钩子调用（管线化方向）。
- 1.16.39: NP DEX2C 首战毕业（第十五战·NP 第四形态）——诚实翻译形态判型（零壳/零劫持/零防线：+757 native+no-code 桩、libstub.so 标准 lib 目录单 JNI_OnLoad 导出 RegisterNatives、排除表外 app 类全译）；**无壳修复时代错位**三连修——E5 时代三门的"native lifecycle 桩=壳抽取孤儿"前提在无壳产物反转（桩+so=完整活体）：①hollowfill 无壳预检门（hollow_precheck.py 三面：manifest 劫持/壳类/壳资产，全空=免疫跳过填体）②分诊 --immune（foreign 全保——native 桩的引用边在 so 机器码里，dex 层可达性永不可见，np.dcc.protect.EntryPoint 运行时桥判例）③StubSafe --no-synth（native lifecycle 保活，NOP-wall/ctor-stub 验证器硬规则不放宽）；pipeline.rs immune_mode 跨阶段携带；双副本判例执行（StubSafe.java 仓库正本同步）；真机 PASS（pid 1574）；selftest 新增 test_hollow_precheck 四面锚 + 全量 ALL GREEN。
- 1.16.40: 战役重放回归锁（维护者方法论质疑的机器化收口）——"打新靶会不会漂离旧靶"的答案制度化：trackb/replay_suite.py + golden/ 四战金样（b1 tosks / np2 CVM-L3 / np3 dpt 抽取壳 / np4 dex2c 免疫），重放 = 纯本地确定性计算（零设备，~20s/战），判决行家族（clean/hollow/surgery/rsynth/deweave/stubsafe 汇总/shipped/sign + JSON 汇总域）精确比对 + 大宗行（keep-*/restore/doctor）count+sha256 排序哈希压缩；temp 路径归一。**确定性实证**（连续两轮四战逐行一致）+ **历史交叉验证**（b1 金样合成计数 0/1/0/0/1/0/0/7/0、壳资产 4、np2 classes14 salvaged 974、np3 ProxyApplication 手术、np4 final_size=18925922 与历史 PASS run 逐位一致）——1.16.36-39 全部改动对旧靶零漂移的机械证据。**设计法则入册**：管线改动两分类——守卫条件分支（新世界行为藏世界检测后面，1.16.36/39 形态）与共享谓词改宽（wall/LIB 表，高危类，须全量重放+真机）；金样纪律：--update-golden 仅允许伴随显式行为变更记账，静默漂移 = 门禁失败。
- 1.16.41: NP APK-VM 首战毕业（第十六战·NP 第五形态）——**NPVMP native 解释器级 VM 判型 + 零代码改动免疫**：双 so 分工判据（libnpprotect 单 JNI_OnLoad 导出=注册器 / libnpvmp 268KB=解释器引擎，NP 本体自护同款）+ 792 native 桩 + Apk-VM 3.2.26 报告；与 np4 结构同型（桩+lib so+RegisterNatives）本质差异 = so 内是自定义 ISA 而非机器码；诚实形态（无壳无劫持无防线，原生产物装机 PASS）；**免疫链形态无关性第二实证**——1.16.39 三门（预检/foreign 保/keep-native）对 native VM 直接生效零改动（np.manager.Protect VM 注入类 immune 保住 + 桩全保活 + 合成零），真机 PASS（pid 28061）；CVM 谱系战法总账：结构修复线（嫁接/合成/收割）攻壳形态，**免疫线（形态无关三门）覆盖一切诚实产物**——引擎形态（机器码 vs VM 字节码）不再是修复线需要理解的维度；重放锁扩至五战全绿（np5 入锁 96 行）。
- 1.16.42: NP 控制流混淆 8.0 首战毕业（第十七战·NP 第六形态·最干净一战）——**分诊天然透明免疫**（零代码改动 + 免疫门未触发 + 分诊零 foreign）：判型 = DEX优化（Jar2Dex D8 全量重编译）+ 扁平化 2.0（保护面 dex 膨胀 +159%~+280 倍）+ 数字混淆 + 指令替换 + **Unicode 不可见字符隐名辅助类**（~1418 个藏 android.support/androidx 库命名空间——NP 本体自护同款手法借库生态藏污）；纯 Java 层（DELTA native+0 nocode+0）、baksmali 13 dex 全量零错误（NP 混淆器实现质量过关，无 NP3 refiller 式截断前科复发）；隐名类被 LIB_PREFIXES/混淆短名判据自然 keep——混淆族对修复线**结构性透明**（不搬方法体/不加载体/不改引用结构，只在方法体内重排指令+生成同生态辅助类）；真机双 PASS（原产 29959 + 免疫成品 30642）；重放锁扩至六战全绿（np6 入锁 93 行）。NP 六形态全毕业，仅剩：一键保护 / 超级混淆 5.0。
- 1.16.43: NP 超级混淆 5.0 首战毕业（第十八战·NP 第七形态·混淆谱正交维度收口）——**符号重命名引擎判型 + 分诊天然透明**：与控制流混淆 8.0 正交（名字替换 vs 指令重排）；super_report.json 金证据（renamedClasses 191 / renamedFields 360 / 反射安全保留面 195 方法+103 字段名 / unresolved 25 诚实报告）+ mapping.txt（`Auxiliary$$ExternalSyntheticLambda0 → ۠ۥۦ` Unicode 隐名字典 ProGuard 血统）+ 双报告 = 病理定位资产；结构零变化（类数/方法数与基包全等、DELTA native+0 nocode+0、baksmali 13 dex 全绿）——**重命名不触碰任何修复线判据**（引用图/可达性/结构全保持），分诊零 foreign、零手术、零合成；真机双 PASS（原产 1025 + 成品 1555）；重放锁扩至七战全绿。NP 生态收官总账：七形态全毕业——加密族（字符串加密/资源 ID）✓、CVM 谱系（Dex 虚拟化 L3/APK-VM native L2）✓✓、翻译族（DEX2C）✓、壳族（函数抽取壳）✓、混淆族（控制流 8.0/重命名 5.0）✓✓；战法谱三级定稿（结构修复/免疫门/天然透明）；仅剩一键保护（组合拳形态，预期=已毕业形态叠加）。
- 1.16.44: 重放锁可移植性语义（维护者边界勘定）——金锁输入样本天然维护者机资产（商业加固器产物 user-side，与 dexlib jar 同政策，仓库只运源码与金样）；金样在仓内 = 冻结证据 + PR 行为变更的 review 可见 diff（不跑也挡静默漂移）；可移植 CI = 合成 selftest 职责，金锁跑在管线改动落地的机器——**修 bug**：无样本机全 SKIP 曾冒充 ALL LOCKED，现 NOT EXERCISED 大声失败（跳过≠通过）+ 部分跳过透明注记（ALL LOCKED (N/7 runnable)）；docstring 边界入册。
- 1.16.45: **NP 生态完全收官**（第十九战·一键组合拳终验）——组合 = 控制流 8.0 → DEX2C → VM 三 pass 串联（加工顺序用户实报）：三报告共存 + **三 so 共存**（libstub 6.7MB——翻译控制流膨胀体 / npvmp+npprotect VM 双 so）+ native+865 桩（np4∪np5 并集 + 控制流辅助类也被后续 pass 处理 81 个）+ 双运行时桥同包（np.dcc.protect.EntryPoint + np.manager.Protect）；baksmali 13 dex 全绿（组合引擎栈健康）；**免疫链终考 PASS**——零代码改动吃下组合拳（immune: 3 foreign kept 双桥全保 + keep-native 桩全保活），真机双 PASS（原产 6924 + 成品 7723）；重放锁八战全绿（8/8）。**NP 战役总账（八战·两厂商·CVM 三层谱系全免疫）**：tosks（B1 采集+修复全链）+ NP 七形态（字符串加密/Dex 虚拟化/函数抽取壳/DEX2C/APK-VM/控制流 8.0/重命名 5.0）+ 组合拳；战法谱三级（结构修复 b1-np3 / 免疫门 np4-np5+np8 / 天然透明 np6-np7）；方法论资产：跨 dex 载体回收、三判据家族（ClassGraft）、无壳预检门、成员级手术、maps 页替换收割、重放回归锁。NP 生态关闭；下一前沿候选：MT（保护线已下架待侦察）/ 资源加密线（3.0/内容加密/RES 混淆）/ milk 变体 / DEX2C PRO。
- 1.16.46: NP 资源加密线首战毕业（第二十战·NP 第八形态·**功能性活壳**判例）——RES资源混淆+加密资源文件 3.0：真 dex 全部原样发货，壳（ShellApplication）承载资源解密运行时（xhook native 解密器 + 1.55MB 加密 blob，950 条目打包进 assets 下 ~20 层 Unicode 混淆路径）——摘壳=摘解密器=资源死，与 tosks/dpt 死壳（真 dex 不在包内）相反，诚实/壳二分法被打破——预检三面（manifest 劫持命中）正确分派壳形态，但手术判据必须 presence 化。三判例：①**presence 一票定夺**（R1 活壳误杀）——启发式模式串（`'protect.'` 误杀 `np.protect.assets.ShellApplication`）永不覆写在场事实：dex_classes 非 None 时在场性定夺，启发式只服务 None 场景（A2b 三向锚 live/dead/no_set；b1/np3 壳类都不在 ship 集，历史回归安全）；②**常设预检**（R2 免疫门缺口→55 Unicode 隐名助手被分诊剔，NoClassDefFoundError at ShellApplication.<clinit>）——预检从 hollow 门内提升为管线常设：任何修复存在剔除动作前必先回答"本次修复真的在摘壳吗"（三面空=免疫 foreign 全保），np9 机制 Java 层+非 lifecycle native → 原门静默；③**zip cp437 raw-name 保真**（R3 机制字节毁伤→Resources.addLoaders NPE）——NP 写 zip 时 UTF-8 名字节不置 0x800 flag → Python 读名按 cp437 解码 mojibake → 3.13 zipfile 写回无条件重置 UTF-8 flag → 名字节改写 → native 机制字节精确查找 blob 失败；修 `_RawNameInfo` 覆写 `_encodeFilenameFlags`（3.13 返回序 (filename, flag_bits) 名在前），本地头与 CD 双覆盖；A2c 锚 byte-exact + flag 0x0000 + 反向控制锚（裸 writestr 必毁字节——Python 语义漂移哨兵）。真机 PASS（pid 13509，immune: 55 foreign class(es) kept）；九战重放锁 ALL LOCKED (9/9)。判型观察：成品 addLoaders 串在 dex 零命中（native/加密串调用者）；Defender 对资源加密产物判木马。资源加密线未尽形态：加密资源文件内容（测试期，安卓 5-14）/RES 混淆单项对照。
- 1.16.47: **项目收口批**（维护者裁决"追魔改小形态意义不大，同步 README 准备 release"）——①**§8 fence 总篇条目 4**（triage-spectrum 判型分派谱）：常设预检三面（manifest 劫持/壳类/壳资产）→ 三线分派速查（结构修复=死壳判据族与工具族 / 免疫门=诚实 native 载体三门 / 天然透明=纯 Java 变换零处理）+ 跨 dex 载体回收线 + zip raw-name 保真纪律；vendor-neutral，二十战全 device-confirmed 汇总，TOML parse 锚 5/5。②**README 双语 release 同步**：dual-use 置顶警示块（What-it-is 末 + Disclaimer 顶，ScreenshotFaker 对标）、无遥测无后门自证、社区贡献免责条款（观点归贡献者+厂商中立规则同等约束）、trackb 31 件、二十战/九形态/三层 VM 免疫/采集线闭环数据、B 层写触发 staged→delivered、Release 下载+SHA256SUMS 校验语境（Chrysalis 对标）；免责与非商业声明全文保留只增不减。③**金样路径归一**：判决行 lab 前缀 `<LAB>` 归一（temp `<TMP>` 之外的第二通道）——维护者机绝对路径永不冻结入仓；九战金样全量重生成 + 全量 check ALL LOCKED (9/9) 确定性复验。④Cargo 0.1.0→**1.0.0**（release 版本轴，与 SKILL_VERSION 分轴）。
- Before adapting to a new environment, compare `exuvia --version` against these.
