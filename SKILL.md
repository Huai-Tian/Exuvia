# SKILL — Exuvia

Exuvia: deterministic Android unpacking + repair pipeline. Two product lines in one binary: (a) `exuvia packed.apk` → dissection handoff (L1 skeleton + debt + evidence), zero LLM tokens; (b) `exuvia repair` → one-command dump-to-runnable-APK repair (§7). Extraction doctrine is dual-engine (§9): the static engine keeps reconnaissance and repair; the dynamic engine — a standalone collector binary, never part of this one — does shell-agnostic runtime extraction, coupled to exuvia only by versioned contracts (§10). §3/§4/§10 are format DRAFT v0 (maintainer audits fields); fixtures here are the source of truth for serde types.

## 1. Actions

**NEW-SAMPLE TRIAGE SOP（新样本从零到毕业；五战沉淀的路线决策，Battle-5 定稿）** — face a fresh packed APK in this order:

1. **Recon & type**: run the dissection handoff (`exuvia <packed.apk>` → `REPORT.json` + `debt.json`); classify against the profile-fence families (§8) — the family decides the road, and family guidance injected in work packages outranks general intuition.
2. **Route by family**: wholefile-encrypt → `exuvia hunt` container decryption (fence recipe 1); dex2c-translate → jnitrace + trace2smali desktop synthesis (recipe 2); **extract+nop-fill lazy-decrypt → the dump-donor road below** (Battle-5 discipline; P5-1 ArtMethod harvesting is the complementary channel — mirror-dump carries whole trees, ArtMethod harvest carries scattered bodies without idx→name mapping); extract-rebuild-b2 → collector-contract recipe derivation (recipe 3).
3. **Dump-donor road (lazy-decrypt families; the session-executed set = the donor set — a dump at rest is wall-rich, each dump's true-body set is exactly what the SESSION executed)**: early dump as baseline → **interaction-tiered late dumps** (T1 heavy scrolling wakes gesture lambdas → T2 the app's primary flow wakes the tap/recompose chain → T3 deep-feature abuse — refresh buttons that restart full subsystems, panels, dialogs, long polling — wakes the detection/business chains) → strip stale `debug_info_off` after cross-validating code_offs early-vs-late (smali-tree route only; ART never reads it) → baksmali → union-merge (latest tier as base, older as insurance; a method where ANY side is true wins; wall predicate strips annotation blocks, ALL `.xxx` pseudo-instructions, label lines) → residual-wall audit (covdebt) → **three-way disposal: SALVAGE first (zero-translation) → SYNTHESIZE (StubSafe contract bodies; the six ART-verifier disciplines, §7) → BYPASS on no-op evidence** (services-file locating + semantic proof; keep the consumer's plumbing intact — mode-sensitive arguments are never repurposed) → rebuild → device closed-loop.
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

The industry gap this closes: dumpers (third-party services, FART, frida hooks) produce DEX, but nobody repairs the APK so the dumped DEX actually LAUNCHES — the shell's markers (wrapper Application in the manifest, stub dex, native loader assets, woven bytecode, frozen native stubs) are still in the APK. `exuvia repair` removes the shell's protection and rebuilds an installable, v2-signed APK in one command:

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
| restore | dexlib2 Restore | merge method bodies for shell-extracted stubs (native+no-code), nop-wall bodies (extraction+nop-fill family) and pure forwarding shells (the family's gutted-callback shape: exactly one invoke + one return, optional move-result plumbing) from every source that carries them (§ sources below); donor admissibility is by INFORMATION, not shape (finding #11): a nop-wall source body never donates (wall over wall restores nothing), an instruction-identical source body is skipped (grafting it would only fake the count), and a source body whose references dangle against the shippable-class universe + boot classpath is rejected (a packer bridge call must never be imported — better an honest wall than a NoSuchMethodError); shell-SHAPED one-line delegates DO donate — a wall target is already proof of extraction |
| stubsafe | dexlib2 StubSafe | synthesize contract-equivalent bodies for lethal stubs no source could fill (native lifecycle stubs; nop-wall lifecycle bodies on framework-carrier classes; nop-wall CONSTRUCTORS — a wall `<init>` never verifies: "Constructor returning without calling superclass constructor" is a load-time VerifyError shell-free, so the minimal legal `this()/super()` + `return-void` body is synthesized); final standard-layout re-serialization |
| surgery | axmltool+repair | remove `<application android:name="WRAPPER">`, strip shell asset entries, swap classes.dex |
| sign | sign2 | fresh APK v2 signature (RSASSA-PKCS1+SHA2-256) + zipalign semantics (4-byte aligned entries, resources.arsc STORED) |

**Method-body sources, in order** (shell extraction freezes methods as `native + no code_item` — the body lived in the runtime hook; once the shell is gone such a stub dies with UnsatisfiedLinkError):

- `--dump <dex>` (repeatable) — third-party dumps / earlier unpack-stage output. THE PRODUCTION PATH: a dump taken at the right moment carries decrypted bodies; several dumps are complementary (each source is tried; any source carrying a body wins).
- `--reference <dex>` — the unpacked original. INTERNAL TESTING ONLY (production has no original; same merge mechanism as `--dump`).
- no source — StubSafe fallback: `native + framework-lifecycle name` is the shell's tell (a legal native lifecycle override cannot exist — the template-method contract requires the super chain). The extraction+nop-fill family (爱加密-style) leaves the twin tell: a LEGAL code_item whose body is a zero wall (instructions exclusively nops / zero-literal consts / returns, ≥1 return — nop padding NOT required, finding #12: a getter-sized carve is a bare zero-return stub with no nop at all; a genuine zero-shaped body is donor-decidable — identical-skip keeps it byte-exact — and donorless it verifies and stays). A residual try table does not disqualify, this family guts handler code to nops too. StubSafe synthesizes the contract-equivalent minimal body (`invoke-super {pN}, Super.sameSignature` + return, ACC_NATIVE cleared) for native lifecycle stubs AND for nop-wall lifecycle bodies on framework-carrier classes (the superclass chain must reach an external non-`Object` ancestor — a lifecycle NAME on a POJO is not the tell, and delegating there would reference a nonexistent super). Everything else native is KEPT — a legal JNI declaration backed by a `.so` still in the APK is a necessary, side-effect-free leftover we reuse rather than re-invent; non-lifecycle nop walls are likewise kept — with ONE exception: the nop-wall constructor. A wall `<init>` returns without calling any this/super constructor, which the ART verifier rejects outright ("[0x0] Constructor returning without calling superclass constructor") — in the packed app the wall is invisible (the shell re-materializes the body before class load, so verification only ever sees the real body), but shell-free it is a load-time VerifyError landmine, and dexopt's rejection cascades to every subclass. StubSafe synthesizes the minimal legal body for it (`invoke-direct {p0, dummy...}` + `return-void`): prefer a REAL sibling ctor (this-call reuses the original init sequence), else the cheapest accessible ctor found by walking the direct-superclass chain (the ref always names the DIRECT super — resolution walks up on its own; an in-dex super that declares no ctor is legal, Object terminates every chain; a level whose ctors are all too wide for the register plan does not end the search), else the cheapest dex-wide invoke-site reference to an external super's `<init>` (signature proven to exist on-device), else an assumed no-arg super call logged loudly as `ctor-stub-assumed-noarg` (always right for system-instantiated component classes; never worse than the wall it replaces). Dummies are zero/null consts; registers: 35c with fresh locals when ≤5 words, else 3rc over p0..p0+k overwriting the stub's own unused params. Other kept walls verify as no-ops — only a body-carrying source truly refills them (the coverage-debt loop, covdebt/fart_plan/fart_sweep, is exactly that source factory; covdebt counts synthesized ctor stubs in a separate `ctor_stub` bucket so they exit the debt list without inflating `real`).
- dex2c-translate source (trackb/jnitrace.py + trackb/trace2smali.py) — for the translate-to-JNI family (§8 family 2): the body exists as JNI C++ in the shell .so, so it IS recoverable without any dump. jnitrace runs the native function under the trackb emulator against a fake JNIEnv and records the JNI call sequence (= the original method's behavioral skeleton); trace2smali compiles that sequence into a straight-line smali body, spliced over the hollow stub. Operator knowledge is automated: `--init` warms the runtime first (DT_INIT_ARRAY + JNI_OnLoad — runtime-built strings/globals); `--seed-dex` scans any dump for `<clinit>` sput-object targets and pre-seeds those static object fields non-null (the device truth for such fields, derivable from any dump); `--arms`/`--arms-max` enumerate null-guard points on fake tokens (CBZ/CBNZ — JNI results that are environment-state-dependent on device) and write one extra trace per guard with that producer forced null (single-flip v1: guards discovered only on a flipped arm are not recursively enumerated); TLS-built strings materialize offline via the emulator's emutls contract emulation (`__emutls_get_address`/`__cxa_thread_atexit`); trace2smali `--sigs-dex` imports native-method descriptors straight from the hollow-stub dex (translated methods keep their original protos). Synthesized bodies must satisfy three ART-verifier format facts earned from a device VerifyError (2026-10-22): (a) jvalue ints print hex in traces — treat small `0x…` tokens as literals, never as addresses (an address-keyed register that no traced instruction produced is an UNDEFINED register: VerifyError `copy1 vN<-vM type=Undefined`); (b) a receiver whose traced producer type differs from the callee owner (e.g. `getDecorView():View` feeding `ViewGroup.addView`) needs `check-cast` to the owner — sound because GetMethodID succeeded at runtime; (c) 35c/22c forms carry 4-bit registers — copy operands through a low scratch band (v0..vN) with `move*/from16`, escalate to `/range` past arity 5; interface owners need `invoke-interface`.

**Known semantic boundary (honest)**: a contract-equivalent body satisfies the framework contract (installs, launches, no crash) but carries no business logic. If `onCreate` was extracted and NO source carries its body, the activity shows a blank UI — the body is simply not present in any accessible carrier (method-level lazy decryption never writes it back; 32 fulldump dexes verified zero hits on the reference corpus). Body recovery requires a source; the contract body guarantees survival. For the dex2c source the boundary is different: bodies are straight-line modulo `--arms` dual-arm enumeration, and runtime strings depending on live device state surface as `const-string ""` placeholders flagged in the report (TLS-encoded ones materialize offline).

**Runtime prerequisites** (heavy deps stay user-side, apktool-style — the repo ships source only): system `python3`; `java` + dexlib2 jars + `Restore.class`/`StubSafe.class`/`DonorMerge.class` under `EXUVIA_DEXLIB` (default `/workspace/tools/dexlib`; `tools/dexlib/*.java` sources ship in-repo). **One-command bootstrap: `tools/dexlib/provision.sh`** (copy into the target dir, run it — fetches the 7 jars Maven-Central-first/Aliyun-fallback, compiles the three helpers, runs DonorMerge selftest; idempotent). Absent dexlib2 → the pipeline degrades honestly (stubsafe/repack skipped, patched dump layout kept; the run reports it).

Output JSON carries: `doctor_fixes`, `deweave_restored`, `restore_count` (bodies merged from sources), `stubsafe_count` (contract bodies synthesized), `surgery_removed`, `shell_assets_removed`, `hollow_filled` (auto-fill records, one per filled dex), `final_size`, full `log`.

**Acceptance gate (user-side, trackb/verify_all.py — ALL GREEN before any device confirmation)**: V1 zip layer (integrity, 4-byte alignment, resources.arsc STORED) → V2 dexdoctor pathology audit P0–P11 CLEAN → V3 dexlib2 strict full decode → V4 content residue zero (woven invokes restored, components self-contained; multi-dex union — manifest components may live in classes2.dex..classesN.dex) → V5 apksigtool full v2 verification. Repair once, verify locally in full; the device is only the final confirmation, never the debugger.

**Coverage-debt loop (the extraction family's lazy restoration, closed)**: after restore, every remaining nop wall is COVERAGE DEBT — the dump session never executed that method, so no donor could carry its body (family-3 truth: the packer re-materializes a body only at execution time, and materialization precedes the first instruction — so a forced invocation with dummy args plus swallowed exceptions suffices; the call must only START, never succeed). trackb/covdebt.py turns the repaired product dex into a structured debt JSON (class/name/proto/access/kind per wall; the pure-Python wall predicate is Restore.isNopWall semantics-for-semantics, calibrated to dexlib2 counts on the family-3 sample); trackb/fart_plan.py compiles debt into a FART-style invocation plan (static → reflect on a null receiver; instance → `Unsafe.allocateInstance` receiver, no ctor side effects, no no-arg ctor required; `<init>` → construct through that very constructor; `<clinit>` → `Class.forName(name, true, loader)`; abstract classes honestly skipped; hot walls — debt reachable from real code, direct invoke reference or virtual-override dispatch (finding #13) — sort first, manifest components next); trackb/fart_sweep.{js,py} is the device arm — a thin Frida executor that reflection-invokes every entry swallowing ALL exceptions (an NPE inside the target is a success: it proves real code ran), plus the adb runner emitting sweep_report.json. Re-dump after the sweep and feed the new dumps via `--dump` — the wall count shrinks measurably every round (multi-donor restore chains work since 1.10.3). A sweep round produces THOUSANDS of per-dump dexes (one restore pass each would be hours): collapse them first with `DonorMerge merged.dex <dump-dir>` (parallel scan, first donor wins on conflict, walls never survive the merge, shell-shaped genuine delegates survive — Restore's universe gate handles bridge impostors at graft time), then a single `--dump merged.dex` restores everything in one pass. The device half is maintainer-run; the offline half is anchored in selftest (synthetic dex walk + predicate cases + plan actions/tiering).

**Interaction-tiered late-dump donors (Battle 5, device-confirmed 2026-12-27 — the extraction+nop-fill family's method-level lazy decryption, closed-loop verified: packed app's protocol page scrolls, Agree taps through to the live home page, detection chain reports findings, 60s+ survival, zero crash)**: the shell decrypts a method at its FIRST EXECUTION and writes the plaintext back into the in-memory dex mirror — so a dump taken at rest is wall-rich, and each dump's true-body set is exactly the set of methods the SESSION executed. Three interaction tiers, three harvests: (T1) protocol-page heavy scrolling wakes the gesture lambdas (overscroll pointerInput chain h5.o etc. — 191 methods); (T2) the full agree flow (scroll → countdown → tap Agree → home) wakes the tap/recompose chain (j.<init> both ctors — SuspendLambda, arity from the implements interface — plus o3 ctor, o3.g, ye.B); (T3) home-page abuse (scroll, refresh = markReset+startAllDetections, perm panel, menu dialogs, 75s of detection polling) wakes the detection chain (gk/yb1.r/n4.z/u8/k31/ik/gy0.S/fg0/eg0). A later tier's dump is a STRICT SUPERSET of the earlier (verified method-level: zero backfills, zero conflicts, decrypt determinism holds across sessions) — so merge is trivial: latest dump as base, older only as insurance. Merge discipline on smali trees (merge_dumps.py): a method where any side is true wins; the wall predicate must strip annotation blocks, ALL `.xxx` pseudo-instructions (`.catch` included — a try-table wall is still a wall), and label lines (`:try_start_1d`), or try-carrying walls mis-classify as true bodies. Late-dump baksmali precondition (unchanged): the shell's backfill leaves debug_info_off stale — zero it after cross-validating code_offs against the early dump (9927/9927 identical here; "Invalid debug offset" otherwise).

**The entry-point-rewritten residue — the honest irrecoverable (Battle 5)**: SOME methods never backfill no matter the interaction — l5.<init> stayed a wall through all three tiers while its CALLER (gk.<clinit>, `new l5`) was itself true-bodied in T3: that class's body lives only in native/JIT memory via an ArtMethod entry-point swap, and the dex mirror keeps the wall forever. For such residue, synthesis-or-bypass, chosen by evidence: (a) SYNTHESIZE when the contract is derivable (ctor walls: parameter→field iput + super chain — see verify discipline below); (b) BYPASS when semantics prove it a no-op — l5 was `META-INF/services/fk → l5` (kotlinx AndroidExceptionPreHandler), its handleException body was already the compact true `return-void`, so surgically emptying the R8 ServiceLoader-synthetic gk.<clinit> array (`new-array 0x0`) loses nothing. Bypass surgery keeps R8's shape intact: preserve the try/catchall wrapper, preserve the exact register plumbing into the consumer ctor — the `nf(Object,B)` wrapper's B argument is MODE-SENSITIVE (1 = iterator-mode, 0 = list-mode → CCE at load), so reuse a dead register for the new array size instead of repurposing the mode argument.

**Ctor-wall synthesis — ART-verifier discipline (Battle 5, every rule device-earned)**: (1) field-type-stRICT iput forms: a `Z` field takes `iput-boolean`, NOT `iput` ("put insn has type 'Integer' but expected type 'Boolean'" — VerifyError at class load, i.e. INSTANT startup death, not lazy); (2) never trust a wall's `.registers N` — it is the packer's placeholder and can be arbitrarily larger than the parameter slots (saw 27 against 3 slots → p0 maps to v24, blowing the 4-bit invoke/iput register forms); reset nregs to exactly slots_total (+2 scratch when any param slot ≥16, bridging via `move/from16 v0, pN` — note the scratch +2 shifts ALL params, so the bridge threshold is vidx(slot)=slot+2>15, not slot≥16); (3) `invoke-direct` carries ≤5 registers (incl. this) — contiguous ones can use `invoke-direct/range`; (4) SuspendLambda supers: `s21.<init>(I, Continuation)` — arity from the class's implements interface via the i61 instance-of chain order (bw=0, mw=1, qw=2, rw=3…), completion = the last `Lvj;` parameter register; (5) DO NOT "recognize and re-fix" previously synthesized bodies by template matching — a TRUE ctor can legitimately be exactly `iput-args + Object-<init> + return-void` (eg0: `e=p1; f=p1` — same-type dual fields), and a greedy field matcher re-synthesizing it drops the second field → NPE at first use; wall detection must stay conservative: anything containing invoke/iput is a body, only nop/zero-const/return/move skeletons are walls; (6) super ctors needing parameters the child doesn't have (l5 super Lt takes Lbk key) are UNSYNTHESIZABLE statically — route them to the bypass path with the semantic evidence attached, never force a wrong super call.

**Battle-5 closure — feasibility verified, the tree left standing (maintainer verdict 2026-12-27)**: the battle's proposition was AXE FEASIBILITY, not full-feature restoration — and the axe is proven by three independent lines: tiered-superset harvesting (0 backfills, 0 conflicts), synthesized bodies passing ART verify and surviving live runtime, and the evidence-routed bypass surgery. The residual crash on GRANTING media permissions is a structural certainty, not a method gap: the T3 session never ran `mediaPermLauncher` → `MEDIA_LIBRARY.start` → the FileObserver/ContentObserver registration chain, so those bodies were never decrypted into any mirror (session-executed set = donor set). The crash stack of an un-walked path IS the T4 harvest pointer (grant real permissions, run the home detection, dump — the media-chain bodies arrive by the same mechanics). Full-feature closure is unbounded engineering repetition of one loop; it buys no new methodology and was closed out of scope here deliberately.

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
SKILL_VERSION: 1.16.19
handoff_version: 1    goal_version: 1    proposal_version: 1
workorder_version: 5    manifest_version: 2    hygiene_version: 3
session_version: 1
```

- File version = methodology + §8 fence snapshot. Format changes start in fixtures, serde types follow, CI binds both directions.
- 1.3.0: §7 repair-pipeline documentation added (product line b: `exuvia repair`); no protocol change.
- 1.4.0: §7 fourth method-body source (JNI-trace → smali synthesis) + §8 family 2 dex2c-translate entered (Battle-2 maintainer device-confirmed); no protocol change.
- 1.5.0: §7 dex2c source automation (--init/--seed-dex/--arms/--sigs-dex + offline TLS string materialization) + verify_all acceptance gate documented; §8 family-2 guidance synced to the automated recipe; §2 TOOLKIT inventory refreshed; doctor pathology range corrected to P0–P11; no protocol change.
- 1.6.0: hunt gains the block-chaining arm (`--aes-cbc/--aes-iv`, profile aes128cbc-tail-v1: trailer anchor, header-block length scan-verified, XOR-prefix sub-container walk) + fourth mechanical payload-debt source (parse-healthy dex with file_size vs data-section-end gap ≥0x70 — both battle families share the shape); §2 hunt entry + §8 family-2 recipe synced; no protocol change.
- 1.7.0: repair CLI gains the `--extra-dex` ship channel (pass-through dex appended as classes2..N, no re-serialization — for unpack-stage gate products; the positional/`--dump`/`--extra-dex` three-role contract documented in §7). Found by the tosks pipeline regression: a sub-dex routed via `--dump` is source-only and silently drops from the output APK; no protocol change.
- 1.7.1: §7 ship-channel completeness precondition (device-earned, tosks crash 2026-10-22): a raw container-recovered dex with `native` hollow stubs is not shippable — after surgery the shell runtime carrying the translated JNI bodies is gone and ART dies with UnsatisfiedLinkError on the first lifecycle call; family-2 translated classes must pass through the dex2c source (jnitrace → trace2smali) first, only the all-Dalvik synthesized dex goes to `--extra-dex`; no protocol change.
- 1.8.0: repair CLI gains the `--from-handoff` source channel — collects merge-gate products (`handoff/workspace/*/recovered.dex`) straight into the ship channels (sha256-dedup vs explicit channels; explicit positionals present → collected all go to `--extra-dex` in debt_id order; none → the largest collected dex promotes to the triaged positional, rest to `--extra-dex`; empty inputs = structured error). Closes the unpack→repair loop without manual file plumbing; §0/§7 usage synced; no protocol change.
- 1.9.0: repair gains hollow auto-fill (the completeness precondition's machine execution): ship-channel dexes are scanned for `native` lifecycle-name stubs (the family-2 tell — StubSafe's lifecycle table is the trigger set, verbatim), the shell .so is picked from the packed APK (`assets/*.so`, ELF64 AArch64, largest; `lib/` never selected), and the embedded four-step fill (hollowfill.py orchestrating jnitrace/trace2smali/baksmali/smali, now embedded with so_emulator.py) replaces the hollow dex in-channel before surgery — fill set = ALL native methods of the dex; `--allow-hollow` escape hatch (triage/debug only); missing deps (unicorn/dexlib2) or locate failure = structured error with the full suspect list, never a silent hollow ship; output JSON gains `hollow_filled`; no protocol change.
- 1.10.0: restore/stubsafe close the nop-wall gap (the extraction+nop-fill family shape — 爱加密-style: gutted bodies remain as LEGAL code_items of nops + zero-literal consts + return, so the old `implementation == null` fill predicate never saw them): Restore's fillable set gains nop-wall methods and its donor index rejects nop-wall source bodies (wall over wall = fake restore); StubSafe synthesizes contract bodies for nop-wall LIFECYCLE bodies on framework-carrier classes (superclass chain must exit the dex at a non-`Object` ancestor — a lifecycle name on a POJO is not the tell) and keeps non-lifecycle walls (verify as no-ops; only a source truly refills); residual try tables don't disqualify (handler code is gutted to nops too, and grafting replaces the implementation wholesale). Sample-validated: 8771/10290 walls on the 爱加密-free sample (85.1%), zero fake restores with an all-wall source, 44 lifecycle walls synthesized. No protocol change.
- 1.10.1: repair 清单手术盲区修复（族 3 爱加密实证）：wrapper 检测的兜底判定去掉 `com.` 前缀窄化——"类不在随包 dex 集内"本就是定案判据，与前缀无关（爱加密的壳 Application 在非 com 命名空间下逃过检测）；手术范围从单一 `android:name` 扩到全部启动期类属性（`android:name` + `android:appComponentFactory`，API 28+ 工厂劫持是族 3 的实际引导链），支持同一 `<application>` 元素多属性一次摘除（降序偏移删除 + 尺寸字段逐轮重读）；自检新增双属性合成锚点（正例双摘/兄弟属性保留/负例随包类不误伤）；无协议变更。
- 1.10.2: so_emulator 伪 libc 覆盖面扩充（族 3 爱加密实证）：真壳 import 面 150+ 个 libc 名，表外名字原先塌缩成匿名静默 return-0 桩——对"返回值被消费"的函数那不是良性默认，而是把壳的控制流推上错误分支（实证：爱加密 VMP 环境门 atoi(__system_property_get("ro.build.version.sdk")) 的 atoi 丢失 → 恒 0 → "上古设备"分派）。补齐约 110 个通用设备级语义（atoi/strtol 家族、str/mem 家族、_chk 变体、getauxval、pthread/sem/信号集、open/read/stat 家族（fd 层与 FILE 层共享 --fs 桥）、printf/scanf 家族（AAPCS64 va_list 读取器 + 变参扫描引擎）、qsort/dl_iterate_phdr/siglongjmp 以延迟调用记录输出、AAssetManager 桩）；表外名字改为具名计数桩，JSON 新增 unbound_imports（语义缺口清单，不是噪音）与 deferred_calls/once_pending；潜伏修复 f_memset 参数序（C 契约 dest/val/n——旧体写反，零值世界侥幸不显）与 __stack_chk_fail 大声停下（绝不静默落进下一函数）；自检新增六导入合成 ELF 锚点（atoi/strstr/strtok/sscanf 真语义 + memset 参数序 + 未绑定计数）；样本回归：VMP 环境门返回 1（sdk=30 分派正确），svc 事件流与修复前逐项一致。无协议变更。
- 1.10.3: repair 多供体恢复链修复（族 3 爱加密实证）：restore 逐供体暂存名 `.stage_next{dex}` 只按产物 dex 编号、不随供体编号——≥2 个 `--dump` 供体时自第二个起输入输出同名，成功后的上一步清理恰好删掉当前产物，后续供体与 StubSafe 连锁 FileNotFound、整脚本崩溃（实证：7 供体 mHook eBPF dump 回填，第一供体 375 条恢复成功后全链断裂；§7"several dumps are complementary"的多供体生产路径实际不可用）；暂存名补供体维度 `.stage_next{dex}_{src}`（`restore_stage_path(out, di, si)`）；自检新增多供体暂存名唯一性锚点（21 路径互异 + 与 stage/stage_final 不相撞）；样本回归：7 供体全链 5727 条恢复日志、nop 墙 8794→3240、五重验收门全绿；无协议变更。
- 1.10.4: restore 回填谓词纳入转发薄壳 + 供体诚实性修复（族 3 爱加密实证）：抽代码族对框架回调重写方法留纯转发薄壳（恰好 1 invoke + 1 return，可夹 move-result 值传递——8B 空壳顶包 104B 真身），非 nop 墙 → 旧谓词漏修（实证：74 薄壳中 31 处供体有真身，含启动路径 `Lyg;.onCreate` 8B→104B、`Lb4;.onAttachedToWindow` 8B→764B）；同时旧供体守卫把薄壳当真身——212 处 nop 墙被"回填"成 8B 薄壳仍记 restored（伪恢复，墙数照降、语义没回来）。谓词双侧对称放宽：目标可填 = nop 墙 ∨ 转发薄壳；供体资格 = 非空壳（墙与薄壳皆不供体）——对称性即安全证明：真空方法（开发者就写的 `super.onX()`）在供体侧同为薄壳被拒之门外，回填只在同签名供体携带真身时触发，同构建 dump 下这只能意味着目标被抽空。Restore 日志区分三种回填事由（nop-wall / forwarding-shell / body-merged）；新增 `Restore --selftest` 合成锚点（谓词六正反例 + 内存合成 dex 走真实 CLI 回填 e2e：墙与薄壳回填、真空供体被拒、真身不被触碰），自检在 dexlib 工具链可用时联动、否则大声 SKIP；样本回归：回填 5546（墙 5515 + 壳 31），净 nop 墙 8697→3182、薄壳 74→43、伪恢复 212 清零，`Lyg;.onCreate` 104B 真身实证；无协议变更。
- 1.10.5: 壳资产规则补族 3（爱加密实证）：家族模式表增收容载与运行时名（ijiami/.ajm/ijm_lib）、防篡改种子与签名块（af.bin/signed.bin）、植入标记文件（sign_verify.png/data_path_defualt_code.png）——均为打包器固定名（壳写的，不是应用写的），与 360 行同一契约；实证残留 5 项 660,851B 全清。规则仍纯名匹配、**刻意不加内容/magic 判据**——同一样本自证：应用自有 assets/icon|images/*.png 本就无 PNG magic（应用加密资源，含 0B 文件），内容判据会误伤真应用；assets/dexopt/baseline.prof{,m} 经评估保留（"pro\x00" magic 的 androidx ProfileInstaller 标准资产，应用侧构建产物）。自检新增壳资产规则锚点（壳 7 捕获 / 应用侧 8 豁免：加密资源、空文件、baseline profile、lib/ 下合法 .so）；样本回归：成品 398→393 条目，五重验收门全绿；无协议变更。
- 1.10.6: 覆盖率债务闭环三件套（族 3 爱加密"执行才重物化"机理的机器化执行，模式取自 FART 主动调用）：修复后残留的每堵 nop 墙都是覆盖率债务——dump 会话没执行过它，任何供体都不可能携带其真身；重物化先于首条指令执行，故哑参数 + 全吞异常即够，方法只需开始、无需成功。trackb/covdebt.py（成品 dex → 结构化债务 JSON，纯 Python 墙谓词与 Restore.isNopWall 语义逐条对齐，packed 8697 / 成品 3182 与 dexlib2 基准零误差校准）；trackb/fart_plan.py（债务 → 调用计划：静态反射直调 / Unsafe.allocateInstance 免构造接收器 / 构造器走 newInstance / <clinit> 走 forName 初始化 / 抽象类如实跳过；清单组件类前置为高价值层，支持层数裁剪 --limit）；trackb/fart_sweep.{js,py}（设备臂：Frida 薄执行器逐条反射调用、目标内 NPE 亦记成功——证明真代码已跑，adb 运行器产 sweep_report.json）。重脱后 --dump 追加，墙数逐轮可度量收敛（多供体恢复链 1.10.3 起可用）。自检新增合成锚点（含方法合成 dex 走查 + 谓词正反例 + 计划动作/分层/参数合成）；设备侧执行为维护者一键流程，本次未经真机验证（如实标注）；无协议变更。
- 1.10.7: 新增 trackb/upxunpack.py——纯 Python UPX 壳 ELF 解开器（族 3 实证：壳自己的 libexec.so 是 stock UPX，NRV2E_LE32 + arm64 过滤器 0x52）。解析 PackHeader（l_info/p_info/b_info 链），NRV2B/2D/2E × LE32/8/LE16 九种方法变体按 UCL 参考实现（n2b_d.c/n2d_d.c/n2e_d.c + getbit.h）逐语义移植，LZMA(14) 如实报错不猜测；arm64 过滤器 0x52 逆变换与 stock stub 逐指令核对（bits[30:26]==0b00101 → low26=(w-i)&0x3ffffff）。输出为各块解压拼接（原文件前缀），p_filesize 未覆盖尾部（运行期重建区，如壳自己的 RW/GOT）如实零填充并标注。自检锚点：合成 NRV2E 流（字面量+重复匹配+结束标记）/2B/2D 字面量流/过滤器逆变换/PackHeader e2e；样本回归：壳 .so 两块字节级尺寸全中（解压 0x3f25c/0x9cd94、消耗 0x13ef3/0x3aff8 与 b_info 完全一致），8067 处 B/BL 反过滤，JNI_OnLoad 恢复可读。无协议变更。
- 1.10.8: 发现 #10（族 3 爱加密真机实证）——nop 墙构造器是验证器地雷：爱加密的墙体对 `<init>` 是 `return-void + nop×3`、无 super/this 调用，ART verifier 硬性拒绝（"[0x0] Constructor returning without calling superclass constructor"）；带壳运行时壳在类加载前已回填真身，墙永不被验证，故原包无碍；去壳成品中每堵墙构造器都是加载期 VerifyError，dexopt 拒绝沿子类链级联（实证：v4 成品装机即崩，androidx.startup → ProcessLifecycleInitializer → x80 验证失败；packed 1501 条墙构造器，v4 残 673 条）。StubSafe 新增 ctor-stub 分支：为墙构造器合成最小合法体（invoke-direct 到 this/super 构造器 + return-void）——候选序：真身同胞构造器（this 链，免费复用原始初始化序列）→ 直接超类链逐层上溯的最便宜可访问构造器（ref 恒名直接超类，解析自行上溯；dex 内超类不声明构造器合法，Object 终结所有链；某层构造器全部超宽不终止搜索）→ 全 dex invoke 点收集的外部超类构造器引用（签名有设备存在性证据）→ 兜底假设无参 super 并大声记 `ctor-stub-assumed-noarg`（系统实例化组件类恒正确；错猜不劣于被替换的墙）。寄存器规划：≤5 字走 35c（哑元占新局部量 v0..），否则 3rc 覆写存根自身闲置参数；哑元一律零值/null const。非构造器墙处置不变（验证安全才保留）。covdebt 新增 ctor_stub 独立桶（合成构造器存根退出债务清单但不 inflate real；与天然空构造器字节级不可区分，如实并计）；自检新增 `StubSafe --selftest` 合成锚点（Object 超类 / 同胞 this 链 / 未声明构造器超类的直接超类 ref / 假设无参兜底 / 过宽超类落到链顶 / 非构造器墙保留）+ covdebt ctor_stub 锚点；样本回归：v5 成品 673 条墙构造器全部存根化（0 unresolved）、dexlib2 全量校验 1543 构造器 0 非法、2509 条保留墙全部验证安全（返回种类/寄存器/零值馈给逐项过）、packed dex 非构造器墙 0 条返回种类失配（早前 1540 例为手写解析器把 virtual 列表 method_idx_diff 当跨列表累积的误报——DEX 规范两列表各自从 0 重启）；无协议变更。
- 1.10.9: 发现 #11（族 3 爱加密真机实证，v5 闪退根因）——Restore 供体侧的转发壳外形拒收（`isHollowShell = 墙 || 转发壳`）会误杀真实的一行委托体：androidx 里大量真身恰好长成转发壳模样（单 invoke + return，如 `WindowInsetsControllerCompat$Api30Impl.getInsetsController(window)` = `invoke-virtual Window.getInsetsController; move-result-object; return-object`），被当作壳桥拒绝捐献 → 墙体残留 → v5 成品 `ia1.d` 返回 null → 控制器字段 null → `MainActivity.onCreate` 边缘到边缘路径 NPE 闪退（v5 dexopt 已全绿——#10 的 ctor-stub 生效，闪退是全新的覆盖欠债失效模式而非 VerifyError 回潮）。供体准入改为按信息量判、不按外形判：仅拒 (a) nop 墙（零信息）、(b) 与目标指令级全同（嫁接会虚增 restored 计数）、(c) 引用在可发货类全集 ∪ 引导类路径中悬空（壳桥调用永不得引入——NoSuchMethodError 风险）；外形像壳的真身委托照捐（墙目标本身已是被抽取的铁证）。新增 universe 门：repair_all 在 restore 前导出可发货类全集文件（镜像 is_boot_class 前缀豁免），Restore 逐供体核 `MethodReference`/`FieldReference` 定义类与 `TypeReference` 类型可解析，悬空即拒并大声记 `restore-skip-unresolved`；`toLForm` 单字符歧义修正——仅 `VZBSCIJFD` 算原始类型描述符，混淆后的单字母类名（"a"→"La;"）不是原始类型（首版误判致 210 条假悬空拒收、ctor-stub 反升 673→691）。新增 DonorMerge 工具：mHook/FART 扫荡产出数千个 per-dump dex（逐个跑 Restore 要数小时），两阶段坍缩 N 供体 → 1 合并供体 dex——阶段一并行扫描（ExecutorCompletionService 8 线程，边扫边并，全量驻留必 OOM：3062 供体 3.6GB RSS 撞 4GB 容器），同签名冲突取序号最小者（含乱序接管），墙永不胜出；阶段二只重开胜出供体，`ImmutableMethod.of` 深拷贝脱钩（防 mmap/FD 驻留）；`--universe` 过滤限制在可发货类（否则并集超 64k 类型引用写不出单 dex："Unsigned short value out of range: 66338"）；baseClass 取首个被重开的携类供体（类属性供体可能一无所获而永不重开，漏判会静默丢类）。实证：3062 供体（与 v5 的 7 供体同一会话，winners=14、0 冲突——尚无新增覆盖，收敛仍需 Test B 重扫）→ 1367 类 6913 体；packed+合并供体 graft 5758、23 全同跳过、0 悬空拒收；v6 对比 v5：墙 2509→2319、ctor-stub 673→651、债务 3182→2970，启动链 ia1.d/sa1.<init>/jr.b/cr.run/onCreate 全部真身。自检新增 `DonorMerge --selftest`（墙被丢、壳形委托被留、冲突首者胜）+ Restore 锚点（壳形真身委托可捐、悬空引用被拒、boot 前缀引用可捐）；无协议变更。
- 1.10.10: 发现 #12（族 3 爱加密真机实证，v6 闪退根因）——**墙体谓词的 nop 要求本身是盲区**：isNopWall 要求 `nops >= 1`，但抽取家族对 getter 尺寸的小方法不垫 nop——两指令挖空不需要填充，墙形就是裸零值存根（`const-wide/16 0; return-wide`，甚至孤 `return-void`）。实证：v6 越过 ia1.d NPE 后崩在 `MainActivity.onCreate:175`——Compose 快照 `readError`（"Reading a state that was created after the snapshot was taken…"），根因是 `Snapshot.getId`（lz0.g）是裸零值墙：恒返回 0 → StateRecord 盖上 0 号章（INVALID_SNAPSHOT）→ 第一次 `setValue` 读校验必炸。供体里明明有真身（3062 供体中 1 个，`iget-wide b; return-wide`），DonorMerge 也带上了——是 Restore 压根不把它当 graft 目标；covdebt/WallSafeCheck 同一谓词同样漏计。四处谓词语义级同步放宽：Restore.isNopWall / StubSafe.isNopWall / DonorMerge.isNopWall / covdebt.is_nop_wall 全部去掉 nop 要求（墙 = 指令集 ∈ {nop, 零值 const, return} 且 ≥1 return）。真身零值体（`return 0`、空回调）与墙同形、无供体不可分，但全链安全：全同供体触发 identical-skip（不虚增计数、字节不变），无供体则验证安全原样保留；真身 `<init>` 恒带 super/this invoke，永不落入此形（packed 实证 307 条零值墙 0 条构造器——ctor-stub 分支不受影响）；StubSafe 生命周期合成分支产物带 invoke，不构成墙。metrics 口径转为"无法证明为真的体皆债务"（真零值体计入墙桶，宁可多计不可漏计）。实证：packed 307 条零值墙此前全部隐形；v7 restore 5766 graft（+8，零值墙中有供体覆盖者）、DonorMerge 重建丢弃 310 条零形供体体（与目标墙字节相同，本就 identical-skip）1367→1304 类/6913→6603 体、快照启动链（sz0/lz0/dm0/l11/yz0/qz0/xx/fg0/y8）全真身、16 条"return this/参数"形墙验证安全（v6 dexopt PERFORMED 即实证）、CtorCheck 1543 构造器 0 非法；债务口径修正：v6 报告的 2970 漏算了 307 条零值墙，v7 诚实债务 = 2618 墙 + 651 ctor-stub = 3269。自检新增：Restore 谓词锚点（裸 const-wide 零值墙、孤 return-void 皆墙）+ graft e2e 锚点（零值墙从供体嫁接）；DonorMerge 锚点（低序号零值墙输给高序号真身）；covdebt 锚点翻转（bare return-void 计入墙）。无协议变更。
- 1.10.11: 发现 #13（族 3 爱加密真机实证，v7 倒计时结束闪退根因）——**被真代码可达的债务才是崩溃候选，而虚分派墙在 dex 里根本无名**。实证：v7 装机后无任何交互、倒计时归 0 瞬间确定性崩（启动后 30.4s，两次完全同点）：`ArrayIndexOutOfBoundsException: length=1280; index=-4`，链 `fz0.l ← gx.G ← gx.O ← gx.n ← … ← c7.doFrame`。根因不是谓词盲区而是供体覆盖缺口：Compose changelist 的 7 个结构性 `Operation.execute` 重写（dk0/ek0/kk0/sj0/vj0/wj0/yj0 `.a(Lrk0;La9;Ljz0;Lwr0;Lqk0;)V`）是无供体墙；槽位值更新走真身的 zj0，故前 30s 无恙——倒计时归 0 时同意按钮的 `if (countdown > 0) Text("…($countdown)") else Text("…")` 分支翻转是 App 的第一次**结构性**槽表编辑，真身执行循环 `sk0.B` 虚分派进墙，墙静默空转 → 槽表与 composer 状态发散 → 随后 `recomposeToGroupEnd` 祖先 walk（parentOf/hasMark 循环）越过根到组 −1 → `groups[-4]` 炸。教训落成工具：朴素引用扫描恰恰漏掉这类崩溃——虚分派重写者在 dex 内**从不被点名**（invoke 点只名基类 `pk0.a`）。covdebt 新增 `hot` 标记（墙体被 dex 内 invoke 点名 = 直接热；或与被点名方法同签名且其类的祖先闭包命中引用的定义类 = 分派热——墙体不含 invoke 指令，故任何引用者必为真代码，语义可靠；invoke-super 非虚分派的过近似刻意保留——多扫荡几堵墙、绝不漏崩溃候选）+ 每条目 `method_idx` + `stats['hot']`；fart_plan 新增 hot 层排在 component/rest 之前、summary 增 hot/by_tier。潜伏修复：dex 扫描 opcode 长度表补 0xfa–0xff（invoke-polymorphic/custom、const-method-handle/type——真机 dex 反同步曾致引用扫描 IndexError）+ 引用 midx 越界防护。实证：v7 债务 2618 墙中 hot=1737，7 条肇事墙全部命中 hot 层（计划位次 235–1553，冷界 1737）；HomeCompose 门脸（sz，供体整类缺席）与 CompositionContext（gi，9 墙）等同因缺口同被 hot 捕获。自检新增：合成 dex 三锚点——直接热（invoke-static 点名墙）/ 分派热（同体墙仅基类被 invoke-virtual 点名）/ 同形冷墙（字节全同但无引用，可达性而非外形定热）；fart_plan 热层排序锚点。设备侧修复路径不变：对 v7 跑 fart_sweep（热层先行）→ 重 dump → `repair_all --dump` → v8。无协议变更。
- 1.11.0: 理念增订（无协议变更）——新增 §9 动态脱壳理念：双引擎分工（静态 = 侦察 + 修复，动态 = 提取主力；挂钩 ART 标准入口故壳家族无关，族 3 rodata 四符号实证）；采集器六铁律（root 硬前提 / 不重签名 / 独立二进制仅工单耦合 / 自包含 + 随机工件 / 无 adb / 非 APK 裸 ELF）；隐身 L0–L2 分级与"比观察者高一层"定律、一次性采集 vs 持续对抗的升级节奏约束、内核侧 zero-sample 纪律；ditPro KPM 1.4.2 接口入库（lookup_dcookie/quotactl 双死 syscall 钩、nomi 握手 + 指纹令牌、物理内存读写命令集——被动采集可无 frida，maps 自视图过滤缺口记录在案）；kpm_client 四动词接口面冻结（L2 握手失败 = 大声拒绝，不静默降级）。原 §9 Version anchors 顺延为 §10；工具链行为零变化。
- 1.12.0: 协议变更——新增 §10 采集契约三件套（DRAFT v0，fixture 即锚定，生成/解析接线随采集器 epic 落地）：**workorder.json**（exuvia→采集器：目标 package+apk_sha256 锚定——不符大声拒绝；family 仅技术族 id + 证据，§8 围栏规则延伸到采集线；extraction 双模式 passive/active + ART 锚点集 + fart_plan 种子文件引用（file+sha256+hot_first）；env-gate 投喂表；stealth.tier 最低档禁止静默降档 + kpm(required/min_version/channels⊆phys_read/phys_write/hide_proc)；卫生策略布尔集对齐目录版本；deliverables ⊆ dex/runtime-log/maps；manual-transfer + tar.gz 唯一回传形态）；**manifest.json**（采集器→exuvia：order_id+workorder_sha256 回显；采集器/设备事实（root 形态在档）；stealth_tier_used + kpm.status 回读实际生效通道——非请求值；anchors_hit 命中证据；工件 sha256 清单；errors；residuals_accepted 挂接卫生目录）；**hygiene.json**（工件卫生目录，六通道 tell-surface 基准：fs-artifacts / transport / in-process-agent / proc-visibility / kernel-hook-residual / timing-window，每通道 surface×observer×L0–L2 缓解×残余×裁定；kernel-hook-residual 落档 maintainer 2026-10-24 裁定——应用层无法检测内核侧残留，非魔法参数原样透传，接受）。CI 三向锚定照 §3/§4 模式：新增 src/protocol/collector.rs（三 serde 类型 + 共用枚举，deny_unknown_fields + JsonSchema）；tests/skill_doc.rs 三新臂（kinds 63→511）+ 锚点循环扩三常量；version.rs 新增 WORKORDER/MANIFEST/HYGIENE_VERSION=1，protocol_line 与 --version JSON 同步扩展。原 §10 Version anchors 顺延为 §11（测试 split 串同步）。采集器本体不在本仓——契约先立，实现另起（铁律 3）。
- 1.13.0: 协议变更——工单 v2（`workorder_version` 1→2，`extraction` 增 `scan` 对象）：**扫描配置动态化**——regions（maps 过滤）/ magic（魔数表，族参数入口）/ poll（轮询节奏 + sha256 连续判稳 + window 封顶）/ carve（header 自洽校验 + 上限）全部经工单由 AGENT 按族给出，采集器零内置扫描策略——zero-sample 从"无壳特征"延伸到"无扫描策略"（2026-10-24 维护者裁定）。`art_anchors` 语义精确化：挂钩引擎存在时 = 挂钩规范，被动模式 = 计时/侦察提示。§10 边界声明：driver profile 属用户设备侧（采集器自定义版本化格式、随附 ditPro 默认 profile），工单只声明能力要求、永不出现驱动标识。§9 隐身分级注记精确化：作为隐身手段 L2 是保险，作为读传输内核路径是被动模式地基（零 ptrace 零注入，SELinux 豁免需求随 frida 移出采集器 MVP 而消失）。serde 侧 WoExtraction 增 `scan` 字段 + WoScan 四子结构；锚点三向同步。
- 1.13.1: 理念勘定（无协议变更）——2026-10-24 维护者两项裁定落档：① **frida 整体移除出采集器架构**（不做 MVP 降级、不留 M4 触发器备胎；任何降级/保底策略均为多余——内核读写作业路径唯一，失败 = 大声拒绝，不静默降档），修正 1.13.0 "降格为 M4 触发器"的过渡表述；② **驱动形态泛化**——不限 KPM，任何支持读写的内核驱动（独立 .ko 等）皆可对接，通道形态不限死 syscall，用户经 driver profile 自调对接参数，ditPro KPM profile 内置为默认方案；§9 kpm_client 四动词冻结面相应改写为 profile 驱动 op 集（probe/read/read_list/write/hide/status）。
- 1.13.3: 理念勘定（无协议变更）——2026-11-03 维护者裁定链落档：① **注入整体否决**（任何向目标进程注入代码/添加映射的手段永久出局，含"注入即分离"用户态变体，§9 隐身分级 L1 枚举相应移除；根据 = 主场优势定律 + "读不需要注入"；主动触发归自研触发器线，触发 ≠ 注入读数）；② **被动定位 = ART Runtime 走读唯一线**（沿 Runtime → 已注册 DexFile 枚举，begin/size 直取、location/checksum 白拿；magic 扫描删除——§10.1 scan 段协议重写随设备探针结论落地，单线无降级；ART 结构非稳定 ABI，per-API-Level 偏移表为数据文件随采集器发行，表未入库 = 大声拒绝；目标按包名定位进程 + DexFile location 含包名双保险）；③ 采集器命名**羽化**（`eclosion/`）并与 exuvia **同仓**（2026-11-03 推翻"独立仓"表述；独立二进制 + 独立版本号 + 仅三件套契约耦合保留）；④ 打包双形态（精简包 bionic 动态 = 默认，自足包 musl 静态 = 备选——精简包缺环境时启用；同一核心代码两种产物，每次发布双件）；⑤ E2EE 载体锚定 **4.1.0**（配对秘密当场出示 + 常备门禁永不消耗、DoS 免疫——暗号链 4.0.0 已整体废除；回传走流式文件族：同意门槛主机侧 set_receive(Always)、FileDelivered 收讫回执、4.1.0 起无大小上限；两端同嵌 4.1.0——文件互传与 ≤4.0.0 断代；无心跳——线死事件 + 写失败 + 工单 window_s 作业死线兜底，不发明周期流量）；⑥ 原档"maps 自视图过滤缺口"随注入否决消失（纯外部只读，目标地址空间零我方痕迹；§10.3 卫生目录行内容修订属协议变更，随下一协议批一并升版，本版不动目录）。协议版本不动（workorder 3 / manifest 2 / hygiene 2），SKILL_VERSION 1.13.3 同 commit。
- 1.13.4: 理念增订（无协议变更）——① **偏移双层通用化**（2026-11-04 维护者裁定：不得仅适配单台测试机）：§9 ART 走读的偏移策略由"per-Level 表唯一通路"修正为"通用自证层（三重交叉验证，与机型无关）为默认通路 + 按 libart.so build ID 索引的实测快表为纯加速、自证永不跳过、表不符响亮拒绝"；② **羽化以子模块落仓**（eclosion/ 成为 workspace 成员，独立二进制 exuvia-eclosion、独立版本号 0.1.0 起；首批入库代码 = 第 1 段设备探针，probe 动词承载 #11–#15；run/stop/status 守护三动词占位响亮未实现）。协议版本不动（workorder 3 / manifest 2 / hygiene 2），SKILL_VERSION 1.13.4 同 commit。
- 1.13.5: 协议变更——第 2 段协议批落档（设备探针三段实证后）：① **workorder v4**（3→4）：`extraction.scan` 语义重写为载荷直扫配置（通用定位主通路——Android 15/arm64 三轮上机：结构走读死于 Java 堆压缩指针边界，载荷直扫三轮三中）；`regions.perms` 按族覆盖载荷实际落地权限（实证 dex 载荷落 r--p 匿名图），magic 白名单区间 035–041；结构走读不进工单（降级为采集器内部旁证）。② **会话消息词汇表入 §10.4**（2026-11-03 裁定"进主协议"落地）：JSON 信封（$schema/session_version/kind/seq/order_id/body，≤64KB speak 帧），kind 九词封闭集（workorder.assign/.cancel/.ack、status.query/.report、progress、event、error、done），order_id 幂等、无保活帧、数据面走文件族不占词；新增 SESSION_VERSION=1 与 serde 类型三向锚定（fixture 第十件，kinds 1023）。③ **hygiene v3**（2→3）：in-process-agent 行随注入否决重写（目标进程内零 agent，passive 纯外部只读；active 待自研触发器形态裁定后复审），proc-visibility 行残余重写（目标 maps 视图无可滤之物）。④ 理念勘定：ditPro ABI 描述订正为设备实证版（`syscall(18, 0x268, req_ptr, cmd)` 三参约定、读路径无密钥验证、成功以字节比对为准——原"nomi 握手 + 指纹令牌 / cmd@+0x280"存档描述作废）；§9 被动定位通路修正为载荷直扫主通路 + 走读旁证；真机验证最小化裁定落档（非必要不上机、尽可能后置、同一问题不重复上机）。WORKORDER_VERSION 4 / MANIFEST_VERSION 2 / HYGIENE_VERSION 3 / SESSION_VERSION 1，SKILL_VERSION 1.13.5 同 commit。
- 1.13.6: 实现落地（无协议变更）——羽化守护与主机端双双实装，出口门"模拟环境全链自走通（零真机）"达成：① **守护骨架**（1.13.4 "run/stop/status 占位响亮未实现" 改写为实装）：run = 反向拨号 + 断线带抖动重拨；stop = SIGTERM + 僵尸态识别（kill(pid,0) 对僵尸仍"成功"，活性另认 /proc 状态字）；status = 活性回读；状态目录随机命名（铁律 4）；配对秘密仅经环境变量出示（argv 会进 /proc cmdline，不走）。② **驱动 profile v1**：transport 分 syscall/file 两形态，ops 能力表 + 请求布局枚举；内置 ditpro-rw 1.4.2（RE 实测 ABI）；file 形态为桌面自测专用模拟通道。③ **采集引擎**：锚定已装应用（sha256 不符响亮拒绝）→ pid 定位（缺席时 am start 目标组件）→ 载荷直扫判稳 → carve 自证 + sha256 去重 + 载荷身份直读（string/type 表 + 包名前缀挖掘）→ 反查归属旁证 → tar.gz（0600）→ manifest v2 全字段。④ **主机端 `exuvia collect --run`**（§10.4 词表消费端）：监听等反拨 → 工单闸门同纪律 → 派单（工单锚 = 派单 Value 序列化 sha256，与守护侧算法逐位对齐）→ done 回显核验 → 文件族收讫 → tar.gz 逐件对账 manifest.artifacts；Ctrl+C = workorder.cancel 实发。⑤ E2EE 4.1.0 库级内嵌（去 linux-only 桌面发现依赖与 ffi 成员；snow 经仓根 [patch.crates-io] 接 zeroize 分叉——依赖方 patch 段不生效是 cargo 规则）；羽化侧 serde 契约 = 手写镜像类型 + fixture_anchor 测试锚 SKILL 夹具（漂移即红），不引路径依赖以保 aarch64-musl/android 构建。CI 双向互操作实证（剧本假守护↔真主机、真守护↔真主机两案）。协议版本不动（workorder 4 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.13.6 同 commit。
- 1.13.2: 协议变更——传输线与命名单元重裁（2026-10-24 维护者裁定链）：① `$schema` 去 collector 中缀（`exuvia.workorder` / `exuvia.manifest` / `exuvia.hygiene`，与静态六物平齐——执行者身份退出协议字段）；② 工单删 `result_channel`（`ResultMethod`/`ArchiveKind`/`WoResultChannel` 随废）——传输唯一线 = E2EE 加密 TCP 会话、归档唯一形态 = tar.gz，文字约定不占字段；③ `target.launch_activity` 改必填（启动目标恒为采集器职责，采集器 am start）；④ `stealth.kpm`→`stealth.driver`、manifest `kpm`→`driver`（KpmReq/KpmChannel/KpmStatus → DriverReq/DriverChannel/DriverStatus——任何读写内核驱动同走一字段，KPM / 独立 .ko 等形态皆可，通道值 phys_read/phys_write/hide_proc 不变）；⑤ 卫生布尔 `no_tcp` 删除（会话线是唯一网络通道为构造事实）；⑥ §9 铁律 5 重写：无 adb——传输与执行走 E2EE 加密 TCP 会话（守护进程反向拨号、设备零监听口、配对共享秘密 + 门闩机钥认证、逐会话新密钥、流量形状混淆），守护进程由用户手动启停，无降级无备选；铁律 4 括注与 §9/§10 残留 frida 字样扫净，卫生目录 transport 通道重写为 E2EE 会话面（残余 = /proc/net/tcp 已建立连接，内核 /proc 过滤原语承载）；⑦ §10 引言增外包循环五角色两线对照表 + 采集验收门四层骨架对齐（①语法 = 魔数+结构可解析 ②范围+哈希 = 产物对账+齐套 ③语义 = 驱动通道回读+env-gates 核验 ④判决 = 覆盖增量）。WORKORDER_VERSION 3 / MANIFEST_VERSION 2 / HYGIENE_VERSION 2，SKILL_VERSION 1.13.2 同 commit。
- 1.13.7: 载体换血（无协议变更）——E2EE 载体锚定 4.1.0→**4.2.1**（2026-12-24 维护者裁决"通信轮前升"，真机通信轮前完成以免烧旧载体打的设备轮）：vendored 副本按 4.1.0 期同配方换血（去 CLI/ffi、snow 分叉经仓根 patch——对账 fork 内容零差异未动）；4.2.0 新面 `Outbound`/`born_with` add-only，羽化与主机消费的 API 签名零变更，代码零改动；4.1.0↔4.2.1 文件互传互通（断代仅对 ≤4.0.0），§9 铁律 5 锚定文本同步。协议版本不动（workorder 4 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.13.7 同 commit。
- 1.14.0: 理念增订（无协议变更）——§9 新增**主动触发线**小节，2026-12-24 维护者裁决落定：① 战场边界（采集线只攻新一代企业级壳，旧壳由既有工具生态服务、修复线 dump 来源不可知承接生态位）；② 注入否决令的根据成文为不变量（目标进程地址空间内零我方可过滤之物，间接手段以后果论）；③ 主战场 B = 内核写触发（phys_write 翻转壳自身决策数据位，B1/B2/B3 型谱与诚实边界，写配方走外包循环主工作流，避自校验区；先行者调研入档：FART 全量主动调用全部进程内实现、BPFDex(TIFS'25)/Purifire 止步内核被动观测与规避、内核侧主动触发无人占位）；④ 地基 A = 外部输入不扩兵；⑤ C 克隆替身出册为远期备选（重返过三次法则）；⑥ D Zygote 注入永久否决（后果违不变量）；⑦ Purifire 式内核侧结果伪造记为卫生目录待生长项。第一战场 = 抽取族修复战役样本（运行时回填型）。协议版本不动（workorder 4 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.14.0 同 commit。
- 1.15.0: 协议变更——工单 v5（`workorder_version` 4→5，B 层写配方进协议，抽取重建族 Battle-4 桌面判型收口的工程落点）：① `extraction.mode` 语义重写——`"active"` 自 FART 式方法触发改为 **B 层内核写触发**（§9 主动触发线：翻转壳决策位后被动收割；进程内调用语义随注入否决已死，1.13.5 旧表述一并废除）；② 新增 `extraction.recipe`（active 必填 / passive 恒 null）：动作序列，每动作六字段全必填零默认——`name`（回报键）/`locate`（`module`+`offset`+可空指针链 `chain[{size,offset}]`，ASLR 自适应，**不收裸 VA**——生单方在桌面不知设备基址）/`write.hex`（字节串，长度即写宽，内存序）/`expect`（写前核对谓词 `"nonzero"` 或 hex 恒等串——时序与避自校验区的机器执行：防写进壳 init 前未填充区、自校验覆盖区值恒不符即挡）/`interval_ms`/`window_s`（重试节奏与封顶，族参数）；写后回读对账 = 采集器行为常量（不符大声失败），不占协议字段；③ `seed_plan` 删除——FART 方法级调用种子与 B 层写触发语义冲突（羽化不调方法只翻位），fart_plan 方法论留在修复线（1.10.6）不受影响；④ B3 现场派生型无位可翻 = 配方无法生成，诚实进外循环欠账清单，协议零特殊表达（判型先例：Battle-4 B2 型实证）；⑤ 写位避自校验区 = AGENT 配方生成纪律（§9 教义原文），协议不设禁区字段——配方外即被避开。serde 侧 WoExtraction 增 `recipe` 删 `seed_plan` + 五新类型（WoRecipe/WoAction/WoLocate/WoChainHop/WoWrite）；锚点三向同步（kinds 随新类型扩）。WORKORDER_VERSION 5，SKILL_VERSION 1.15.0 同 commit。
- 1.15.1: 知识增补（无协议变更）——§8 fence 第三条族知识入册：**抽取重建族·B2 写配方推导**（Battle-4 桌面判型收口挣得，形态级方法论非坐标特解；诚实标注真机验证未发生，维护者确认后去标注）：形态双证（hook 引擎+内置 dex 合成器+InMemoryDexFile 符号族共现在 so rodata + 壳 dex 未申报尾区）；B2 型 = 执行态标志位翻位令惰性回填无条件物化（ArtMethod entry_point/句柄槽类为典型目标族）；配方推导桌面三步（so_emulator 生命周期走读收壳自述 → 失败串 xref 定位解密器与 .bss 决策表 → watch-write 找 init 写入者）；recipe 字段与侦察产物映射（locate=模块+偏移+指针链/expect=时序与避自校验的机器执行/write.hex=翻位值）；采集侧链 = active 工单（闸门核 recipe + B2 收割骑被动直扫环）；自校验覆盖材料（af.bin/signed.bin 类）为写位首选研究对象、覆盖区写位在生成侧拒绝。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.15.1 同 commit。
- 1.15.2: 工具增强（无协议变更）——jnitrace `--arms` 递归化（1.10.6 路线图项收口）：v1 单翻对"守卫套守卫"形态静默截肢（guard N+1 位于 guard N 空臂上时，基线 trace 与单翻 trace 都看不见它）；v2 = 翻转集上的 BFS——翻转臂上发现的新守卫继续 fork，预算 = 翻转 trace 总数（`--arms-max` 语义从"每守卫上限"改为"总预算"），翻转集去重（token 分配按翻转集确定性 → 同集同 trace）；guards.json 升 {'base', 'runs'} 双段（runs 携带 chain 链与 new_guards 计数），预算耗尽响亮报告不静默；§8 族 2 guidance 与 honest boundaries 同步。selftest 新增合成双守卫链锚点（基线只见 guard1 / BFS 必产深度 2 翻转集 / 深臂双产者实证）；修复锚点自害一例：合成 LDR 编码漏 Rn 字段读越表零区（教训：手工指令字一律过反汇编核对）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.15.2 同 commit。
- 1.15.3: 工具增强（无协议变更）——so_emulator `--record FILE` **现场录像**入册（维护者 2026-12-25 裁决"要做"，命名"现场录像"维护者钦定；流水线自身的证据形态，非求助包）：一次仿真运行 = 一份完整现场（argv 复现 + 全部事件/壳自述 logcat 桥捕获/崩溃寄存器快照/产物索引），**成功与崩溃两路都录**（崩溃现场是证据的核心价值段）；产物 = 标准 JSON 证据切片——落 debt 证据目录、evidence manifest 登记 sha256、工作包流水线自动携带给下游分析智能（§6 下游指引同步：先读 argv 复现现场 → svc_events 壳自述 → 崩溃 regs）；落盘失败响亮退出（证据不静默丢）。selftest 双锚点（成功录像 argv+result / 崩溃录像 E_EMU+regs）。同批落档：维护者概念裁决三则——①现场录像"要做"（本条）；②知识落点原则确认（坐标入档案/工单、方法入 fence——授人以渔不授鱼，即既有实践）；③§10 契约转正判据 = 等真壳 active 采集成功（机械链真机走通不足够，Agent 建议 + 维护者采纳）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.15.3 同 commit。
- 1.16.0: 里程碑（无格式变更）——**§10 采集契约 DRAFT v0 → v1 转正**（维护者 2026-12-25 裁决；格式版本不动 workorder 5 / manifest 2 / hygiene 3 / session 1，转正 = 状态跃迁非格式变更）：转正依据三证——passive 双形态真机毕业（exec 直采 + E2EE 会话，ajm 样本，§0.5.4/0.5.5）+ active 机械链真机走通（无壳 active 工单全链 PASS 1.87s，EI_PAD 良性靶往返 + 收割与原包逐字节一致）+ 真壳载荷采集成功（tosks 抽取重建族：在线检查线程破案 + race-002/003 双载荷——2355188B 重建大 dex 与 12 月壳自交答案逐位一致 + MainActivity 物化小 dex 2336B）；真壳 active 写配方试刃不阻塞转正（配方参数按外包循环按需生成，§10 转正记录原文）。同批：§8 fence 族知识 3（extract-rebuild-b2）**待验标注移除**——B2 判型真机坐实（活进程载荷采集 + 形态设备实证），growth rules 注记同步三战役全 device-confirmed。SKILL_VERSION 1.16.0 同 commit。
- 1.16.1: 引擎增订（无协议变更）——**死进程哨兵**：扫环连续 3 轮空 maps = 如实报 `target-died` 错误码退出，拒绝空转（race-002 教训落档：目标早死成僵尸，read_maps 对死 pid 只回空表不报错，扫环对空表空转 900 轮直到 window 耗尽，结果被误读为"扫不完"——死 = 如实说）；活进程 vma 表恒非空，单轮瞬时空表（驱动抖动）容忍不误杀；runtime-log 逐轮记 `maps_empty` 事件（consecutive 计数即死哨进度）。采集器行为常量，不占协议字段（同回读对账纪律）；eclosion 引擎扫环 + target_died 回归两用例（恒空秒退不空转 / 瞬时空表容忍跑满 window）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.1 同 commit。
- 1.16.2: 工具提炼（无协议变更）——2026-12-25 一条龙战役战利品提炼（维护者标准：先审成熟替代再动手）：① **fidelity L0→L6 扩层**：方法体指纹层（code_item header+insns 字节 sha256；debug_info_off 排除——壳重打包剥/重排 debug 非语义；try/handler 表排除=文档边界）——identical=强证据 / mismatch=弱证据（**池重排**实锤入档：重打包器重序列化池序漂移，同指令字节引用不同池索引，字节层 mismatch 而符号层全同——baksmali 把索引解析成名字故 diff 为零，2026-12-25 tosks 实战 big-vs-orig 8547 mismatch 全数池重排）/ dump 侧桩+ref 侧体=方法级抽取签名（mini-vs-orig 7 连开火）；**同批修复 fidelity 全部 walk 的 idx-diff 链语义**：per-sub-list 独立 prev（跨子列表共享链在真实 039 上越界——x0 类 mid 23197≥12794 实证，baksmali 权威解析器接受同字节；独立链 2124 真实类验证零越界；L5 members 层同步修复——tosks big-vs-orig same=2277 diff=0 RELIABLE）+ header 打包 field_ids 段修复；合成 035 三变体锚（identical/mismatch/extraction）；② **verify_device.py 入册**：五重门后的第六门（真机终验自动化——12 轮人肉确认时代收口）：install -r（签名冲突响亮报安装器原话，永不擅自卸载用户 app）→ am start -W → settle 窗后存活探针 → 截图留证 → FATAL 块崩溃扫描（W/D 级系统噪音带包名 Exception 字样不是崩溃——OplusScrollToTopManager 实弹教训）；响亮退出码（0 PASS/1 FAIL/2 环境错误，无 traceback）；实弹 PASS（tosks 自修 v2 全流程）；③ **tools/dexlib/provision.sh 入册**：修复线环境供给一条命令（七 jar Maven-Central/阿里云兜底 + 三 Java 编译 + DonorMerge selftest，幂等；十月遗产 /workspace/tools/dexlib 的隐性环境假设就此文档化）。成熟替代审查记录：jadx diff/diffoscope/androdiff 各覆盖一角但无修复线语义（宇宙对照/池重排弱证据分层/抽取签名）——不重造轮子判据 = 语义层缺失非内核缺失（内核复用 baksmali/dexclean 零新解析器）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.2 同 commit。
- 1.16.3: 工具增强（无协议变更）——**P5 收割探针首件入册（probe artmethod）**：2026-12-26 侦察轮（ArtMethod 表 la2 区定位 + 方法体=dalvik code_item 物化于 DEX data 区 + 池重排同构）的工程化落地，通用化红线全程贯彻（维护者立项裁决"通用化工具而非某个壳的精确解"）：**特征扫描不跟指针链**（1.13.5 判例同构——结构走读死、特征扫描活，顺带绕开 11 月压缩指针坑）；**布局 per-(arch,api) 表**（Android 15 arm64 实测 0x20 精简布局入表：declaring@0/flags@4/idx@8/method_index+hotness@0xc/data_@0x10/entry_point@0x18；表未入库 = 大声拒绝不猜）；**表自证门**（密度/通过率>0.5 门，表不符拒之——1.13.3 自证层教义）；**只跟 data_ 指针 + code_item 头自洽验证**（指向哪都行，不认地址区间）；method 域锚（--method-count 直给或 --dex-begin 运行时读 dex 头 method_ids_size）；产物 = method_body 事件流（idx→code_item hex，语义映射桌面侧解析——采集器零语义）；remote_rejects 计数（伪指针拒绝如实可见）。桌面自走通三向锚：正例全量命中 / 域验证门（3608 域恰 2 根）/ 错布局锚定"机械层不拒绝伪窗口但产出严格更少"（教训入档：合成小世界 pass_rate 门失效 = 密度语义要真实 LA 规模；scan=机械件、信任判据在 run 自证门——分层设计修正）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.3 同 commit。
- 1.16.4: 工具增强（无协议变更）——**P5-2 收割体库→修复线 donor 重建器全链入册 + dump 病理学两项新病理 + 装机验证自动回流**（2026-12-26 一日九轮真机迭代，无原包路径未毕业但可恢复面吃尽——诚实边界见尾）：① **bodies_to_donor.py**（收割库→donor）：骨架字节保真（池偏移不动，收割体池引用恒有效）+ 尾部追加三段序【体区在前（code_off 引用先定死 → uleb 宽度一遍写完零迭代）→ class_data 段 → map_list 尾部重定位】（P7"map 外=壳工作区"裁剪伤合法追加段——挪尾后 map_end==文件尾）；三重绑定门逐轮生长：debug_info_off 清零（进程内存值诚实置 0）+ 域门 ins/outs≤regs + handler 域门（type_idx 越池拒）+ **签名对位门**（收割体 ins 头必须等于骨架签名 words；指纹重对位实证 idx 空间基本恒等——realigned 仅 1/5208，"池错位"假设证伪，真病是壳物化废指令流）+ **首指令未初始化读检测器**（方法入口仅参数寄存器有定义，首指令读本地寄存器=废体；手滚 opcode 表三轮翻车教训入档：sget 0x60 族被误判读指令/35c 寄存器半字节序/22c 族 A|B 半字节序反+22s/22b 立即数当寄存器——修对后炸出 +1379 真体，九会话稳定真体曾被批量误杀 1608）+ dup 全量仲裁（壳双 classloader 同 idx 双份候选逐个试门）。② **dexdoctor P12**（code_item 寄存器域）：头域 ins/outs>regs 抬 regs（u16 就地）；早期 insns 字节扫版本曾在指令边界外误命中"invoke"、抬 regs 漂移参数窗口把好体炸成 Undefined（y8.n regs 23→53 实证）——终版 header-only，insns 级肥 invoke 归 StubSafe 精确指令走读。③ **dexdoctor P13**（mangled handler 绑定）：壳物化体 handler 目标非 move-exception（size=0 纯 catch-all 的 catch_all_addr 被 dump 成 0 → 方法入口成控制流汇合点 → this 类型被合并降级 Object → VerifyError 拒类——dexlib2/ART/dexdoctor 三方 sleb size≤0 多读 catch_all_addr 读法统一）；三级修复：addr 就地补（uleb 宽度 1 + 合法目标 <0x80 守卫）→ try 重指合法 catch-all → **cleartries 核选项**（头 tries 计数清零，异常诚实传播；nulltry 方案废——dexlib2 TryListBuilder 对零宽 try NPE + 重叠 catch-all 拒绝双坑实证）。④ **StubSafe 三件**：引用解析审计（指令引用越本 dex 池 = 外来体——冻结收割抓到的壳类体其 insns 索引壳自身池，IndexOutOfBounds 全链炸；路由合成）+ synthesizeDefaultReturn 寄存器计划修复（registerCount 必须覆盖方法自身 ins——旧版恒 1/2 曾批量产出 102 个 ins>regs 非法体）+ **平台 jar oracle**（C 候选：EXUVIA_PLATFORM_JAR=设备自身 /system/framework/framework.jar 拉取物，外部超类公开 ctor 签名真相；墙参数按类型精确匹配透传合成——真 Context 流过非哑元；平台语义零壳知识，dr.<init> IllegalAccessError（assumed-noarg 猜 View 无参 ctor 被运行时拒绝）一族实证消灭）。⑤ **探针三件**：handlers 精确解析收割（4B 固定上界曾截断多 catch 体 → donor 重序列化 IndexOutOfBounds 判例；uleb/sleb 链解析 + HANDLERS_CAP 余量读 + 坏链拒因入流）+ outs>regs 域校验（真机拒载"outs_size 15 > registers_size 12"判例）+ 产物升级（全量 dup 发射带 dup 序号 + method_body_reject 拒因事件流（read/head/cap/handlers 四段）——区分"未物化"与"物化后头坏"，run-then-wipe 判型依据）+ declaring 字段采集（实证为 GcRoot 压缩堆指针非 type_idx——1.13.5 判例同族，不可对位如实入档）+ 自证门双判据（pass_rate 同设备同表 0.48-0.51 间波动，单一 0.5 门误拒正表；hits>1000 绝对量为主判据）。⑥ **冻结收割**（SIGSTOP 零注入纯信号）：稳态收割 5.2k 体 vs 冻结 10.4k body 事件——近半方法体初始化后被壳擦除（run-then-wipe 大范围实锤）；freeze_harvest.sh 时序扫描 0.5-3.0s 全程 dr.<init> data_ 恒 0 → trampoline ctor 族边界。⑦ **autoheal.py**（装机验证自动回流闭环）：bodies_to_donor --reject-class（verify 失败类拒绑名单单调增长）→ doctor → repair → 装机 → 双 oracle（batch: cmd package compile -m verify 全 dex 验证一轮暴露全部拒类 / crash: logcat 拒绝类抓取）→ 名单并入 → 重建循环至进程存活；WSL 工具链 rsync 前置（repair 内嵌 .py 读 ~/exuvia 陈旧副本会复活已修 bug——v6 y8.n 复腐教训）。**真机战果链**（九轮）：v4 outs 域拒载（P12）→ v5 y8 VerifyError（P13）→ v7 全类 verify 通过 + IllegalAccessError dr（平台 oracle）→ v11 外来体审计 + v13 dm0 NPE 灭（A|B 修正 +1379 真体）→ 残余 yg.onCreate NPE（m3 接收者 final 字段由 trampoline ctor 初始化——内存侧不可达）。**诚实边界**：无原包生产路径未毕业——执行深入 MainActivity.onCreate 链（栈帧 Source:174/Source:2 实证），残余崩溃候选全部指向 trampoline ctor 族（direct 方法 data_ 恒 0，壳走 entry_point 原生蹦床，采集器只跟 data_ 指针——该族是采集契约的真实边界，非本轮工具缺口）；五重门 + 全类 verify + 5304 真体绑定的可恢复面已吃尽。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.4 同 commit。
- 1.16.5: 判型收官 + 工具增强（无协议变更）——**P5 缺员形态判型一发定音（缺口一收官）+ probe dexscan 入册（真体来源通道二）+ 拒因事件全上下文携带**：① **--include-zero-data 判型模式**：data_==0 的域验证窗口入表发 method_zero 事件（idx/ep/flags/declaring 指纹，不计 local_candidates——pass_rate 语义不变；自证门改 n_bodied 判据防零体污染）+ region 过滤放宽 ends_with("LinearAlloc]")（[anon:dalvik-Pre-zygote-LinearAlloc] 变体实证：旧过滤漏 Pre-zygote 区，扩区后 local_cand 10418→14248）。② **RejectRec 全上下文**：method_body_reject 从 (idx,stage) 裸元组升级为结构化记录（addr/data_/ep/declaring/flags 五元组 + data_ 指向前 64B peek hex 透传）——形态判型靠原始字节而非 stage 名。③ **3711 形态判型定音**（交互后收割一发）：壳**毒化 ArtMethod + 注册表顶替**——ep=0xd00000e80 为编码 token 非映射地址（/proc/maps 无 0xd00000000 前缀区——entry_point 跟随路线判死；低 16 位 0xe80=次方法 idx 的编码痕迹）、data_→LA 区内壳注册表（16B/条 {恒定 token, flags 样值, method_idx 连续族, 递增 off}——dr 全类 3711-3714 一表尽收）、flags=0x72/declaring=0xC09B02C 均非标准值；预想四形态全证伪（蹦床 ctor/交互瞬态物化/可解析坏体〔收割头域放宽可救〕/ep 可跟随）。**交互覆盖证据链**：未交互时 dr 两方法 ArtMethod 在全部 LA 区裸字节物理缺席（grep idx LE 零匹配）→ 交互后注册表出现=类加载由交互触发但真 ArtMethod 从未建立；0.5s 启动冻结窗口 3712（dr.onConfigurationChanged）有 9 指令真体而 3711 init 恒无——壳批量预解密名单不含 init（**native 化接管：真体物理不存在于内存任何形态**，执行窗口收割对 init 族亦死路）。统计陷阱入档：head 拒主流是数组头噪声（flags=0 全放行——过滤器只拒未知位，0 无未知位；data_ 指向 32-bit 垃圾值族），真壳结构族是孤证——单点解读前先做模式族统计。④ **probe dexscan 入册**（内存 dex/compact-dex 结构特征扫描，壳家族无关）：双 magic（'dex\n'+3 数字版本 / 'cdex'+3 数字）+ endian_tag@0x28==0x12345678 头域自洽（标准 dex 与 cdex 同位）+ 尺寸域（file_size 64B-256MB/header_size 有界/map_off 在文件内——宽松门，命中透传全头 0x70 语义裁决归桌面侧）；页读+页尾 8B 重叠（magic 跨页保护，重叠区归属前一页零双报）+ magic 跨 chunk 界按绝对地址补读；默认区过滤（可读+≥min_size+跳过系统文件区省 GB 级扫描量，--all 兜底全扫；--min-size 可调）；自证=app 进程必有已加载 dex，零命中大声警告不 silent。**真机首扫**（4.34GB/504 区/93 万页）：11 命中=2MB 运行态 dex（file_size/checksum 与 base.vdex 一致=dump 骨架来源，非新信息）+ 14KB stub dex（vdex 与 [anon:dalvik-DEX data] 双视图）+ **libexec.so 内嵌 156B mini-dex**（壳数据目录 native 库夹带物）+ 6 系统框架 jar；**无第二个大 dex、cdex 零命中——壳从不整体解密原 dex 进内存**（前轮 dex magic 搜双盲区修正：只搜了 maps 命名 dalvik-DEX data 区且只搜 'dex\n' magic）。⑤ **P5-3 裁决入档**：真体三通道全死（data_ 收割头域放宽/ep 跟随/内存 dex 结构）→ 毕业路径=**donor 合成体质量增强**（v13 baksmali 实证：StubSafe 合成 dr.<init> 正确透传 View ctor 墙参数但丢弃 Lcr; 参数——字段 e:Lcr; 从未初始化，而真体 3712 onConfigurationChanged iget-object e 后调 run() 必然 NPE；yg/xg init 合成递归链已通）——下一战役：ctor 参数→字段类型匹配推断合成 iput 初始化（dex 类型系统推断，壳无关零特判）。⑥ **守护状态写竞态修复**（collect_real_daemon_interop 双层故障破案）：State::write 原为 std::fs::write（truncate+write 两步非原子）——stop/status 读到写窗口内 0 字节文件（"状态文件解析失败: EOF at column 0"实证）；修为 tmp + 同目录 rename 原子替换。第二层为测试 pid 复用撞上轮 panic 未清残留（"多个守护实例在场"——测试开头先清 tmp 收口）；排查教训入档：cargo test -p 单 crate 不重编兄弟 crate 二进制，测试拉起旧守护使修复"看似不生效"——守护侧改动必须 --workspace 全量跑。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.5 同 commit。
- 1.16.6: 工具增强 + 诚实边界（无协议变更）——**P5-3 合成体质量战役：ctor 参数→字段类型匹配 iput 初始化（StubSafe fieldInitIns）实战入册**：① **fieldInitIns**（synthesizeCtorStub 增强，纯 dex 类型系统推断壳无关零特判）：每个 ctor 参数在本类非静态字段表里找**类型精确匹配**的字段，命中即在 super-call 之后合成 iput（verifier uninit-this 约束：super 前禁止 this 字段访问；同类型多字段全赋——无原始赋值关系证据时最大似然保留参数信息，日志逐条 ctor-stub-fieldinit 如实）；iput opcode 按字段类型映射（I/F→IPUT、J/D→IPUT_WIDE、Z/B/C/S→窄型、引用→IPUT_OBJECT）；**寄存器数学**（DEX 参数在窗口尾部 [N-ins,N)——pass-through 布局 this@v0 参数 regShift=0；dummy 布局 registerCount=k+insWords 时参数整体上移 regShift=k，this@v_k）；仅参数寄存器完好的三返回点插入（passThrough 35c/3rc + dummy 35c k≤1——k≥2 哑元覆写参数不可用、dummy 3rc 同因跳过）；**22c 双 nibble 寄存器天花板 v15**：宽 ctor（参数 ≥16 words）高位参数越界 → 跳过该参数初始化并响亮记录（ctor-stub-fieldinit-skip，诚实降级不炸链——首炸实弹：c7 宽 ctor v16 撞 ImmutableInstruction22c checkNibbleRegister IllegalArgumentException 全链断）。② **v14 真机实证（dr 族毕业）**：合成 dr.<init>(Lcr;LContext;)V 体 = const v0 + invoke-direct View.<init>(Context) + **iput-object p1, p0, Ldr;->e:Lcr;** + return-void——1.16.4 判定的"e:Lcr; 从未初始化 → 真体 3712 onConfigurationChanged iget-object e 后调 run() 必然 NPE"一族消灭；装机崩点相应推进：init 族 → yg.onCreate 的 m3.u(Bundle) null 字段调用。③ **yg 族判型 = 合成路线结构极限（诚实边界）**：8 个 final 引用字段（f:Ltj;/g:h2/h:Lm3;/j/k/m/w/x）全无任何 iput 赋值指令（唯一 4 个 iput 在别的字段/类上）——真 ctor 的 new+链式初始化（new Lm3;(Ltu0;...) 语义参数、tj 迭代器网、7 个 CopyOnWriteArrayList...）无参数可匹配、m3 无 ()V ctor（9 个 ctor 全带参，R8 default-value (B)V 仅赋 e:B）且 m3 自身 f/g:Ljava/lang/Object; 亦 null 链——**new-初始化形态不可静态恢复原始语义**；每层合成缓解只把 NPE 推深一层（new m3 默认实例后 u(Bundle) 内部 iget f check-cast tu0 继续炸），非可收敛问题。装机完整毕业需原包或新真体证据源（注册表 off 字段指向的壳私有 code 存储未探索——判型期 data_→16B/条注册表 {token,flags,idx,递增 off} 的 off 语义是残余线索）。④ selftest 新增 field-init 锚（Holder 类：同类型双字段 hold+mate 全赋 iput、类型不匹配 text:Ljava/lang/String; 不赋、static sCount 不赋、iput 恒在 super invoke 之后——uninit-this 序约束锚）；mkClassF/mkField 合成字段设施入 selftest 工具箱。⑤ autoheal v14 全链跑通（stubsafe_count 321、batch/crash 双 oracle 零拒名单——**首次全 dex 通过 ART verify 门**，残余崩溃是运行时 NPE 而非 VerifyError——1.16.4 时代的验证器战役全线收敛）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.6 同 commit。
- 1.16.7: 侦察收口（无协议变更）——**壳注册表 off 字段全域模式 + ep 编码规律补强 + RejectRec peek 256B**：① **peek 64→256B**：reject 事件的 data_ 指向窗口扩 4 倍——形态判型之外兼作壳注册表全域模式采集（16 条目窗口，两视角互证：3711/3713 reject 的 peek 在注册表重叠区逐条一致）。② **ep 编码规律定音**：ep 低 16 位 == method_idx+1（3711=0xE7F→0xE80、3713=0xE81→0xE82 双例互证）——token 是纯 idx 编码零地址信息，entry_point 跟随判死的补证；**通用判据候选**：ep 低 16 位==idx+1 可作探针/桌面侧的 token 识别特征（壳家族无关——任何 idx+1 编码 token 都被识别）。③ **off 字段全域模式**：idx 3711-3726 连续条目的 off 序列 = 0x8,0xc,...,0x38,0x3c,**0x5c**,0x40,0x44...——3725 处跳 +0x20 且 f4 标志位变（0x11000010→0x01000010）、随后回绕——**off 是壳内部按类/桶分组的结构偏移，非全局单调槽位、不直接暴露真 code_item**；yg 族翻盘钥匙（真 ctor 体）不在注册表层——1.16.6 诚实边界维持。④ **工具教训两枚**：shell `$(( ))` 是 32 位算术——36-bit 地址字面量溢出为负（`dd: bad -261996`）；toybox dd 的 skip×bs 乘积过 2^32 同样内部溢出（bs=4096/512 两换算皆回绕到错地址、读到全零区——与探针 process_vm_readv 读到真内容的矛盾即此：**设备侧大地址 dump 一律走探针读通道，dd 换算不可信**）。⑤ 侦察方法论入档：读法差异双通道互证（探针 read 有内容 vs dd pread 全零）→ 冻结态（SIGSTOP）排除 wipe 时序 → 定位为工具层溢出——判型期"注册表瞬态 wipe"假设证伪（注册表跨进程持久，LA 区 zygote 继承不受 ASLR）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.7 同 commit。
- 1.16.8: 测试债清偿（无协议变更）——**缺口三 selftest 债三项收官：bodies_to_donor 端到端锚 + StubSafe 平台 oracle 子进程锚**（doctor P12/P13 锚已在 1.16.7 批先行落地）：① **test_bodies_to_donor**（收割 jsonl→donor dex 全链，走真 CLI）：identity 绑定（收割体 hex 合成、骨架 m1 重指追加段）+ debug_info_off 进程值清零（0x12345→0）+ 未收割面保持（m2 墙 code_off 原样 / m3 native 桩不动）+ **--reject-class 回流语义**（全拒→响亮非零退场——autoheal 循环入口契约）；断言走 class_data 结构读回（read_class_data 复用，donor 的 class_data_off 已重指追加段——对照须从骨架自身取原偏移）。② **StubSafe 平台 oracle 锚**（C 候选 pass-through 分支，1.16.4 的 ④ 项债）：合成平台 jar（DexPool 写 Plat 类含唯一 public ctor `<init>(Lst/Ctx;)V`，zip 成 classes.dex）+ 主 dex PlatUser extends 外部 Plat 带同签名墙 ctor → **子进程跑真 CLI + 真 EXUVIA_PLATFORM_JAR**（与生产形态逐位一致：repair 设 env 调 java CLI；也避免 PLATFORM_IDX 静态缓存与 env 顺序耦合）→ 断言 pass-through 三件：ctor-stub-platform 日志、invoke-direct 目标 `Lst/Plat;.<init>(Lst/Ctx;)V`、**35c 寄存器 {this@C=0, live-param@D=1}**（活参数直传非哑元——寄存器级断言比日志强）；Java 坑入档：块内局部不 shadow 外层方法局部（`pr` 撞名）、dexlib2 getInstructions() 是 Iterable 无 get()。③ 测试方法论沉淀：修复类断言用**精确 diff 字节集**（伤口字节+修复字节，跳 header 校验重算域）——比逐段相等更严且免 checksum 干扰；合成 dex 的 c3 等结构须手工 4 对齐（audit 按 spec 对齐规则读）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.8 同 commit。
- 1.16.9: 缺口二收官（无协议变更）——**收割覆盖 vs 交互深度度量 + 最优流 donor 重建（v15）**：① **覆盖平台期实测**（11 条流时间线 × 骨架 10290 可名方法）：单流 distinct 恒 4.8-5.5k（v0 探针初版 430 除外），六流并集 5534 = 53.8% 后饱和——fz0.5s 起所有后续流（fz3.0s/merged/三条交互流）零新增；**交互增量 +174 方法**（稳态+交互与冻结+交互两流增量集恒等：a4/a50/a61/a70 的 init+clinit、b81.a-e 族 = UI 触发类加载；其中 174 已全部被 v4 稳态偶然捕获进并集——早轮收割已含随机亮屏交互）；**run-then-wipe 擦除面 −101**（fz30 有而交互后无 = 执行后被壳擦除，冻结时序价值再证）。② **类级覆盖**：全方法类 34 / 部分覆盖 997 / 零覆盖 1071（骨架 2102 类）——零覆盖 TOP 是 androidx SearchView 与 R8 混淆 UI 类（pn0/xo0/y90/fa0/ea0…），属"任何捕获会话未触达的 UI 路径"，被动收割结构性够不到。③ **可行动发现 → v15 重建**：v13/v14 donor 用 fz30 单流（4830 distinct）构建，而六流 merged（5534）才是最优输入——~700 已收割真体留在桌上；v15 autoheal --harvest merged 重建：**绑定 4692→5304 体（+612）、798→1002 类（+204）**，双 oracle 零拒（全 dex 过 ART verify 门），stubsafe_count 321→349；崩点维持 yg.onCreate m3.u null——1.16.6 诚实边界不变（new+chain-init 族不可静态恢复，donor 扩容不移动 boot 边界，度量与判型互证）。④ **度量结论入档**：收割侧剩余空间不在"更多轮收割"（平台期已到）而在未触达 UI 路径（被动模式结构性边界）；修复线当前唯一 boot 阻塞 = yg 族字段初始化缺失；下游 autoheal 的 STUCK 语义（crash 无新 rejected 类 → 需人眼）对非 verify 崩溃正确触发。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.9 同 commit。
- 1.16.10: 侦察纵深 + 工具入册（无协议变更）——**probe memread 裸读动词 + 注册表双层结构破译 + Tier-2 完全 native 化定音（ctor 家族启动时点扫描六时点全零）**：① **probe memread**（任意地址 dump，侦察通用面）：页粒度读（保留页跳页零填不弃段）+ 可读段 ranges 事件（合并相邻页）+ --raw 二进制落盘（含零填空洞，桌面按 ranges 切片）+ 16MB 封顶；动机 = toybox dd 对 36-bit 地址 skip×bs 内部 32 位溢出（1.16.7 判例）——探针 process_vm_readv 是唯一可信 dump 面；测试三锚（连续区单 range 合并/空洞切开双 range/尾部失败零填）。② **注册表双层结构破译**（64KB dump + 无对齐假设 u64 扫描 + 已知 ep 值定位相位）：所谓"32B 记录"= **真 ArtMethod 数组尾部**（declaring=GcRoot 压缩指针/flags 合法/idx/热度/data_→[anon:dalvik-DEX data] 内真 code_item/ep=解释桥——正是收割的 5304 体来源；data_ 增量即相邻 code_item 尺寸）；**16B 记录 = Tier-1 毒化注册表** `{flags, idx, off(+4), boot_const}`——dr 族假 ArtMethod 的 data_ 所指；reject data_ 聚类可绘 **375 类块**的 Tier-1 鸿图（间隔>256 分块）。③ **Tier-2 定音**（启动时点扫描）：yg/xg/m3 九 ctor 族（3711/7641-7649/11874/12306）全新启动六时点冻结（0.3-3.0s SIGSTOP + --include-zero-data 收割）**全零**——连假 ArtMethod 都不建（Tier-1 dr 族交互后有 reject 可见，Tier-2 任何时刻不可见）；结合字段写溯源（全 dex 无 yg final 字段的任何 iput——真 ctor 是唯一写入者）与 m3 构造配方考古（cv0/h2 工厂在场但只写 cv0.a 静态字段），**Tier-2 完全 native 化三层证据闭环**；fz 时代无 --include-zero-data 模式的盲区补射（data_=0 假 ArtMethod 会静默漏——本次六时点全带 include-zero）。④ **m3.u 有 70 指令真体**（boot NPE 是 m3 实例缺失非方法体缺失）；yg 34/36 方法真体、唯 `<init>` 缺席——病灶精确局部化 = ctor 家族原生分发。⑤ **剩余路线唯一化**：libexec.so 原生层（族 2 形态——so_emulator/jnitrace/upxunpack 工具链已备）是 ctor 语义唯一可能载体；注册表 off 字段追踪对 Tier-2 无意义（无记录可追）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.10 同 commit。
- 1.16.11: 族 2 战役开题侦察（无协议变更）——**ijiami.ajm 加密容器定位 + libexec.so 攻坚面测绘 + 三重认知修正**：① **APK classes2.dex 与内存 dump 逐位一致**——壳的打包模型修正：掏空发生在打包时（出生即墙），运行时不再改写 dex 字节；骨架即 APK 产物，无需内存 dump 也能拿到（桌面直接解包）。② **墙头域保真**：ctor 族 code_off 非零、头域是**原方法真实形状**（yg.\<init\> regs=9 ins=1 outs=3 **insns=314**；m3 九 ctor 6-164 insns；xg 12；dr 6）——掏空的只是 insns 字节（return-void+零填充）——donor 侧对每个墙方法持有**原始尺寸/形状元数据**（修复线新资产：StubSafe 合成可按原形状规划寄存器窗）。③ **ijiami.ajm（646KB assets 容器）= 被掏空方法真体的唯一载体**——结合 Tier-1（ep=token→注册表 off 字段）与 run-then-wipe，运行时按需解密、执行即擦；真体不落 LA（1.16.10 六时点扫描的机理现在完整自洽）。④ **壳 stub dex 解剖**（classes.dex 14KB，四类 s.h.e/l/l.{S,A,N,a8/p}）：S=Application 包装（attachBaseContext 解 assets/ijm_lib/%s/libexec.so 到 files/ + System.loadLibrary("exec")）、引用 /proc/self/maps、libart、linker64——壳反调试/自保护面在 Java 层可见；assets 面清点（af.bin/signed.bin/ijiami.ajm/ijm_lib 四 ABI libexec——与壳资产规则 1.10.5 对齐）。⑤ **libexec.so 攻坚面测绘**：upxunpack 复跑成功（与 1.10.7 判例逐位一致：0x3f25c/0x9cd94 解压块、8067 反过滤）；解开后 ELF 元数据全假（29 空 section 头、PT_DYNAMIC 单 NULL——防 RE）；打包态动态表完好（RELA 4938 重定位 + JMPREL 188 PLT 槽——so_emulator 的导入解析面）；**so_emulator harness 今日实证存活**：打包态自解压成功（mmap/mprotect/munmap 三连）、壳 init 跑到反调试检查（openat /proc/self/status + wchan）、后继 null 跳=残余导入槽未填（--got 补丁面）。⑥ **战役阶梯定案**：补导入槽（--got/伪 libc）→ --java 捕 RegisterNatives → --fs 桥 ijiami.ajm → watch-write 解密目的地 → dump 解密容器 → 314 字真体回收。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.11 同 commit。
- 1.16.12: 族 2 战役突破（无协议变更）——**so_emulator 三件套：dl_iterate_phdr 真回调 + 恢复态全符号表测绘 + JNI_OnLoad/ijm_vmp 定位**：① **_Redirect 通途机制**（unicorn 钩子内不可重入 emu_start 的标准解法）：libc 桩返回 `_Redirect{pc, regs, lr}` → hook_stub 写寄存器+改 LR+改 PC——执行流从桩直接送进访客代码（壳回调），回调 ret 落到回收槽 PHDR_RET（STUB+0xFF00 区顶安全带——避开 JMPREL/GLOB_DAT 主槽 0 起增长、--got 与 dlsym 槽 0x8000 起增长、malloc/memcpy 默认槽 0x9000/0x9008），`f_phdr_finish` 结算回调返回值并 _Redirect 回原调用点（返址存 `_PHDR_STATE`，pop 语义保证单层嵌套安全）；**dl_iterate_phdr 真实现**：主像自报（基 0，UPX 解压后原字节原位恢复 = linker 视角；组 bionic dl_phdr_info{addr,name,phdr=base+e_phoff 实读,phnum}）→ 回调真跑 → 0 继续/非 0 停——**deferred_calls 清零实证**（壳 null 槽悬空的根因消灭）。**Python falsy 零陷阱入档**：`base=0` 是合法主像基址，`not base` 把成功当未找到——哨兵改 None（诊断方法论：note 分支穷举 + head4 直读 + ENTER print 三级定位）。② **恢复态全符号表测绘**：解压后镜像 dynsym 全量 537 条（DT_HASH nchain 真值；readelf 报 3 条是因为 UPX 毁了 section 头——动态链才是真相）；**JNI_OnLoad @0x6eb68（120B）+ ijiami @0x6ea74 + ijm_vmp @0x107758（RW 段 memsz 尾 = BSS 4B 标记——VM 数据运行时解密进 BSS）**；375 defined 符号全量在档（libc++ 运行时+ijiami 族面）。③ **JNI_OnLoad 攻坚现状**：`--java` 跑入 VMP 解释器（0xd4f.. 区寄存器拼装 blr + VM 栈取操作数——**VMP 解释循环实证**）撞无限递归 @0x838a4（VM 调度 null 函数指针：x0==0 → trampoline 自调用 → 堆栈耗尽）；`/proc/self/status`+`wchan` --fs 桥生效（fd 256/257 开成功）；dlsym 全解析（unresolved 零记录）——null 源头锁定为 **VM 内部派发表项**（pc=0/pc=8 早期 null 跳 = VM 表未填，仿真器 exception-skip 使 VM 状态带伤运行）。下回合战线：VM 派发表填充源头追踪（init_array 56 项里哪项负责建表、exception-skip 改为断点观察）。④ 侦察工作流沉淀：恢复态解析三步（--dump-mem 0:24K → PT_DYNAMIC 走读 → DT_HASH nchain 符号扫）+ 反汇编调用点定位（capstone 5.0.7 桌面可用）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.12 同 commit。
- 1.16.13: VMP 解释器破译（无协议变更）——**主循环定位 + 派发结构 + null 根因假设链 + fopen 侦察面**：① **VMP 主循环实证 @0xaf6c0**：`ldrb w8,[x8]`（bytecode 取 opcode 字节）→ `ldr x9,[sp+0x18]`（handler 表基址）→ `ldr x8,[x9,x8,lsl#3]`（handler = 表[opcode]）→ `blr x8`（派发）——**经典表驱动 VM**；0xaf71c 的 `br x9` 为第二派发变体（0xa9804 回边 + 0x2b000 页常量区）。② **两级 null 分层**：handler 派发本身正常（三个 watch 命中的都是 handler 体 0xcec2c/0xcff2c 族），null 出在 **handler 内的外部函数调用**——`bfi` 双 32 位半字拼装调用目标从 VM 栈取值为 0（VM 常量池的外部函数地址表未填）。③ **VM 上下文对象测绘**（x0 指向 0x50000603f440，mmap 游标区）：近乎空壳（稀疏自引用指针 0x50000603f5a8/b0/c4 + 计数域）——**函数表从未填充**，与 JNI_OnLoad 早期即撞 null 的时序一致（首个 pc=0 异常先于 /proc 反调试检查）。null 根因假设链：VM 外部函数 = ART 内部指针，从 JNIEnv/JavaVmExt 结构直读（我们的 fake JNIF 区 240 槽外全零）——修法候选 = art 结构仿真（JavaVMExt 内部字段非零化）或 exception-skip 改断点观察填表时序。④ **fopen 侦察面**：f_fopen 未桥接静默返 0 曾是 VM 数据读失败的隐身衣（libc fopen 无 svc 事件）——逐路径记录（fopen/fopen-miss 双向事件）；实证本轮 JNI_OnLoad 期间 fopen 零调用——容器不经文件读入（**DETool 反射链定位**：S.smali `Class.forName("com.ijm.dataencryption.DETool").getMethod("loadDEso")`——容器解密由 libexec native 内部驱动，DETool 类本身来自壳解密后的 dex，Java 层晚于 native init）。⑤ RW 段运行时重写 97%（151319/156048 字节 vs 磁盘——解密+重定位实证）、BSS 仅 80 字节非零（VM 数据 blob 不落 BSS——ijm_vmp 标记区空）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.13 同 commit。
- 1.16.14: 族 2 决定性对照 + 容器破译（无协议变更）——**设备↔仿真四表逐项互证 + ijiami.ajm "indl01" 结构 + VM 全局槽解剖**：① **设备真值对照实验**（libexec 基址 0x738828b000：file r-x 0x3f000=UPX 桩 + anon r-x 0x9d000=解压码 + r--/rw 尾段；probe memread 直读四表）：**四表与仿真逐项一致**——表A[0..7]=base+仿真值（0x6f2ec/0xe8f10/0x838a4/…），**表A[3] 在真机也是 0**（null 洞非仿真伪影——opcode 3 本就无 handler，仿真早期 pc=0 异常另有源头），表D[4..7]=base+0x77288/0x28343/0x2638c/0x28267（真函数指针，RELATIVE 重定位后）；**仿真保真度闭环证明**（UPX 自解压+重定位+数据段全对）。② **ijiami.ajm 容器破译**：magic **"indl01\0\0"**，0x18B 头 = {magic8B, hdrlen=0x18, **count=0x224f(8783 条目)**, payload=0x9dbfb, field=0x1029f6}，0x18 起 646KB 载荷熵 7.93-7.96 全程均匀（强加密无块结构）——**8783 ≈ 被劫持方法总数规模**（骨架 10290 可名方法，墙族与体族之和同数量级）；容器=方法体仓库，Tier-1 注册表 off 字段（0x8/0xc/0x10… 递增 4）疑似条目索引族。③ **VM 全局槽解剖**（image+0xe47b0，0xcfcc4 读 `[x22]` 的运行时缓存块）：[0]=&ijm_vmp BSS 标记（image+0x107758）、[1]=表A[1] 同值、[2..6]=libc 函数指针（0x746cce4xxx→libc.so text 区——**"堆窗 ARM64 指令"实为 libc 代码**，运行时生成代码假设证伪）、[7]=image+0x81140 代码指针——壳的经典 libc 指针缓存表，非 bytecode 缓冲。④ **战场修正**：VM bytecode 缓冲不在全局槽也不在 BSS（ijm_vmp 区空）；解密后的 1MB 级 bytecode 应在 app 堆的别处（下回合：真机堆扫描找 indl01 解密态/低熵 bytecode 区；或仿真侧跑 DETool.loadDEso 反射链——S.smali `Class.forName("com.ijm.dataencryption.DETool").getMethod("loadDEso")`，容器解密由该路径驱动）。⑤ 设备侧侦察工作流沉淀：maps 分区→基址→image 偏移算术（全程 Python 侧算，防 sh 32 位溢出复发）→memread 直读；对照断言=仿真值+基址。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.14 同 commit。
- 1.16.15: 容器驻留态解剖（无协议变更）——**设备内存 indl01 容器全量 dump + 三段结构判读 + 解密机制约束**：① **容器驻留定位**（桌面驱动扫描器 find_indl.py：maps 匿名区过滤 + Python 侧 64 位地址算术 + 逐区 probe memread+magic 搜）：**唯一命中 @0x732420d1c0**（[anon:libc_malloc] 2MB 区），头部与 APK 资产逐位同（magic/count=8783/payload=0x9dbfb）——**加密态整份驻留**（magic 保留）。② **全量 diff 三段判读**（646KB 内存态 vs APK 资产，569,919 字节差异）：**[0x18,0x5346f) 341KB 头节**——高熵但与 APK 不同（会话密钥重加密态或装载期重排；头节=活动载荷区）；**[0x53540 起 157 个 0x700 块]**——与 APK 异但内容=malloc 环内堆对象（0x7324xxxx 自指针 + 16 块模板 {0x10400,1,0}+0x7380baxxxx@0xc8 指针——0x7380ba 落 [anon:libc_malloc] 2MB 区=堆结构数组非代码）——**容器尾节被 free 后 malloc 复用**（"解密条目"初判证伪——伪像教训入档：堆复用区的结构化数据会伪装成解密产物，指针解码（→maps 归属）是甄别铁律）；**尾段大块全零**（未触达）。③ **解密机制约束定案**：容器加密态整驻 + 尾部复用 + run-then-wipe 体擦除（1.16.5 判例）→ **per-entry 瞬态解密**（每调用解密单条→执行→擦除，无常驻明文 blob）——与 Tier-2 ctor 无任何驻留 ArtMethod 的观察全链自洽。④ **下回合攻击面定序**：A. 头节 341KB 解密态结构判读（重加密假设检验：同容器跨启动 dump 对比——若两次不同=会话密钥，若同=固定变换）；B. 仿真侧喂容器跑解密路径（--load 容器 + DETool.loadDEso 反射链或 JNI_OnLoad 深入）；C. 头节里 8783 条目索引表定位（若条目头 8B/条 → 70KB 索引应在头节内）。⑤ 工作流沉淀：设备侧大区域扫描 = 桌面 Python 驱动逐区 memread（每次 memread 封顶 16MB；adb 往返成本可控 87 区/轮）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.15 同 commit。
- 1.16.16: 跨启动容器对比定案 + 探针 --len 解析修复（无协议变更）——**会话密钥判定**（族 2 容器装载变换性质收口）：① **freeze-sweep 抓瞬态容器**：稳态下容器不驻留——全量扫描（≤64MB 可读匿名区 427 区 / 文件映射 / memfd-ashmem / ---p 区 RSS 核查）零命中，确认壳解完真实 dex 后即 free 容器（非 mprotect 隐藏：---p 区 RSS 全 0）；force-stop→am start→sleep T→SIGSTOP 冻结扫（沿用项目 ctor_freeze_sweep 既有范式）在 **T=1.2s** 唯一命中 @0x7323b4ee40（进程冻住容器不被释放，从容扫描），拉回 p5/container2-mem.bin 646163B。② **跨启动对比判定**（compare_launches.py）：启动1 vs 启动2 全量差异 69.19%（447098/646163）、头节区 [0x18,0x5346f) 差异 86.01%（293349/341079）→ **启动1 ≠ 启动2 = 会话密钥**（每次启动重新派生密钥/随机化装载白化）；0x18 头元数据跨启动与 APK 三方逐位同（magic/count=8783/payload=0x9dbfb/field=0x1029f6）——头明文固定，载荷按启动重加密；启动1/2 各自与 APK 差异 88.20%/64.26%（变换幅度因启动而异，旁证会话密钥）。③ **探针 --len 十六进制 bug 修复**（eclosion probe/mod.rs）：`--len` 旧用 `.parse()` 仅十进制，传 `0x20000` 静默归零→触发 memread_error 不写文件→下游 grep 对空/旧文件得假阴性（本回合多脚本中招的根因，scan_all/find_ptr_small 等一度 0 命中部分为假阴性）；新增 parse_len 支持 `0x` 十六进制（与 --addr 一致）+ K/M/G 后缀（1024 进制），--min-size 同步复用；selftest_len.py 六例全 PASS（0x1000/1K/2M/256/0x100 正例 + 0x0 报错）；**构建源双副本教训入档**：WSL ship-p5.sh 从 `/root/exuvia` 构建（非 Windows 工作区 `C:\Users\User\Documents\workspace\exuvia`），改源码须同步两份再构建，否则编译的是旧源。④ 工作流沉淀：瞬态装载态数据（容器/解密 dex/init 期结构）的可靠捕获 = freeze-sweep（SIGSTOP 冻结后从容扫描，进程不动则数据不跑），普通轮询对 <2s 窗口易漏；设备侧命令链必须验证产物非空（stat -c %s）——工具静默失败是假阴性源头；容器驻留态判空四查（可读匿名 / 文件映射 / memfd-ashmem / ---p RSS）穷尽后才能下"已释放"结论。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.16 同 commit。
- 1.16.17: 容器密码学破译 + 反 dump 生命周期刻画（无协议变更）——**会话密钥变换 = 可破弱密码，壳原地清零擦除（反 dump）机制实证**：① **Z/F/V 三态 XOR 分类**（K = mem XOR apk，双启动对齐）：Z（mem==apk，未变换，11.8%）= 偏移表/元数据明文区；F（K1==K2，跨启动固定，29.5% = **190,656B 密钥流直接泄露**，无需已知明文——因两启动在该区用同一固定密钥，XOR 差值即密钥本身）；V（K1≠K2，随启动变，58.7%）= 固定密钥流 ⊕ per-launch 会话密钥流。**F 密钥流全局无小周期**（全 p 扫描 ~0.4% = 随机，早期"首段 8B 重复"是局部巧合非真周期）；**V 密钥流在半装载态（T=1.2）呈每连续段 128B 重复**（拼接流周期 p=128 匹配 91%，全局 offset mod 128 仅 60% → 周期是 per-run 非全局，每条目/每组用自己的 128B 密钥；全变换态 launch1 的 V 流无周期，说明装载越深叠加层越多）。② **反 dump 原地清零生命周期定案**（capture_times.py 多 T freeze-sweep 时间序列：T=0.6 / 1.2 / launch1 三态逐 4KB 块熵与 ==apk% 剖面）：壳读出条目用完即**原地清零该块**（熵→0 的近定值区实证），T>1.8s 整块容器 free（T=2.0/3.5 均无命中）；任意冻结时刻的块态只有三种——原始 apk（未处理，熵 7.9）/ 变换态（熵 ~4）/ 已清零（熵 ~1）；**单次 dump 永远拿不到全量明文**（处理过的已清零、未处理的还是密文）→ 离线破密是唯一全量回收路径。③ **内存态熵远低于磁盘态**（apk=7.993，m1=4.649，m2=4.429，T0.6=3.703）→ 装载变换是结构化弱白化非强加密，与 F/V 周期弱点互证。④ **yg.\<init\>（mid 12306）收割"无事件"**（find_yg_records.py 全量事件扫描）：yg 其余 34/36 方法均有真体 body，唯 \<init\> 与一个 setContentView 零事件——真 ctor 体未走收割通道（未触发调用或绕过钩子），其 314 指令体只能从容器破密或仿真侧回收。⑤ **最佳破密样本 = launch1 全变换态**（p5/container-mem.bin，熵 4.65，仅 0x42000-0x45000 块被清零，其余全变换可解）；F 区 190KB 已可直接解密（密钥流泄露），V 区需 per-run 已知明文 crib 提取 128B 密钥（Z 区偏移表 / 邻近 F 明文可作 crib 源）。⑥ 方法论沉淀：跨启动同容器 dump 对齐 → XOR 差值直接泄露固定密钥流（已知明文攻击的免已知明文变体，前提是有两个用不同会话密钥的样本）；变换强度判据 = 内存态熵 vs 磁盘态熵（强加密两者都 ~8，弱白化内存态显著降）；反 dump 清零区的甄别 = 熵剖面（近定值低熵块 = 已擦除，勿当解密产物——指针解码归属仍是铁律）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.17 同 commit。
- 1.16.18: 收割器四连系统性修复 + 定向回收/语义重建技术族（无协议变更）——**1.16.10 "Tier-2 永不物化"判例推翻 + 崩溃点 43 版推进战（v16→v60，ctor 雪崩链 → Compose 快照深水区）**：① **探针 FLAGS_HIGH_KNOWN 掩码致命缺陷修复**（eclosion/src/probe/artmethod.rs）：旧掩码 0x1038_0000 漏 ACC_CONSTRUCTOR(0x0001_0000)——**每个 \<init\> 构造函数的 ArtMethod 窗口验证静默失败**（连 reject 事件都不发——本地窗口门就拦死），骨架 1819 个 ctor 仅 24 个被偶然收割（误绑），donor 全类 ctor 成墙 → StubSafe 兜底合成丢字段初始化 → 运行时级联 NPE 链（yg/xg/h90/dj/MainActivity 五连实证后根因定位）；修掩码 0x1038→0x1039 后单扫 ctor 覆盖 24→488（+464）。**1.16.10 定案修正**：yg.\<init>/xg.\<init> 一族并非"完全 native 化永不物化"——data_ 实际指向已物化真体（idx@+8/flags 0x1039xxxx/data_@0x10 直接 memread 可收），只是窗口验证被掩码静默丢弃。② **StubSafe 三修复**（tools/dexlib/StubSafe.java）：**refBroken 漏路由**——audit 循环遇引用解析异常即 break，此时 blownNeed 恒 0 → `else if (blownNeed>0)` 分支漏 refBroken → 壳残留体（Az;->hasPrevious 引用 33974 越池）被原样保留进 patched → ImmutableClassDef 转换全链炸（STUBSAFE_BlewUP）；修 `blownNeed>0 || refBroken`。**invokeWidth invoke-static 多算 this**——`paramWords+1` 无条件加 this 位，static 调用真宽 1/2 被算成 2/3 → Lsz0;.c/Ldm0;.getValue 等 true-body 被误判 domain-blown 合成废体（Compose 快照 getValue 恒 null 全局雪崩）；修 static 分支不加 this（stubsafe_count 364→23——341 个真体被救回）。**const/4 nibble 越界**——synthesizeCtorStub 3rc 分支哑元寄存器 v≥16 时 ImmutableInstruction11n 的 4-bit 寄存器域越界 IllegalArgumentException；修 v>15 时改用 21s（u8 寄存器同字面量 0 语义等价）。③ **b2d 绑定体标志位修复**（trackb/bodies_to_donor.py）：绑定体只清 ACC_NATIVE(0x100) 漏 ACC_ABSTRACT(0x400) → 骨架 abstract 墙绑体后 ART 拒载 "Method has code, but is marked native or abstract"；修 `flags & ~0x500`。④ **autoheal crash-buffer 污染修复**（autoheal.py）：`logcat -c` 只清 main 不清 crash buffer → 上上轮的陈旧 VerifyError 被误读为"本轮新崩溃" → reject 名单单向中毒（z1/nq0 假拒绝连环两轮）；修 `logcat -b all -c`。⑤ **定向 ArtMethod→data_ 回收技术**（扫描漏方法族的通用武器，八例实证：dj.\<init\>/MainActivity.\<init\>(3604)/h90.\<init\>(5193)/z1.\<init\>/ft.\<init\>/xj.loadClass/vy.\<init\>/xg.\<init\>(11874)）：锚点推演（同类已收方法 reject addr − 0x20 = 首方法槽位）+ 连续 idx 模式匹配（struct.pack LE 搜 a→a+1 stride 0x20）+ 本地已拉取 bin 复扫（免设备往返）→ 直读 data_@+0x10 指针 → code_item 域验证 → 完整体截取（**handlers 精确解析含 try 段——xj.loadClass 截断版曾因 tries=1 无 handler 段被绑定门拒收**）。**bulk_recover.py 批量打捞器**：scan3 reject 池全量 addr→data_→code_item 流水线（r2 8MB 建映射 + data 密集区聚类拉取 + 双门过滤），单轮 1161 体过门 +133 新体入库。⑥ **run-then-wipe 语义重建技术**（真体不可回收时的人工兜底，六例毕业判例）：xy.\<clinit\> 中和为 return-void（HiddenApiBypass 在无壳 Android15 必死——Class 无 "fields" hidden 字段，其 catch 后**故意重抛** ExceptionInInitializerError fail-fast 属库设计而非坏体）；xy.b 恒 false（hidden-API 豁免尝试注定失败，诚实返回失败）；dj.\<init\> 合成（AtomicReference(p1) 字段包装——Kotlin "只消费一次" 序列）；z1.a 序列种子 Integer(0) + nq0.g 步进 +1（generateSequence(0){it+1}——ID 分配器链）；b2.\<init\> 合成（a=p1 + b=new ArrayList）。**Dalvik 字节码手写编码七坑全档**（逐坑真机 VerifyError 实证后修对）：11x 指令 AA 在第二字节（0x0111=return-object v1 非 v0）；22c 编码 byte1=B\<\<4|A（B=对象寄存器高 nibble、A=值寄存器）；move-result(0x0a) 只接 32 位原始类型、引用必须 move-result-object(0x0c)；uleb 值 ≥0x80 必须 2 字节编码（0xf9→f9 01——单字节最高位是 continuation 位）；合成体 ins 必须= this+参数 words（漏 this 曾致 first_insn 读 v1 误判未初始化）；add-int/lit8 是 3 字节奇指令断流（统一用 lit16 4 字节）；空 clinit 中和体指令字节序 0e 00 非 00 0e。⑦ **崩溃推进战报**（每修复一个缺体即推深一层）：v16 yg.\<init\> Lifecycle 崩 → v17 MainActivity.onCreate:309(dm0 null) → v20 onCreate:121(dr Context) → v21 onCreate:174(xy 快照) → v22-v31 HiddenApiBypass 链 → v34 sn.\<init\>:49 → v38 wg.c:87(ID 分配器) → v59 sn.\<init\>:133 全通 **MainActivity.onCreate:174 完整到达**——残余崩点 Compose 快照深水区（sz0.q "state created after snapshot"——ThreadLocal/全局快照时序族，链上 30+ 方法逐体验证全正确，为下一战役留题）。⑧ **壳内存 dex 与骨架逐位一致**（memdex0 0 diff 实证）——壳 InMemoryDexClassLoader 的 dex = dump 骨架，方法体化全部发生在 ArtMethod data_ 层（堆上 code_item）不改 dex 字节；donor 与原包的差异集 = 收割绑定面本身。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.18 同 commit。
- 1.16.19: 毕业宣告（无协议变更）——**v66 装机启动存活 verify_device PASS（战役终点达成）+ 快照 record ctor 链定音 + View 系语义合成三件**：① **毕业战报**：autoheal v16→v66 五十三版迭代，崩溃链逐层推进全通——ctor 掩码雪崩链（yg/xg/h90/dj/MainActivity/b2/r）→ HiddenApiBypass 中和 → Kotlin generateSequence ID 分配器重建（z1.a 种子/nq0.g 步进）→ Compose 快照链（yz0 record ctor）→ UI 渲染管线（ViewRootImpl/Choreographer/LinearLayout measure）→ **setMeasuredDimension 缺失点收口**；终验 verify_device 五门全过（install Success / launch Complete / alive True / 截图留证），毕业产物 repair-ajm/ajm-autoheal-v66.apk。② **yz0.\<init\>(12469) record 构造器定向回收**（快照深水区最后一环）：Compose Snapshot record 类型（a:J record-id + c:Object value），dm0.\<init\> 经 `new-instance Lyz0; + yz0.\<init\>(J,Object)` 建链——该 ctor 缺失则 StubSafe stub 不赋 a 字段 → record.id=0 → sz0.r 跳过 id=0 → sz0.f 查无 → q() 抛 "state created after snapshot"；**崩溃语义与缺体机制零间隙吻合的判型范例**（栈上抛点上游三跳的方法级缺员定位法）；定向回收（r2 连续 12469→12470 模式，flags=0x10090001 data 完整）后快照崩溃一次消灭。③ **View 系语义合成两件**：r.\<init\>(LContext;)V = invoke-direct ViewGroup.\<init\>(Context) 参数透传（xh ComposeView 容器的 super 链复活，35c A=2 编码 unit2=0x0021）；r.i(II)V = **invoke-super View.onMeasure(II) 默认测量兜底**（setMeasuredDimension 在 super 内完成，xh#onMeasure "did not set measured dimension" 消灭——真体 zero-event 不可回收时的最小语义正确合成）。④ **合成体三坑入档（第八/九/十坑）**：invoke-super opcode 是 **0x6f 非 0x30**（0x30=cmpg-long——手写 opcode 必须逐字对 dalvik 表核验，"寄存器 48 越界"就是 0x30 被当 invoke 解码的 byte2 漂移症状）；**指纹门 flags 低 16 位必须匹配骨架**（r.i 骨架 public=0x0001，合成体误带 final=0x0011 → 指纹 (17,3)≠(1,3) 拒绑且无告警——合成体 flags 应直接取骨架 class_data flags 而非手写）；合成体 hex 里 insns 计数字段=code units 数（lit16 双单元已计对）。⑤ **verify_device.py activity 参数语义**：组串为 `pkg/activity.lstrip('/')`——activity 传相对名（.MainActivity），传全限定组件会拼成 `pkg/pkg/.Act` 双包名（"does not exist" 的隐身陷阱）。⑥ **方法论收束**：53 版战役的推进模式 = 崩溃栈方法名 → audit_chain 覆盖审计 → 三分支处置（定向回收 run-then-wipe 存活体 / 锚点推断 zero-event 体 / 语义重建不可回收体）→ autoheal 真机 oracle 回流；每版只修一个缺员，崩溃点单调前进零回退（v64 拒名单误杀 41 体后 v66 清零重绑定——reject-class 名单是单版学习态，合成体修正后必须全新起跑）。协议版本不动（workorder 5 / manifest 2 / hygiene 3 / session 1），SKILL_VERSION 1.16.19 同 commit。
- Before adapting to a new environment, compare `exuvia --version` against these.
