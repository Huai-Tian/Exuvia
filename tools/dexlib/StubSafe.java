import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.MethodParameter;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.formats.Instruction35c;
import org.jf.dexlib2.iface.instruction.formats.Instruction3rc;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableField;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction10x;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11n;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11x;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction21s;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction22c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction35c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction3rc;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.writer.pool.DexPool;

/**
 * StubSafe: the no-reference fallback for shell-extracted methods.
 *
 * A packer's method extraction freezes app methods as `native + no code_item`
 * (the shell served the body from its runtime hook). Once the shell is gone
 * that stub is a LETHAL leftover: the JNI hook no longer exists, so the call
 * dies with UnsatisfiedLinkError. The extraction+nop-fill family (爱加密-style)
 * leaves the twin lethal leftover: a LEGAL code_item whose body is a nop wall
 * (nops + zero-literal consts + return only). Such a method verifies and
 * runs — and does NOTHING, which for a framework lifecycle override means the
 * mandatory super call never happens (SuperNotCalledException at launch).
 * Restore.java merges bodies back when a reference/source DEX carries them;
 * StubSafe handles what NO source has:
 *
 *   FRAMEWORK-LIFECYCLE CONTRACT (the strong tell): an Activity/Application/
 *   Service/Fragment lifecycle override is NEVER a legal native method — the
 *   framework template-method contract requires the super chain. native +
 *   lifecycle name == shell-extracted, with near certainty; a nop wall under
 *   a lifecycle name ON A FRAMEWORK-CARRIER CLASS is the same tell in the
 *   nop-fill family. For those we synthesize the contract-equivalent minimal
 *   body:
 *
 *     invoke-super {p0..pN}, Super.sameSignature   +  return(-void)
 *
 *   which is exactly what an empty app-side override must do (satisfy the
 *   super obligation and return). If the true body had business code, the
 *   app still LAUNCHES and runs; only that method's extra behavior is
 *   absent — recovered later when any dump/reference that carries the body
 *   is supplied (Restore stage runs FIRST in the pipeline; StubSafe only
 *   handles what no source could provide).
 *
 *   Everything else native+no-code is KEPT — a legal JNI declaration
 *   (e.g. androidx PathIterator natives backed by lib/*.so in the APK) is
 *   a necessary, side-effect-free leftover we deliberately reuse instead
 *   of synthesizing fake bodies ("not equivalence for equivalence's sake").
 *   Non-lifecycle nop walls are likewise KEPT — but ONLY when the wall
 *   actually VERIFIES as a no-op. The one wall shape that never verifies is
 *   the nop-wall CONSTRUCTOR: the ART verifier rejects any <init> that
 *   returns without calling a this/super constructor ("[0x0] Constructor
 *   returning without calling superclass constructor"), the rejection
 *   cascades to every subclass at dexopt, and the class dies with
 *   VerifyError at first touch shell-free (in the packed app the wall is
 *   invisible — the shell re-materializes the body before class load).
 *   For those we synthesize the minimal legal body:
 *
 *     invoke-direct {p0, dummy...}, DirectSuper.<init>(cheapest)  +
 *     return-void          (or a this-call to a real sibling ctor)
 *
 *   The ref MUST name the direct superclass (verifier rule) even when the
 *   signature comes from an ancestor up the chain (an in-dex superclass
 *   that declares no ctor resolves upward — Object terminates every chain).
 *   Non-constructor nop walls keep verifying as no-ops, so they are kept
 *   as-is: Restore (with a dump) is their only real cure, and the residue
 *   is harmless until then.
 *
 * Either way the whole DEX is re-serialized through DexPool (standard
 * smali-ecosystem layout), so StubSafe doubles as the final repack.
 *
 * Usage: java -cp ... StubSafe <in.dex> <out.dex> [api]
 */
public class StubSafe {
    static final int ACC_NATIVE = 0x100;
    static final int ACC_STATIC = 0x8;
    static final int ACC_ABSTRACT = 0x400;
    static final int ACC_PUBLIC = 0x1;
    static final int ACC_PRIVATE = 0x2;
    static final int ACC_PROTECTED = 0x4;

    /** Framework template-method names (Activity/Application/Service/Fragment
     *  lifecycle + must-call-super callbacks). A native method with one of
     *  these names is a shell-extracted stub, not a legal JNI declaration. */
    static final Set<String> LIFECYCLE = new HashSet<>(Arrays.asList(
            "onCreate", "onStart", "onResume", "onPause", "onStop", "onRestart",
            "onDestroy", "onDestroyView", "onDetach", "onAttach", "onViewCreated",
            "onSaveInstanceState", "onRestoreInstanceState", "onNewIntent",
            "onBackPressed", "onActivityResult", "onRequestPermissionsResult",
            "onConfigurationChanged", "onLowMemory", "onTrimMemory",
            "onWindowFocusChanged", "onAttachedToWindow", "onDetachedFromWindow",
            "onCreateOptionsMenu", "onPrepareOptionsMenu", "onOptionsItemSelected",
            "onContextItemSelected", "onCreateContextMenu", "onCreatePanelView",
            "onCreatePanelMenu", "onPreparePanel", "onMenuOpened", "onPanelClosed",
            "onContextMenuClosed", "onMultiWindowModeChanged",
            "onPictureInPictureModeChanged", "onTopResumedActivityChanged",
            "attachBaseContext", "onStartCommand", "onBind", "onUnbind", "onRebind",
            // E2 Chrysalis 判例 2026-12-29：accessibility/notification-listener
            // 模板回调族 + Activity 输入模板——全是"覆写必须 super 链"的框架
            // 模板方法（契约合成语义适用）。缺列时整类漏判触发：dex2c 翻译
            // 了 DetectorNotificationListenerService 但 onListenerConnected/
            // onListenerDisconnected 不在表 → 类不进触发集 → 不填不报 →
            // 运行时 bind 即 UnsatisfiedLinkError。
            "onAccessibilityEvent", "onInterrupt", "onServiceConnected",
            "onKeyEvent", "onListenerConnected", "onListenerDisconnected",
            "dispatchTouchEvent", "onTouchEvent"));

    /**
     * Nop-wall predicate: the extraction family's gutted body.
     * Instructions exclusively nops / zero-literal consts / returns, with at
     * least one return. Nop padding is NOT required (finding #12): the
     * family walls a getter-sized body as a bare zero-return stub
     * (`const-wide/16 0; return-wide`, even a lone `return-void`). A
     * genuine zero-shaped body is indistinguishable without donor evidence
     * and safe either way: non-constructor walls are kept verbatim, and a
     * genuine <init> always carries a super/this invoke so it never matches
     * this shape. A residual try table does NOT disqualify: this
     * family keeps the try structure while gutting handler code to nops too,
     * and the instruction scan covers handler code (a real handler trips the
     * default case); a synthesized/grafted body replaces the implementation
     * wholesale, try table included. Purely structural, no family-specific
     * constants.
     */
    static boolean isNopWall(Method m) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) {
            return false;
        }
        int nops = 0, returns = 0;
        for (Instruction insn : impl.getInstructions()) {
            switch (insn.getOpcode()) {
                case NOP:
                    nops++;
                    break;
                case RETURN_VOID:
                case RETURN:
                case RETURN_WIDE:
                case RETURN_OBJECT:
                    returns++;
                    break;
                case CONST_4:
                case CONST_16:
                case CONST:
                case CONST_HIGH16:
                    if (((NarrowLiteralInstruction) insn).getNarrowLiteral() != 0) {
                        return false;
                    }
                    break;
                case CONST_WIDE_16:
                case CONST_WIDE_32:
                case CONST_WIDE:
                case CONST_WIDE_HIGH16:
                    if (((WideLiteralInstruction) insn).getWideLiteral() != 0L) {
                        return false;
                    }
                    break;
                default:
                    return false;
            }
        }
        return returns >= 1;
    }

    /**
     * Framework-carrier guard for the nop-wall branch: a lifecycle NAME on a
     * class that does NOT inherit the framework template-method contract
     * (e.g. a POJO callback `onStart` whose superclass chain ends at
     * java/lang/Object) is not a lifecycle override — synthesizing
     * invoke-super there would reference a super method that does not exist
     * (VerifyError). Carrier = walking the in-dex superclass chain meets an
     * EXTERNAL class other than java/lang/Object (androidx/appcompat/...
     * — the contract lives up that chain). The native-stub branch keeps its
     * historical semantics (a native lifecycle name is lethal wherever it
     * sits); this guard scopes only the widened nop-wall tell.
     */
    static boolean isFrameworkCarrier(ClassDef c, Map<String, ClassDef> classIdx) {
        String sup = c.getSuperclass();
        Set<String> seen = new HashSet<>();
        while (sup != null && seen.add(sup)) {
            if (sup.equals("Ljava/lang/Object;")) {
                return false;
            }
            ClassDef sc = classIdx.get(sup);
            if (sc == null) {
                return true;  // external non-Object ancestor: framework/library
            }
            sup = sc.getSuperclass();
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--selftest".equals(args[0])) {
            selftest();
            return;
        }
        // NP4 Dex2C immunity (2026-12-30): --no-synth keeps native lifecycle
        // stubs as-is. The lifecycle synthesis assumes shell-world semantics
        // (native lifecycle = shell-extracted orphan, the .so is the defense
        // carrier, de-shelling kills it). In a no-shell repair the stubs are
        // dex2c LIVE stubs — the packed .so RegisterNatives-wires them at
        // load; de-naturing them murders the registration ("no native
        // method"). Position-independent flag; nop-wall/ctor-stub paths are
        // verifier hard rules and stay engaged.
        boolean noSynth = false;
        java.util.List<String> pos = new ArrayList<>();
        for (String a : args) {
            if ("--no-synth".equals(a)) {
                noSynth = true;
            } else {
                pos.add(a);
            }
        }
        if (pos.size() < 2) {
            System.err.println("usage: StubSafe <in.dex> <out.dex> [api] [--no-synth]");
            System.err.println("       StubSafe --selftest   (synthetic ctor-stub anchors)");
            System.exit(2);
        }
        Opcodes opcodes = pos.size() > 2
                ? Opcodes.forApi(Integer.parseInt(pos.get(2)))
                : Opcodes.getDefault();

        DexFile dex = DexFileFactory.loadDexFile(new File(pos.get(0)), opcodes);

        // index this dex: class -> (sig -> Method), to inspect a stub's
        // super-method when the super class lives in the same dump; plus a
        // type -> ClassDef map for the nop-wall branch's carrier guard
        Map<String, Map<String, Method>> index = new HashMap<>();
        Map<String, ClassDef> classIdx = new HashMap<>();
        for (ClassDef c : dex.getClasses()) {
            Map<String, Method> mmap = new HashMap<>();
            for (Method m : c.getMethods()) {
                mmap.put(m.getName() + ":" + m.getReturnType() + ":"
                        + m.getParameterTypes(), m);
            }
            index.put(c.getType(), mmap);
            classIdx.put(c.getType(), c);
        }

        // External-constructor evidence for the ctor-stub branch: every
        // invoke-site reference to an <init> whose defining class is NOT in
        // this dex proves that exact signature exists on-device (some real
        // body once linked it). Collected dex-wide, cheapest signature first.
        Map<String, List<MethodReference>> extCtorRefs = new HashMap<>();
        for (ClassDef c2 : dex.getClasses()) {
            for (Method m2 : c2.getMethods()) {
                MethodImplementation impl = m2.getImplementation();
                if (impl == null) {
                    continue;
                }
                for (Instruction insn : impl.getInstructions()) {
                    if (!(insn instanceof ReferenceInstruction)) {
                        continue;
                    }
                    Object ref;
                    try {
                        ref = ((ReferenceInstruction) insn).getReference();
                    } catch (RuntimeException e) {
                        continue;  // unresolvable ref — the per-method audit below reroutes the body
                    }
                    if (!(ref instanceof MethodReference)) {
                        continue;
                    }
                    MethodReference mr = (MethodReference) ref;
                    try {
                        if (!mr.getName().equals("<init>")
                                || classIdx.containsKey(mr.getDefiningClass())) {
                            continue;
                        }
                        extCtorRefs.computeIfAbsent(mr.getDefiningClass(),
                                k -> new ArrayList<>()).add(mr);
                    } catch (RuntimeException e) {
                        // a reference resolving outside this dex's pools —
                        // a shell-dex body riding in the dump; the audit
                        // below replaces it, do not let the scan die
                    }
                }
            }
        }

        List<ClassDef> outClasses = new ArrayList<>();
        int synthesized = 0;
        int keptNative = 0;
        int keptNopWall = 0;
        int ctorStubbed = 0;
        for (ClassDef c : dex.getClasses()) {
            List<Method> patched = new ArrayList<>();
            boolean changed = false;
            for (Method m : c.getMethods()) {
                int flags = m.getAccessFlags();
                boolean nativeStub = (flags & ACC_NATIVE) != 0
                        && m.getImplementation() == null;
                // the nop-fill family's twin lethal leftover: a legal
                // code_item whose gutted body does nothing — lethal when a
                // framework contract (super chain) rides on it
                boolean nopWall = (flags & (ACC_NATIVE | ACC_ABSTRACT)) == 0
                        && isNopWall(m);
                // shell re-materialized a body with a LYING header: the
                // instruction stream carries a fat invoke whose signature
                // width exceeds the register count. dexlib2/ART recompute
                // outs from the referenced method's parameters and reject
                // the whole dex on load ("outs_size > registers_size").
                // Byte-level filters upstream cannot see this (the 35c A
                // field can claim 1 while the reference spans 15 words);
                // only exact instruction parsing can. Such a body is not
                // repairable by widening regs (the instruction itself
                // can't verify) — it goes to the synthesis paths.
                //
                // The same walk doubles as a REFERENCE-RESOLUTION AUDIT: a
                // body whose instruction references resolve OUTSIDE this
                // dex's pools (IndexOutOfBounds) is a foreign body — the
                // shell's own dex riding in the dump (a frozen harvest
                // catches shell classes mid-materialization; their insns
                // index the SHELL's pools). Unserializable + unverifiable
                // on this dex — route to the synthesis paths too.
                int blownNeed = 0;
                boolean refBroken = false;
                MethodImplementation impl = m.getImplementation();
                if (impl != null) {
                    for (Instruction insn : impl.getInstructions()) {
                        try {
                            int w = invokeWidth(insn);  // resolves method refs
                            if (insn instanceof ReferenceInstruction) {
                                org.jf.dexlib2.iface.reference.Reference r =
                                        ((ReferenceInstruction) insn).getReference();
                                if (r instanceof org.jf.dexlib2.iface.reference.FieldReference) {
                                    org.jf.dexlib2.iface.reference.FieldReference fr =
                                            (org.jf.dexlib2.iface.reference.FieldReference) r;
                                    fr.getName();
                                    fr.getType();
                                } else if (r instanceof org.jf.dexlib2.iface.reference.StringReference) {
                                    ((org.jf.dexlib2.iface.reference.StringReference) r).getString();
                                } else if (r instanceof org.jf.dexlib2.iface.reference.TypeReference) {
                                    ((org.jf.dexlib2.iface.reference.TypeReference) r).getType();
                                }
                            }
                            // 2026-12-29 Chrysalis-range verdict: comparing
                            // the SIGNATURE width against registerCount is a
                            // words-vs-registers confusion for 35c — argument
                            // slots are word-counted and may REUSE a register
                            // ({p0,v0,p1,p2,v0} = 5 words in a 4-reg window;
                            // the ScreenshotDetector original build carries 71
                            // such legal R8 shapes; StubSafe used to replace
                            // their TRUE bodies with synthesized junk — the
                            // E1 audit caught f1/lv0/ws0 ctors and 41 <clinit>
                            // mangled this way). The domain check that matches
                            // ART: 35c — every encoded register index must sit
                            // inside the window; 3rc — start + width must fit
                            // (a contiguous range genuinely needs the space).
                            if (insn instanceof Instruction3rc) {
                                Instruction3rc r3 = (Instruction3rc) insn;
                                int end = r3.getStartRegister()
                                        + r3.getRegisterCount();
                                if (end > impl.getRegisterCount()) {
                                    blownNeed = Math.max(blownNeed, end);
                                }
                            } else if (insn instanceof Instruction35c) {
                                Instruction35c r35 = (Instruction35c) insn;
                                int window = impl.getRegisterCount();
                                int cnt = r35.getRegisterCount();
                                if (cnt >= 1 && r35.getRegisterC() >= window
                                        || cnt >= 2 && r35.getRegisterD() >= window
                                        || cnt >= 3 && r35.getRegisterE() >= window
                                        || cnt >= 4 && r35.getRegisterF() >= window
                                        || cnt >= 5 && r35.getRegisterG() >= window) {
                                    blownNeed = window + 1;
                                }
                            } else if (w > blownNeed) {
                                blownNeed = w;
                            }
                        } catch (RuntimeException e) {
                            refBroken = true;  // foreign pool reference
                            break;
                        }
                    }
                }
                boolean domainBlown = impl != null
                        && (refBroken || blownNeed > impl.getRegisterCount());
                if (domainBlown) {
                    System.out.println("stubsafe: domain-blown "
                            + c.getType() + "." + m.getName()
                            + (refBroken
                               ? " (instruction references resolve outside this dex's pools — foreign/shell-dex body; synthesizing)"
                               : " (instruction invoke width " + blownNeed
                                 + " > registerCount " + impl.getRegisterCount()
                                 + " — shell-authored lying header; synthesizing)"));
                    nopWall = true;  // route to the synthesis machinery
                }
                if (!nativeStub && !nopWall) {
                    patched.add(m);
                    continue;
                }
                boolean isLifecycle = LIFECYCLE.contains(m.getName())
                        && (flags & ACC_STATIC) == 0
                        && (flags & ACC_ABSTRACT) == 0
                        // a lifecycle NAME without the framework contract
                        // (POJO callback) is not the shell's tell — guard
                        // the widened nop-wall predicate against it
                        && (!nopWall || isFrameworkCarrier(c, classIdx));
                if (!isLifecycle) {
                    if (nativeStub) {
                        // no framework contract -> probably a legal JNI
                        // declaration backed by a .so still shipped in the
                        // APK: keep it as-is
                        keptNative++;
                        System.out.println("stubsafe: keep-native " + c.getType()
                                + "." + m.getName() + " (no lifecycle contract)");
                    } else if (m.getName().equals("<init>")) {
                        // finding #10: a nop-wall CONSTRUCTOR never verifies
                        // ("Constructor returning without calling superclass
                        // constructor") — a load-time VerifyError landmine
                        // shell-free, cascading to every subclass at dexopt.
                        // Synthesize the minimal legal body (this/super call
                        // + return-void).
                        MethodImplementation body = synthesizeCtorStub(
                                c, m, index, classIdx, extCtorRefs, opcodes);
                        if (body != null) {
                            System.out.println("stubsafe: ctor-stub "
                                    + c.getType() + "-><init>"
                                    + m.getParameterTypes()
                                    + " (nop-wall constructor never verifies)");
                            patched.add(new ImmutableMethod(
                                    m.getDefiningClass(), m.getName(),
                                    m.getParameters(), m.getReturnType(),
                                    m.getAccessFlags(), m.getAnnotations(),
                                    m.getHiddenApiRestrictions(), body));
                            ctorStubbed++;
                            changed = true;
                            continue;
                        }
                        keptNopWall++;
                        System.out.println("stubsafe: ctor-stub-unresolved "
                                + c.getType() + "-><init>" + m.getParameterTypes()
                                + " (no invocable this/super signature fits the"
                                + " register plan — kept; the class stays"
                                + " verifier-invalid until a source carries"
                                + " the body)");
                    } else if (blownNeed > 0 || refBroken) {
                        // domain-blown non-ctor, non-lifecycle: the original
                        // body can NEVER verify (its own invoke is wider than
                        // its register plan, or its references resolve outside
                        // this dex's pools — a foreign/shell-dex body riding
                        // in the dump; 2026-12-26 v18 判例:refBroken 时
                        // blownNeed 恒 0(audit 在解析引用时已 break)——漏此
                        // 分支会把 Az;->hasPrevious 的壳残留体原样保留进
                        // patched,ImmutableClassDef 转换读 33974 越界引用
                        // 时整链 STUBSAFE_BlewUP) — synthesize a neutral
                        // default-return body instead of keeping the lying one
                        MethodImplementation body = synthesizeDefaultReturn(m);
                        patched.add(new ImmutableMethod(
                                m.getDefiningClass(), m.getName(),
                                m.getParameters(), m.getReturnType(),
                                m.getAccessFlags(), m.getAnnotations(),
                                m.getHiddenApiRestrictions(), body));
                        synthesized++;
                        changed = true;
                        continue;
                    } else {
                        // non-lifecycle, non-constructor nop wall: verifies as
                        // a no-op — the shell-free run is unaffected; only
                        // Restore with a body-carrying source truly refills it
                        keptNopWall++;
                        System.out.println("stubsafe: keep-nopwall " + c.getType()
                                + "." + m.getName()
                                + " (no lifecycle contract; no-op body verifies)");
                    }
                    patched.add(m);
                    continue;
                }
                MethodImplementation body;
                if (noSynth && nativeStub) {
                    // immunity verdict: a live dex2c carrier, not a shell
                    // orphan — the .so's RegisterNatives expects this exact
                    // native declaration; keep it untouched
                    keptNative++;
                    System.out.println("stubsafe: keep-native " + c.getType()
                            + "." + m.getName()
                            + " (immune: live dex2c carrier)");
                    patched.add(m);
                    continue;
                }
                body = synthesizeSuperCall(c, m, index);
                String tell = nopWall ? " (nop-wall body)" : "";
                if (body == null) {
                    // super-method is itself abstract/stubbed in-dex: delegate
                    // would not verify; keep the declaration but NOT as a
                    // lethal native stub — synthesize a default-return body
                    body = synthesizeDefaultReturn(m);
                    System.out.println("stubsafe: default-return " + c.getType()
                            + "." + m.getName() + " (super not invocable)" + tell);
                } else {
                    System.out.println("stubsafe: super-delegate " + c.getType()
                            + "." + m.getName()
                            + " (framework lifecycle contract)" + tell);
                }
                patched.add(new ImmutableMethod(
                        m.getDefiningClass(),
                        m.getName(),
                        m.getParameters(),
                        m.getReturnType(),
                        m.getAccessFlags() & ~ACC_NATIVE,
                        m.getAnnotations(),
                        m.getHiddenApiRestrictions(),
                        body));
                synthesized++;
                changed = true;
            }
            if (changed) {
                List<org.jf.dexlib2.iface.Field> allFields = new ArrayList<>();
                for (org.jf.dexlib2.iface.Field f : c.getFields()) {
                    allFields.add(f);
                }
                outClasses.add(new ImmutableClassDef(
                        c.getType(), c.getAccessFlags(), c.getSuperclass(),
                        c.getInterfaces(), c.getSourceFile(), c.getAnnotations(),
                        allFields, patched));
            } else {
                outClasses.add(c);
            }
        }

        DexPool pool = new DexPool(opcodes);
        for (ClassDef c : outClasses) {
            pool.internClass(c);
        }
        pool.writeTo(new org.jf.dexlib2.writer.io.FileDataStore(new File(pos.get(1))));
        System.out.println("stubsafe: " + synthesized + " method(s) synthesized, "
                + ctorStubbed + " ctor-stub(s), "
                + keptNative + " native kept, " + keptNopWall
                + " nop-wall kept -> " + pos.get(1));
    }

    /**
     * invoke-super {v0..} + return(-void): the contract-equivalent minimal
     * body for a lifecycle override. Returns null when the super method is
     * known (in-dex) to be abstract or itself a stub — a delegate there would
     * fail verification.
     */
    static MethodImplementation synthesizeSuperCall(ClassDef c, Method m,
            Map<String, Map<String, Method>> index) {
        String sig = m.getName() + ":" + m.getReturnType() + ":"
                + m.getParameterTypes();
        String superType = c.getSuperclass();
        if (superType != null) {
            Map<String, Method> superMethods = index.get(superType);
            if (superMethods != null) {  // super lives in this dex: inspect it
                Method sm = superMethods.get(sig);
                if (sm == null) {
                    // not overridden below us; the call resolves further up the
                    // chain — in-dex super has no such method at all, so the
                    // real target is above (or absent). Absent is impossible
                    // for framework lifecycle names in practice; delegate.
                } else {
                    int sf = sm.getAccessFlags();
                    if ((sf & ACC_ABSTRACT) != 0 || sm.getImplementation() == null) {
                        return null;  // abstract or stubbed super: not invocable
                    }
                }
            }
            // super not in this dex: external framework/library class — the
            // lifecycle contract guarantees a concrete method up the chain
        } else {
            return null;  // java/lang/Object-level: has no lifecycle methods
        }

        // register plan: v0 = this, params from v1 (wide types take 2 regs)
        List<MethodParameter> params = new ArrayList<>(m.getParameters());
        List<Integer> invokeRegs = new ArrayList<>();  // first reg per arg slot
        int words = 1;  // this
        int next = 1;
        invokeRegs.add(0);
        for (MethodParameter p : params) {
            invokeRegs.add(next);
            int w = isWide(p.getType()) ? 2 : 1;
            words += w;
            next += w;
        }

        MethodReference ref = new ImmutableMethodReference(
                superType, m.getName(),
                new ArrayList<>(m.getParameterTypes()), m.getReturnType());

        List<ImmutableInstruction> insns = new ArrayList<>();
        if (invokeRegs.size() <= 5) {  // 35c
            int[] rg = new int[5];
            for (int i = 0; i < invokeRegs.size(); i++) {
                rg[i] = invokeRegs.get(i);
            }
            insns.add(new ImmutableInstruction35c(
                    Opcode.INVOKE_SUPER, words,
                    rg[0], rg[1], rg[2], rg[3], rg[4], ref));
        } else {  // 3rc
            insns.add(new ImmutableInstruction3rc(
                    Opcode.INVOKE_SUPER_RANGE, 0, words, ref));
        }
        String ret = m.getReturnType();
        if (ret.equals("V")) {
            insns.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        } else if (isWide(ret)) {
            // move-result must immediately follow the invoke
            insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
        } else if (isPrimitive(ret)) {
            insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        } else {
            insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0));
        }
        return new ImmutableMethodImplementation(words, insns, null, null);
    }

    /** const v0, 0 + return(-void/-wide): a neutral body that just returns.
     * registerCount must cover the method's own ins (this + params) — the
     * written ins_size comes from the signature and ART verifies ins ≤ regs
     * (a regs<ins synthetic body once shipped 102 domain violations). */
    static MethodImplementation synthesizeDefaultReturn(Method m) {
        List<ImmutableInstruction> insns = new ArrayList<>();
        String ret = m.getReturnType();
        int paramWords = paramWordsTypes(m.getParameterTypes());
        int ins = (m.getAccessFlags() & ACC_STATIC) != 0
                ? paramWords : paramWords + 1;  // this slot
        if (ret.equals("V")) {
            insns.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
            return new ImmutableMethodImplementation(Math.max(ins, 1), insns, null, null);
        }
        if (isWide(ret)) {
            insns.add(new ImmutableInstruction21s(Opcode.CONST_WIDE_16, 0, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            return new ImmutableMethodImplementation(Math.max(ins, 2), insns, null, null);
        }
        insns.add(new ImmutableInstruction11n(Opcode.CONST_4, 0, 0));
        if (isPrimitive(ret)) {
            insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        } else {
            insns.add(new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0));
        }
        return new ImmutableMethodImplementation(Math.max(ins, 1), insns, null, null);
    }

    /**
     * The minimal legal body for a nop-wall constructor (finding #10):
     * one invoke-direct to a this/super constructor, then return-void.
     *
     * Candidate targets, in order:
     *   A. a SIBLING constructor of the same class that has a real body —
     *      the this-call reuses the whole original init sequence for free;
     *   B. the direct superclass chain: the cheapest accessible ctor
     *      declared by the nearest in-dex ancestor that declares any. The
     *      invoke-direct REF always names the DIRECT superclass (verifier
     *      rule); when the declaring class is further up, resolution walks
     *      there on its own. The chain can only exit the dex at an external
     *      class — Object terminates it with the universal ()V, any other
     *      external class needs on-device signature evidence (a dex-wide
     *      invoke-site reference to that class's <init>);
     *   C. platform-jar oracle: the DEVICE'S OWN framework jar
     *      (EXUVIA_PLATFORM_JAR — e.g. /system/framework/framework.jar
     *      pulled off the target) carries the runtime truth: the external
     *      class's public ctor set. A public ctor whose every param is
     *      exactly provided by the wall's own params synthesizes a
     *      PASS-THROUGH stub (the wall's live argument registers flow into
     *      the super call — real Context, real hosts; no dummies).
     *      Platform API semantics, zero shell knowledge; absent jar/class
     *      → silent fallthrough to D;
     *   D. last resort: assume a no-arg super ctor. Always right for the
     *      system-instantiated component classes (Activity/Service/
     *      Provider/Receiver/Application/Fragment all have a public no-arg
     *      ctor) and for Object; possibly wrong elsewhere — logged loudly
     *      (ctor-stub-assumed-noarg), and a body-carrying source remains
     *      the real cure. A wrong guess is never worse than the wall it
     *      replaces (both fail verification; the guess at least has a
     *      chance).
     *
     * Register plan: the stub keeps the wall's signature, so its own
     * params occupy the last insWords registers and p0 (this) sits at
     * index <locals>. With k = target param words: when 1+k <= 5 use
     * 35c with k fresh locals holding the dummies (all referenced
     * registers <= 4, inside the 4-bit fields); otherwise, when the stub's
     * own (unused, never-read) params provide k contiguous words after
     * p0, use 3rc over p0..p0+k and const the dummies into p1... Returns
     * null when no candidate fits either plan.
     *
     * HONEST BOUNDARY (Battle-5 finding, 2026-12-27): a SuspendLambda-style
     * super ctor — signature (I, some-continuation-type)V — receives a
     * ZERO arity dummy under plan B/C. The body is verify-legal but the
     * runtime arity gate then rejects it (the w21 precedent: a wall passing
     * arity 0 into the real arity-2 SuspendLambda produced a ClassCastException
     * at the first invoke). In an obfuscated shell the continuation type is
     * itself renamed, so deriving the true arity is not generally decidable
     * here; the practical impact is minimal because any REACHABLE path has
     * a body-carrying source (the lazy-decrypt shell backfills executed
     * ctors before first use — Battle-5's tiered dumps carried every
     * SuspendLambda ctor as true body), and cold paths stay cold. The
     * contract body remains a survival guarantee, never a semantics one.
     */
    static MethodImplementation synthesizeCtorStub(ClassDef c, Method m,
            Map<String, Map<String, Method>> index,
            Map<String, ClassDef> classIdx,
            Map<String, List<MethodReference>> extCtorRefs,
            Opcodes opcodes) {
        String self = c.getType();
        String sup = c.getSuperclass();
        if (sup == null) {
            return null;  // Object itself declares no super — no wall there
        }
        List<Object[]> cands = new ArrayList<>();  // {refClass, params, assumed}
        // A: real sibling constructor -> this-call (cheapest first)
        Map<String, Method> selfMethods = index.get(self);
        if (selfMethods != null) {
            String mySig = "<init>:" + m.getReturnType() + ":"
                    + m.getParameterTypes();
            List<Method> sibs = new ArrayList<>();
            for (Map.Entry<String, Method> e : selfMethods.entrySet()) {
                Method s = e.getValue();
                if (!s.getName().equals("<init>") || e.getKey().equals(mySig)) {
                    continue;
                }
                int sf = s.getAccessFlags();
                if ((sf & (ACC_ABSTRACT | ACC_NATIVE)) != 0
                        || s.getImplementation() == null || isNopWall(s)) {
                    continue;
                }
                sibs.add(s);
            }
            sibs.sort(Comparator.comparingInt(
                    s -> paramWordsTypes(s.getParameterTypes())));
            for (Method s : sibs) {
                List<String> tp = new ArrayList<>();
                for (CharSequence p : s.getParameterTypes()) {
                    tp.add(p.toString());
                }
                cands.add(new Object[]{self, tp, Boolean.FALSE, Boolean.FALSE});
            }
        }
        // B: the direct-superclass chain. Collect the cheapest accessible
        // ctor PER LEVEL, nearest first — a nearer level preserves more of
        // the original init chain, but when nothing there fits the register
        // plan the walk must continue (a level whose ctors are all too wide
        // does not end the search: Object terminates every chain with ()V).
        String cur = sup;
        Set<String> seen = new HashSet<>();
        while (cur != null && seen.add(cur)) {
            ClassDef sc = classIdx.get(cur);
            if (sc == null) {
                // chain exits the dex here (external class)
                if (cur.equals("Ljava/lang/Object;")) {
                    cands.add(new Object[]{sup, new ArrayList<String>(),
                            Boolean.FALSE, Boolean.FALSE});  // Object.<init>()V: universal
                } else {
                    List<MethodReference> refs = extCtorRefs.get(cur);
                    if (refs != null && !refs.isEmpty()) {
                        refs.sort(Comparator.comparingInt(
                                r -> paramWordsTypes(r.getParameterTypes())));
                        List<String> tp = new ArrayList<>();
                        for (CharSequence p : refs.get(0).getParameterTypes()) {
                            tp.add(p.toString());
                        }
                        cands.add(new Object[]{sup, tp, Boolean.FALSE,
                                Boolean.FALSE});
                    }
                    // C: platform-jar oracle — the DEVICE'S OWN framework
                    // jar (EXUVIA_PLATFORM_JAR) carries the runtime truth for
                    // this exact device/API: the external class's public ctor
                    // set. Each public ctor whose params are all exactly
                    // matched by the wall's own params becomes a PASS-THROUGH
                    // stub candidate (the wall's real argument registers flow
                    // into the super call — no dummies). Platform API
                    // semantics, zero shell knowledge; absent jar/super →
                    // silent fallthrough to D.
                    List<List<String>> oracle =
                            platformPublicCtors(cur, opcodes);
                    oracle.sort(Comparator.comparingInt(
                            ps -> paramWordsTypes(ps)));
                    for (List<String> ps : oracle) {
                        cands.add(new Object[]{sup, new ArrayList<>(ps),
                                Boolean.FALSE, Boolean.TRUE});
                    }
                }
                break;
            }
            List<Method> usable = new ArrayList<>();
            Map<String, Method> sm = index.get(cur);
            if (sm != null) {
                for (Map.Entry<String, Method> e : sm.entrySet()) {
                    Method s = e.getValue();
                    if (!s.getName().equals("<init>")) {
                        continue;
                    }
                    int sf = s.getAccessFlags();
                    if ((sf & (ACC_PRIVATE | ACC_ABSTRACT)) != 0) {
                        continue;
                    }
                    if ((sf & (ACC_PUBLIC | ACC_PROTECTED)) == 0
                            && !packageOf(cur).equals(packageOf(self))) {
                        continue;  // package-private across packages
                    }
                    usable.add(s);
                }
            }
            if (!usable.isEmpty()) {
                usable.sort(Comparator.comparingInt(
                        s -> paramWordsTypes(s.getParameterTypes())));
                List<String> tp = new ArrayList<>();
                for (CharSequence p : usable.get(0).getParameterTypes()) {
                    tp.add(p.toString());
                }
                cands.add(new Object[]{sup, tp, Boolean.FALSE, Boolean.FALSE});
            }
            cur = sc.getSuperclass();
        }
        if (cands.isEmpty()) {
            // D: last resort — assume a no-arg super ctor (see javadoc)
            cands.add(new Object[]{sup, new ArrayList<String>(), Boolean.TRUE,
                    Boolean.FALSE});
        }
        int insWords = 1 + paramWordsTypes(m.getParameterTypes());
        // wall's own param (type, regStart, wide) map for pass-through matching:
        // with registerCount == insWords, p0 (this) sits at v0 and the wall's
        // params follow at v1.. — the stub keeps its signature, so the LIVE
        // values callers pass flow straight into the super call.
        List<Object[]> wallParams = new ArrayList<>();  // {type, regStart, wide}
        {
            int r = 1;
            for (CharSequence p : m.getParameterTypes()) {
                String t = p.toString();
                boolean w = isWide(t);
                wallParams.add(new Object[]{t, Integer.valueOf(r),
                        Boolean.valueOf(w)});
                r += w ? 2 : 1;
            }
        }
        for (Object[] cand : cands) {
            String refClass = (String) cand[0];
            @SuppressWarnings("unchecked")
            List<String> tps = (List<String>) cand[1];
            boolean assumed = (Boolean) cand[2];
            boolean passThrough = (Boolean) cand[3];
            int k = paramWordsTypes(tps);
            MethodReference ref = new ImmutableMethodReference(
                    refClass, "<init>", tps, "V");
            List<ImmutableInstruction> ins = new ArrayList<>();
            if (passThrough) {
                // full-match: every super param must be exactly provided by
                // an unconsumed wall param of the same type — then the wall's
                // real registers carry the super call (no dummies, live
                // caller values flow through)
                List<Object[]> pool = new ArrayList<>(wallParams);
                List<Integer> slots = new ArrayList<>();
                slots.add(Integer.valueOf(0));  // p0 = this at v0
                boolean ok = true;
                for (String t : tps) {
                    Object[] hit = null;
                    for (Object[] wp : pool) {
                        if (wp[0].equals(t)) { hit = wp; break; }
                    }
                    if (hit == null) { ok = false; break; }
                    pool.remove(hit);
                    slots.add((Integer) hit[1]);
                    if ((Boolean) hit[2]) {
                        slots.add((Integer) hit[1] + 1);
                    }
                }
                if (ok && slots.size() <= 5) {
                    int[] rg = {0, 0, 0, 0, 0};
                    for (int i = 0; i < slots.size(); i++) {
                        rg[i] = slots.get(i);
                    }
                    // 35c argument order = G, F, E, D, C
                    ins.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT,
                            slots.size(), rg[0], rg[1], rg[2], rg[3], rg[4], ref));
                    ins.addAll(fieldInitIns(c, wallParams, 0, 0, self));  // P5-3: pass-through 布局参数完好(this=v0)
                    ins.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
                    System.out.println("stubsafe: ctor-stub-platform " + self
                            + "-><init>" + m.getParameterTypes() + " (super "
                            + refClass + " public ctor " + tps
                            + "; wall params passed through — device framework jar evidence)");
                    return new ImmutableMethodImplementation(insWords, ins,
                            null, null);
                }
                if (ok) {  // >5 slots: 3rc only if the mapped regs are contiguous
                    int first = slots.get(1);
                    boolean contig = true;
                    for (int i = 1; i < slots.size(); i++) {
                        if (slots.get(i) != first + i - 1) {
                            contig = false;
                            break;
                        }
                    }
                    if (contig) {
                        ins.add(new ImmutableInstruction3rc(
                                Opcode.INVOKE_DIRECT_RANGE, 0, slots.size(), ref));
                        ins.addAll(fieldInitIns(c, wallParams, 0, 0, self));  // P5-3: 参数寄存器完好(this=v0)
                        ins.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
                        System.out.println("stubsafe: ctor-stub-platform " + self
                                + "-><init>" + m.getParameterTypes() + " (super "
                                + refClass + " public ctor " + tps
                                + "; range pass-through — device framework jar evidence)");
                        return new ImmutableMethodImplementation(insWords, ins,
                                null, null);
                    }
                    System.out.println("stubsafe: ctor-stub-platform-skip "
                            + self + "-><init>" + m.getParameterTypes()
                            + " (super ctor " + tps + " matched but regs"
                            + " non-contiguous for 3rc)");
                    continue;
                }
                continue;  // not a full match — next candidate
            }
            if (1 + k <= 5) {  // 35c: dummies in fresh locals v0..v(k-1)
                int v = 0;
                for (String t : tps) {
                    if (isWide(t)) {
                        ins.add(new ImmutableInstruction21s(
                                Opcode.CONST_WIDE_16, v, 0));
                        v += 2;
                    } else {
                        ins.add(new ImmutableInstruction11n(
                                Opcode.CONST_4, v, 0));
                        v += 1;
                    }
                }
                ins.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT,
                        1 + k, k,                       // p0 at index <locals>=k
                        0, k > 1 ? 1 : 0,
                        k > 2 ? 2 : 0, k > 3 ? 3 : 0, ref));
                // P5-3: k≤1 布局下参数寄存器完好(dummies 只覆写 [0,k) 段,
                // 参数在尾部 [k+1,k+insWords) 不受扰——k=0 无覆写,k=1 仅覆写
                // 本地 v0),this@v_k,参数 regShift=+k
                if (k <= 1) {
                    ins.addAll(fieldInitIns(c, wallParams, k, k, self));
                }
                ins.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
                if (assumed) {
                    System.out.println("stubsafe: ctor-stub-assumed-noarg "
                            + self + "-><init>" + m.getParameterTypes()
                            + " (super " + refClass
                            + ": no on-device signature evidence)");
                }
                return new ImmutableMethodImplementation(k + insWords, ins,
                        null, null);
            }
            if (insWords - 1 >= k) {
                // 3rc: dummies overwrite the stub's own unused params p1..
                int v = 1;
                for (String t : tps) {
                    if (isWide(t)) {
                        ins.add(new ImmutableInstruction21s(
                                Opcode.CONST_WIDE_16, v, 0));
                        v += 2;
                    } else {
                        // 2026-12-26 v18 判例:super ctor 参数 ≥16 words 时
                        // 哑元寄存器越过 v15,而 const/4(11n) 寄存器字段是
                        // 4-bit nibble(v0-v15)——超域即 IllegalArgumentException。
                        // const/16(21s) 寄存器 u8(v0-v255) 同字面量 0 语义等价。
                        if (v > 15) {
                            ins.add(new ImmutableInstruction21s(
                                    Opcode.CONST_16, v, 0));
                        } else {
                            ins.add(new ImmutableInstruction11n(
                                    Opcode.CONST_4, v, 0));
                        }
                        v += 1;
                    }
                }
                ins.add(new ImmutableInstruction3rc(Opcode.INVOKE_DIRECT_RANGE,
                        0, 1 + k, ref));
                ins.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
                if (assumed) {
                    System.out.println("stubsafe: ctor-stub-assumed-noarg "
                            + self + "-><init>" + m.getParameterTypes()
                            + " (super " + refClass
                            + ": no on-device signature evidence)");
                }
                return new ImmutableMethodImplementation(insWords, ins,
                        null, null);
            }
        }
        return null;
    }

    /** P5-3: ctor 参数→字段类型匹配 iput 初始化（2026-12-26 判型裁决的
     * 毕业路径：v13 实证合成 ctor 丢弃 Lcr; 参数 → 字段 e:Lcr; 从未初始化，
     * 而同类真体方法 iget-object e 后立刻调用——字段 null = 确定性 NPE）。
     * 纯 dex 类型系统推断，壳无关零特判：每个 ctor 参数，在本类非静态字段
     * 表里找**类型精确匹配**的字段，命中即合成 iput（同类型多字段全赋——
     * 无原始赋值关系证据时最大似然保留参数信息；日志逐条如实）。
     * 指令序恒 super-call 之后（verifier uninit-this 约束：super 前禁止
     * this 的字段访问）。寄存器零新增（源=参数寄存器、目标=this 寄存器）。
     * DEX 参数寄存器在窗口尾部：regShift 是布局差（pass-through 0；
     * dummy 布局 registerCount=k+insWords 时参数实际在原 regStart+k——
     * 哑元占 [0,k) 尾部参数整体上移 k）。仅参数寄存器完好时调用：
     * pass-through 两分支 + dummy k≤1（k≥2 哑元覆写参数不可用，调用方不调）。 */
    static List<ImmutableInstruction> fieldInitIns(ClassDef c,
            List<Object[]> wallParams, int thisReg, int regShift,
            String selfType) {
        List<Field> fields = new ArrayList<>();
        for (Field f : c.getFields()) {
            if ((f.getAccessFlags() & 0x8) == 0) {  // skip ACC_STATIC
                fields.add(f);
            }
        }
        List<ImmutableInstruction> out = new ArrayList<>();
        if (fields.isEmpty()) {
            return out;
        }
        for (Object[] wp : wallParams) {
            String t = (String) wp[0];
            int reg = (Integer) wp[1] + regShift;
            // 22c 是双 nibble 寄存器格式(v0-v15):宽 ctor(参数 ≥16 words)的
            // 高位参数寄存器越界——跳过该参数的初始化并响亮记录(退回无字段
            // 初始化行为,不炸链;罕见形态,诚实降级)
            if (reg > 15 || thisReg > 15) {
                System.out.println("stubsafe: ctor-stub-fieldinit-skip "
                        + selfType + " param " + t + "@v" + reg
                        + " (22c nibble ceiling v15 — register out of range)");
                continue;
            }
            for (Field f : fields) {
                if (!f.getType().equals(t)) {
                    continue;
                }
                out.add(new ImmutableInstruction22c(iputOp(t), reg, thisReg,
                        new ImmutableFieldReference(selfType, f.getName(), t)));
                System.out.println("stubsafe: ctor-stub-fieldinit " + selfType
                        + " param " + t + "@v" + reg + " -> field "
                        + f.getName() + ":" + t);
            }
        }
        return out;
    }

    static org.jf.dexlib2.Opcode iputOp(String type) {
        if (type.equals("J") || type.equals("D")) {
            return Opcode.IPUT_WIDE;
        }
        if (type.equals("Z")) {
            return Opcode.IPUT_BOOLEAN;
        }
        if (type.equals("B")) {
            return Opcode.IPUT_BYTE;
        }
        if (type.equals("C")) {
            return Opcode.IPUT_CHAR;
        }
        if (type.equals("S")) {
            return Opcode.IPUT_SHORT;
        }
        if (type.equals("I") || type.equals("F")) {
            return Opcode.IPUT;
        }
        return Opcode.IPUT_OBJECT;  // L…; / [… reference
    }

    /** Signature width (params + this-slot) of an invoke instruction's
     * referenced method — the number dexlib2/ART count into outs_size when
     * writing/verifying. invoke-static carries no this; we add 1 for every
     * reference (conservative: a legal body's regs already cover it).
     * Non-invoke instructions contribute 0. */
    static int invokeWidth(Instruction insn) {
        if (!(insn instanceof ReferenceInstruction)) {
            return 0;
        }
        org.jf.dexlib2.iface.reference.Reference r =
                ((ReferenceInstruction) insn).getReference();
        if (!(r instanceof MethodReference)) {
            return 0;
        }
        // 2026-12-26 v59 判例:invoke-static 无 this,旧代码无条件 +1(this 位)
        // 把 Lsz0;.c(width 1)/Ldm0;.getValue(width 2) 等 true-body 误判成
        // domain-blown(width 2/3)而合成废体——快照链 getValue 返回 null,
        // Compose 全局状态机雪崩。static 调用只数参数 words,不加 this。
        org.jf.dexlib2.Opcode op = insn.getOpcode();
        boolean isStatic = op == org.jf.dexlib2.Opcode.INVOKE_STATIC
                || op == org.jf.dexlib2.Opcode.INVOKE_STATIC_RANGE;
        return paramWordsTypes(((MethodReference) r).getParameterTypes())
                + (isStatic ? 0 : 1);
    }

    // ---------- platform-jar oracle (C candidates) ----------
    // The device's own framework jar (EXUVIA_PLATFORM_JAR, e.g. pulled from
    // /system/framework/framework.jar) is the runtime ctor-signature truth
    // for THIS device/API. Shell-agnostic platform semantics — the same
    // oracle works for every app and every packer on the same device.
    static volatile Map<String, ClassDef> PLATFORM_IDX = null;

    static synchronized void loadPlatform(Opcodes opcodes) {
        if (PLATFORM_IDX != null) {
            return;
        }
        Map<String, ClassDef> idx = new HashMap<>();
        String path = System.getenv("EXUVIA_PLATFORM_JAR");
        if (path != null) {
            try {
                java.util.zip.ZipFile zf = new java.util.zip.ZipFile(path);
                try {
                    java.util.Enumeration<? extends java.util.zip.ZipEntry> en =
                            zf.entries();
                    while (en.hasMoreElements()) {
                        java.util.zip.ZipEntry ze = en.nextElement();
                        String n = ze.getName();
                        if (!n.endsWith(".dex")
                                || !(n.equals("classes.dex")
                                     || n.matches("classes\\d*\\.dex"))) {
                            continue;
                        }
                        java.io.ByteArrayOutputStream bos =
                                new java.io.ByteArrayOutputStream();
                        java.io.InputStream is = zf.getInputStream(ze);
                        try {
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = is.read(buf)) > 0) {
                                bos.write(buf, 0, r);
                            }
                        } finally {
                            is.close();
                        }
                        org.jf.dexlib2.dexbacked.DexBackedDexFile dx =
                                new org.jf.dexlib2.dexbacked.DexBackedDexFile(
                                        opcodes, bos.toByteArray());
                        for (ClassDef c : dx.getClasses()) {
                            idx.putIfAbsent(c.getType(), c);
                        }
                    }
                } finally {
                    zf.close();
                }
                System.out.println("stubsafe: platform jar loaded (" + path
                        + ", " + idx.size() + " classes)");
            } catch (Exception e) {
                System.out.println("stubsafe: platform jar unreadable (" + path
                        + "): " + e + " — oracle disabled, falling back");
            }
        }
        PLATFORM_IDX = idx;
    }

    /** Public ctor param lists of an external class per the device framework
     * jar; empty when no jar / class absent. */
    static List<List<String>> platformPublicCtors(String classDesc,
            Opcodes opcodes) {
        loadPlatform(opcodes);
        ClassDef c = PLATFORM_IDX.get(classDesc);
        if (c == null) {
            return new ArrayList<>();
        }
        List<List<String>> out = new ArrayList<>();
        for (Method mm : c.getDirectMethods()) {
            if (!mm.getName().equals("<init>")
                    || (mm.getAccessFlags() & 0x1) == 0) {
                continue;
            }
            List<String> ps = new ArrayList<>();
            for (CharSequence p : mm.getParameterTypes()) {
                ps.add(p.toString());
            }
            out.add(ps);
        }
        return out;
    }

    static int paramWordsTypes(List<? extends CharSequence> types) {
        int w = 0;
        for (CharSequence t : types) {
            w += isWide(t.toString()) ? 2 : 1;
        }
        return w;
    }

    static String packageOf(String type) {
        int i = type.lastIndexOf('/');
        return i < 0 ? "" : type.substring(1, i);
    }

    static boolean isPrimitive(String type) {
        return type.length() == 1;  // V Z B C S I J F D — single-letter types
    }

    static boolean isWide(String type) {
        return type.equals("J") || type.equals("D");
    }

    /* ---------------- synthetic anchors (StubSafe --selftest) --------------
     * No fixture files: every class below is built in memory, the pass goes
     * through the real CLI on temp files. Anchors for the ctor-stub branch
     * (finding #10) plus the historical keep/regression behavior. */

    static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("StubSafe --selftest FAILED: " + msg);
        }
    }

    static final int ACC_CTOR_PUBLIC = 0x10001;

    static ImmutableMethod mkCtorWall(String cls, List<MethodParameter> params,
                                      int registers) {
        List<Instruction> body = new ArrayList<>();
        body.add(new ImmutableInstruction10x(Opcode.NOP));
        body.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls, "<init>", params, "V", ACC_CTOR_PUBLIC,
                new HashSet<>(), new HashSet<>(),
                new ImmutableMethodImplementation(registers, body,
                        new ArrayList<>(), new ArrayList<>()));
    }

    static ImmutableMethod mkRealCtor(String cls) {
        List<Instruction> body = new ArrayList<>();
        body.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1,
                0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>",
                        new ArrayList<>(), "V")));
        body.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls, "<init>", new ArrayList<>(), "V",
                ACC_CTOR_PUBLIC, new HashSet<>(), new HashSet<>(),
                new ImmutableMethodImplementation(1, body,
                        new ArrayList<>(), new ArrayList<>()));
    }

    static ImmutableMethod mkVoidWall(String cls, String name) {
        List<Instruction> body = new ArrayList<>();
        body.add(new ImmutableInstruction10x(Opcode.NOP));
        body.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls, name, new ArrayList<>(), "V", 0x1,
                new HashSet<>(), new HashSet<>(),
                new ImmutableMethodImplementation(1, body,
                        new ArrayList<>(), new ArrayList<>()));
    }

    static ImmutableMethod mkRealVoid(String cls, String name) {
        List<Instruction> body = new ArrayList<>();
        body.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(cls, name, new ArrayList<>(), "V", 0x1,
                new HashSet<>(), new HashSet<>(),
                new ImmutableMethodImplementation(1, body,
                        new ArrayList<>(), new ArrayList<>()));
    }

    static ImmutableClassDef mkClass(String type, String sup,
                                     List<Method> methods) {
        return new ImmutableClassDef(type, 0x1, sup, new ArrayList<>(), null,
                new HashSet<>(), new ArrayList<>(), methods);
    }

    static ImmutableClassDef mkClassF(String type, String sup,
                                      List<Field> fields, List<Method> methods) {
        return new ImmutableClassDef(type, 0x1, sup, new ArrayList<>(), null,
                new HashSet<>(), fields, methods);
    }

    static ImmutableField mkField(String cls, String name, String type,
                                 int accessFlags) {
        return new ImmutableField(cls, name, type, accessFlags, null,
                new HashSet<>(), null);
    }

    static Method theMethod(DexFile dex, String cls, String name,
                            String protoRet, List<String> protoParams) {
        for (ClassDef c : dex.getClasses()) {
            if (!c.getType().equals(cls)) {
                continue;
            }
            for (Method m : c.getMethods()) {
                if (m.getName().equals(name)
                        && m.getReturnType().equals(protoRet)
                        && m.getParameterTypes().equals(protoParams)) {
                    return m;
                }
            }
        }
        throw new AssertionError("method not found: " + cls + "->" + name);
    }

    static MethodReference firstInvokeTarget(Method m) {
        for (Instruction insn : m.getImplementation().getInstructions()) {
            if (insn instanceof ReferenceInstruction) {
                Object ref = ((ReferenceInstruction) insn).getReference();
                if (ref instanceof MethodReference) {
                    return (MethodReference) ref;
                }
            }
        }
        return null;
    }

    static void selftest() throws Exception {
        Opcodes opcodes = Opcodes.getDefault();

        List<Method> wallCls = new ArrayList<>();
        wallCls.add(mkCtorWall("Lst/Wall;", new ArrayList<>(), 1));
        wallCls.add(mkVoidWall("Lst/Wall;", "v"));   // non-ctor wall: must stay
        // Pair: wall <init>(I)V + real <init>()V -> this-chain to the sibling
        List<MethodParameter> intParam = new ArrayList<>();
        intParam.add(new ImmutableMethodParameter("I", null, null));
        List<Method> pairCls = new ArrayList<>();
        pairCls.add(mkCtorWall("Lst/Pair;", intParam, 2));
        pairCls.add(mkRealCtor("Lst/Pair;"));
        // Mid declares no ctor; Sub extends Mid -> ref names Mid, sig ()V
        List<Method> midCls = new ArrayList<>();
        midCls.add(mkRealVoid("Lst/Mid;", "d"));
        List<Method> subCls = new ArrayList<>();
        subCls.add(mkCtorWall("Lst/Sub;", new ArrayList<>(), 1));
        // Orphan extends an external class with zero on-device evidence
        List<Method> orphanCls = new ArrayList<>();
        orphanCls.add(mkCtorWall("Lst/Orphan;", new ArrayList<>(), 1));
        // WideSuper declares ONLY a 5-word ctor (a 6-register call — 35c can
        // never fit it); Wide's wall ctor must fall through the chain to
        // Object's ()V while the ref still names the DIRECT super
        List<MethodParameter> fiveObj = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            fiveObj.add(new ImmutableMethodParameter("Ljava/lang/Object;",
                    null, null));
        }
        List<Instruction> wideBody = new ArrayList<>();
        wideBody.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1,
                5, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>",
                        new ArrayList<>(), "V")));
        wideBody.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        List<Method> wideSuperCls = new ArrayList<>();
        wideSuperCls.add(new ImmutableMethod("Lst/WideSuper;", "<init>",
                fiveObj, "V", ACC_CTOR_PUBLIC, new HashSet<>(), new HashSet<>(),
                new ImmutableMethodImplementation(6, wideBody,
                        new ArrayList<>(), new ArrayList<>())));
        List<Method> wideCls = new ArrayList<>();
        wideCls.add(mkCtorWall("Lst/Wide;", new ArrayList<>(), 1));
        // P5-3 field-init anchor: Holder wall ctor (Ljava/lang/Object;)V with
        // fields hold:Ljava/lang/Object; + mate:Ljava/lang/Object; (same-type
        // multi-field: both assigned) + text:Ljava/lang/String; (type mismatch:
        // never assigned) + static sCount:I (static: never assigned via iput)
        List<MethodParameter> objParam = new ArrayList<>();
        objParam.add(new ImmutableMethodParameter("Ljava/lang/Object;", null, null));
        List<Method> holderCls = new ArrayList<>();
        holderCls.add(mkCtorWall("Lst/Holder;", objParam, 2));
        List<Field> holderFields = new ArrayList<>();
        holderFields.add(mkField("Lst/Holder;", "hold", "Ljava/lang/Object;", 0x2));
        holderFields.add(mkField("Lst/Holder;", "mate", "Ljava/lang/Object;", 0x2));
        holderFields.add(mkField("Lst/Holder;", "text", "Ljava/lang/String;", 0x2));
        holderFields.add(mkField("Lst/Holder;", "sCount", "I", 0x8 | 0x2));

        List<ClassDef> classes = new ArrayList<>();
        classes.add(mkClass("Lst/Wall;", "Ljava/lang/Object;", wallCls));
        classes.add(mkClass("Lst/Pair;", "Ljava/lang/Object;", pairCls));
        classes.add(mkClass("Lst/Mid;", "Ljava/lang/Object;", midCls));
        classes.add(mkClass("Lst/Sub;", "Lst/Mid;", subCls));
        classes.add(mkClass("Lst/Orphan;", "Lst/Ext;", orphanCls));
        classes.add(mkClass("Lst/WideSuper;", "Ljava/lang/Object;", wideSuperCls));
        classes.add(mkClass("Lst/Wide;", "Lst/WideSuper;", wideCls));
        classes.add(mkClassF("Lst/Holder;", "Ljava/lang/Object;",
                holderFields, holderCls));

        File in = Files.createTempFile("stubsafe-st-in", ".dex").toFile();
        File out = Files.createTempFile("stubsafe-st-out", ".dex").toFile();
        in.deleteOnExit();
        out.deleteOnExit();
        DexPool pool = new DexPool(opcodes);
        for (ClassDef cd : classes) {
            pool.internClass(cd);
        }
        pool.writeTo(new org.jf.dexlib2.writer.io.FileDataStore(in));

        main(new String[]{in.getPath(), out.getPath()});

        DexFile od = DexFileFactory.loadDexFile(out, opcodes);
        // wall ctor stubbed: invoke-direct to Object.<init>()V, no longer a wall
        Method w = theMethod(od, "Lst/Wall;", "<init>", "V", new ArrayList<>());
        check(!isNopWall(w), "stubbed ctor must not remain a nop wall");
        MethodReference wr = firstInvokeTarget(w);
        check(wr != null && wr.getDefiningClass().equals("Ljava/lang/Object;")
                && wr.getName().equals("<init>")
                && wr.getParameterTypes().isEmpty(),
                "Wall.<init> must call Object.<init>()V, got " + wr);
        // non-ctor wall untouched
        check(isNopWall(theMethod(od, "Lst/Wall;", "v", "V", new ArrayList<>())),
                "non-ctor nop wall must be KEPT (regression anchor)");
        // sibling this-chain
        Method p = theMethod(od, "Lst/Pair;", "<init>", "V",
                java.util.Collections.singletonList("I"));
        MethodReference pr = firstInvokeTarget(p);
        check(pr != null && pr.getDefiningClass().equals("Lst/Pair;")
                && pr.getParameterTypes().isEmpty(),
                "Pair.<init>(I)V must this-chain to the real sibling, got " + pr);
        // undeclared-ctor superclass: ref names the DIRECT super, sig from the
        // chain top (Object) — resolution walks up on-device
        Method s = theMethod(od, "Lst/Sub;", "<init>", "V", new ArrayList<>());
        MethodReference sr = firstInvokeTarget(s);
        check(sr != null && sr.getDefiningClass().equals("Lst/Mid;")
                && sr.getParameterTypes().isEmpty(),
                "Sub.<init> must name Lst/Mid;.<init>()V (upward resolution), got " + sr);
        // external super, no evidence: assumed no-arg fallback
        Method o = theMethod(od, "Lst/Orphan;", "<init>", "V", new ArrayList<>());
        MethodReference or = firstInvokeTarget(o);
        check(or != null && or.getDefiningClass().equals("Lst/Ext;")
                && or.getParameterTypes().isEmpty(),
                "Orphan.<init> must assume Lst/Ext;.<init>()V, got " + or);
        // too-wide nearest super ctor: fall through the chain to Object's
        // ()V, ref still naming the DIRECT super (regression: single-level
        // candidate collection stranded this shape as ctor-stub-unresolved)
        Method wc = theMethod(od, "Lst/Wide;", "<init>", "V", new ArrayList<>());
        check(!isNopWall(wc), "Wide.<init> must be stubbed, not kept as wall");
        MethodReference wcr = firstInvokeTarget(wc);
        check(wcr != null && wcr.getDefiningClass().equals("Lst/WideSuper;")
                && wcr.getParameterTypes().isEmpty(),
                "Wide.<init> must name Lst/WideSuper;.<init>()V (chain-top "
                + "signature, direct-super ref), got " + wcr);
        // P5-3 field-init: Holder wall ctor's stub must iput the Object param
        // into BOTH same-typed fields (hold+mate), never into the mismatched
        // String field or the static int — and every iput must come AFTER the
        // super invoke (verifier uninit-this constraint)
        Method h = theMethod(od, "Lst/Holder;", "<init>", "V",
                java.util.Collections.singletonList("Ljava/lang/Object;"));
        check(!isNopWall(h), "Holder.<init> must be stubbed");
        List<String> iputTargets = new ArrayList<>();
        int superIdx = -1;
        int firstIputIdx = -1;
        int ii = 0;
        for (Instruction insn : h.getImplementation().getInstructions()) {
            String op = insn.getOpcode().name;
            if (op.startsWith("iput")) {
                Object r = ((ReferenceInstruction) insn).getReference();
                if (r instanceof org.jf.dexlib2.iface.reference.FieldReference) {
                    iputTargets.add(((org.jf.dexlib2.iface.reference.FieldReference) r)
                            .getName());
                }
                if (firstIputIdx < 0) {
                    firstIputIdx = ii;
                }
            } else if (op.equals("invoke-direct") && superIdx < 0) {
                superIdx = ii;
            }
            ii++;
        }
        java.util.Collections.sort(iputTargets);
        check(iputTargets.equals(Arrays.asList("hold", "mate")),
                "Holder.<init> must iput the Object param into both same-typed "
                + "fields hold+mate, got " + iputTargets);
        check(superIdx >= 0 && firstIputIdx > superIdx,
                "every iput must follow the super invoke (uninit-this), "
                + "super@" + superIdx + " first-iput@" + firstIputIdx);
        System.out.println("StubSafe --selftest OK: ctor-stub anchors "
                + "(object super / sibling this-chain / undeclared-super ref /"
                + " assumed-noarg fallback / too-wide super falls to chain top /"
                + " non-ctor wall kept / field-init both-typed-fields)");

        // ---- platform-jar oracle anchor (r36 selftest debt): the C-candidate
        // pass-through stub driven by EXUVIA_PLATFORM_JAR. Runs in a SUBPROCESS
        // so the env var is real (production shape: repair sets the env and
        // runs the CLI). The synthetic platform jar declares Plat with ONE
        // public ctor <init>(Lst/Ctx;)V; PlatUser (main dex) extends Plat with
        // a wall ctor of the SAME signature — the oracle must produce the
        // pass-through stub: invoke-direct Plat.<init>(Ctx) carrying the
        // wall's LIVE param register (no dummies).
        {
            List<MethodParameter> ctxParam = new ArrayList<>();
            ctxParam.add(new ImmutableMethodParameter("Lst/Ctx;", null, null));
            List<Instruction> platBody = new ArrayList<>();
            platBody.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1,
                    0, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Object;", "<init>",
                            new ArrayList<>(), "V")));
            platBody.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
            List<Method> platMethods = new ArrayList<>();
            platMethods.add(new ImmutableMethod("Lst/Plat;", "<init>", ctxParam,
                    "V", ACC_CTOR_PUBLIC, new HashSet<>(), new HashSet<>(),
                    new ImmutableMethodImplementation(2, platBody,
                            new ArrayList<>(), new ArrayList<>())));
            DexPool pp = new DexPool(opcodes);
            pp.internClass(mkClass("Lst/Plat;", "Ljava/lang/Object;", platMethods));
            File platDex = Files.createTempFile("stubsafe-plat", ".dex").toFile();
            platDex.deleteOnExit();
            pp.writeTo(new org.jf.dexlib2.writer.io.FileDataStore(platDex));
            File platJar = Files.createTempFile("stubsafe-plat", ".jar").toFile();
            platJar.deleteOnExit();
            java.util.zip.ZipOutputStream zo = new java.util.zip.ZipOutputStream(
                    new java.io.FileOutputStream(platJar));
            zo.putNextEntry(new java.util.zip.ZipEntry("classes.dex"));
            zo.write(Files.readAllBytes(platDex.toPath()));
            zo.closeEntry();
            zo.close();
            // main dex: empty Ctx + PlatUser(extends external Plat) wall ctor
            List<Method> userMethods = new ArrayList<>();
            userMethods.add(mkCtorWall("Lst/PlatUser;", ctxParam, 2));
            DexPool up = new DexPool(opcodes);
            up.internClass(mkClass("Lst/Ctx;", "Ljava/lang/Object;",
                    new ArrayList<Method>()));
            up.internClass(mkClass("Lst/PlatUser;", "Lst/Plat;", userMethods));
            File uIn = Files.createTempFile("stubsafe-platuser", ".dex").toFile();
            File uOut = Files.createTempFile("stubsafe-platuser-out", ".dex").toFile();
            uIn.deleteOnExit();
            uOut.deleteOnExit();
            up.writeTo(new org.jf.dexlib2.writer.io.FileDataStore(uIn));
            ProcessBuilder pb = new ProcessBuilder("java", "-cp",
                    System.getProperty("java.class.path"), "StubSafe",
                    uIn.getPath(), uOut.getPath());
            pb.environment().put("EXUVIA_PLATFORM_JAR", platJar.getPath());
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            java.io.ByteArrayOutputStream prOut = new java.io.ByteArrayOutputStream();
            byte[] bb = new byte[8192];
            int rr;
            try (java.io.InputStream pis = proc.getInputStream()) {
                while ((rr = pis.read(bb)) > 0) {
                    prOut.write(bb, 0, rr);
                }
            }
            int prc = proc.waitFor();
            String plog = new String(prOut.toByteArray(), "UTF-8");
            check(prc == 0, "platform-oracle subprocess failed rc=" + prc + ": " + plog);
            check(plog.contains("ctor-stub-platform")
                    && plog.contains("wall params passed through"),
                    "pass-through log line expected: " + plog);
            DexFile pod = DexFileFactory.loadDexFile(uOut, opcodes);
            Method pu = theMethod(pod, "Lst/PlatUser;", "<init>", "V",
                    java.util.Collections.singletonList("Lst/Ctx;"));
            check(!isNopWall(pu), "PlatUser.<init> must be stubbed");
            MethodReference pur = firstInvokeTarget(pu);
            check(pur != null && pur.getDefiningClass().equals("Lst/Plat;")
                    && pur.getName().equals("<init>")
                    && pur.getParameterTypes().equals(
                        java.util.Collections.singletonList("Lst/Ctx;")),
                    "PlatUser.<init> must call Plat.<init>(Lst/Ctx;)V, got " + pur);
            // pass-through: the wall's live param register flows into the super
            // call — registerCount=2, this@C=0, the real param@D=1 (no dummies)
            Instruction i0 = null;
            for (Instruction bi : pu.getImplementation().getInstructions()) {
                i0 = bi;  // first instruction
                break;
            }
            check(i0 instanceof org.jf.dexlib2.iface.instruction.formats.Instruction35c,
                    "first insn must be 35c invoke-direct");
            org.jf.dexlib2.iface.instruction.formats.Instruction35c i35 =
                    (org.jf.dexlib2.iface.instruction.formats.Instruction35c) i0;
            check(i35.getRegisterCount() == 2 && i35.getRegisterC() == 0
                    && i35.getRegisterD() == 1,
                    "pass-through regs must be {this=0, live param=1}, got "
                    + "count=" + i35.getRegisterCount()
                    + " C=" + i35.getRegisterC() + " D=" + i35.getRegisterD());
            System.out.println("StubSafe --selftest OK: platform-oracle "
                    + "pass-through (Plat.<init>(Lst/Ctx;) via EXUVIA_PLATFORM_JAR)");
        }
        System.out.println("StubSafe --selftest: ALL GREEN");
    }
}
