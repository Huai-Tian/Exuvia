import java.io.File;
import java.util.ArrayList;
import java.util.List;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.writer.io.FileDataStore;
import org.jf.dexlib2.writer.pool.DexPool;

/** DexSplit — shard a dex into N spec-compliant dexes.
 *
 *  The DEX operand encoding references every pool (strings/types/protos/
 *  fields/methods) through u16 indices: a dex whose ids count exceeds 65535
 *  is ILLEGAL for ART's file-loading path (the verifier rejects it, the
 *  whole dex drops out of dexElements and every class inside becomes
 *  invisible — the live tosks target's harvested r2 is exactly that shape:
 *  18274 classes, string_ids=122093, fed to ART by the shell through an
 *  in-memory lenient path but unshippable as a classesN.dex).
 *
 *  Sharding by class count keeps every pool comfortably under the limit
 *  (each shard carries its own self-contained pool — DexPool collects all
 *  referenced ids per class, and cross-shard method references resolve by
 *  name at runtime, which is exactly how legacy multidex works). */
public class DexSplit {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: DexSplit <in.dex> <out-prefix> <classes-per-shard>");
            System.exit(2);
        }
        DexFile dex = DexBackedDexFile.fromInputStream(
                Opcodes.getDefault(),
                new java.io.BufferedInputStream(new java.io.FileInputStream(args[0])));
        List<ClassDef> all = new ArrayList<>();
        for (ClassDef c : dex.getClasses()) all.add(c);
        int shard = Integer.parseInt(args[2]);
        int part = 0;
        for (int i = 0; i < all.size(); i += shard) {
            DexPool pool = new DexPool(Opcodes.getDefault());
            int j = i;
            for (; j < Math.min(i + shard, all.size()); j++) {
                pool.internClass(all.get(j));
            }
            String out = args[1] + "part" + (++part) + ".dex";
            pool.writeTo(new FileDataStore(new File(out)));
            System.out.println("dexsplit: shard " + part + " <- classes [" + i + "," + j + ") -> " + out);
        }
        System.out.println("dexsplit: " + all.size() + " classes -> " + part + " shard(s)");
    }
}
