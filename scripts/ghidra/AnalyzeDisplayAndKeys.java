// Force disassembly/function creation on GPIOC/GPIOE/EXTI references for LCD & Buttons
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class AnalyzeDisplayAndKeys extends GhidraScript {
    // The address catalogue was recorded with a provisional 0x08020000 image base.
    // Rebase offsets from the assumed firmware base to the lowest loaded program address.
    private Address firmwareAddr(long catalogAddress) {
        long offset = catalogAddress - 0x08020000L;
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(currentProgram.getMinAddress().getOffset() + offset);
    }

    private File outputFile(String name) throws Exception {
        String configured = System.getenv("OPENGENIE_OUTPUT_DIR");
        File output = new File(configured == null || configured.isBlank()
            ? "analysis/generated" : configured, name);
        File parent = output.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new java.io.IOException("Could not create output directory: " + parent);
        }
        return output;
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        long[] targetAddrs = {
            // GPIOC (0x40020800)
            0x0802b394L, 0x0802b3f0L, 0x080381bcL, 0x0803af14L, 0x0803b5b8L, 0x0803bbbcL,
            // GPIOE (0x40021000)
            0x0802a058L, 0x0802c994L, 0x0802cc64L, 0x08037a14L, 0x0803a9d4L, 0x0803aeecL, 0x0803b5a8L,
            // EXTI (0x40013c00)
            0x0802176cL, 0x08021778L, 0x08021794L, 0x080217a0L
        };

        Set<Function> funcs = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("display_and_keys.c")))) {
            for (long target : targetAddrs) {
                Address targetAddr = firmwareAddr(target);
                // Find Ghidra references to this selected address.
                List<Reference> refs = new ArrayList<>();
                for (Reference r : getReferencesTo(targetAddr)) refs.add(r);
                out.printf("// Selected address 0x%08x -> %d references\n", target, refs.size());
                for (Reference r : refs) {
                    Address from = r.getFromAddress();
                    Function fn = getFunctionContaining(from);
                    if (fn == null) {
                        disassemble(from);
                        fn = getFunctionContaining(from);
                    }
                    if (fn != null) {
                        out.printf("//   xref from %s @ %s\n", fn.getName(), fn.getEntryPoint());
                        funcs.add(fn);
                    }
                }
            }

            // Also scan backward up to 0x300 bytes from 0x0803aeec, 0x0803b5a8, 0x0803bbbc, 0x0802c994, 0x0802cc64
            long[] codeHints = {0x0802a000L, 0x0802b300L, 0x0802c900L, 0x0802cc00L, 0x08037980L, 0x08038100L, 0x0803a900L, 0x0803ae00L, 0x0803b500L, 0x0803bb00L};
            for (long h : codeHints) {
                disassemble(firmwareAddr(h));
                Function fn = getFunctionContaining(firmwareAddr(h));
                if (fn != null) funcs.add(fn);
            }

            out.printf("\n// === DECOMPILED %d FUNCTIONS ===\n", funcs.size());
            for (Function fn : funcs) {
                DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.printf("\n// --- %s @ %s ---\n", fn.getName(), fn.getEntryPoint());
                    String c = res.getDecompiledFunction().getC();
                    out.println(c);
                }
            }
        }
        println("Wrote analysis/generated/display_and_keys.c");
    }
}
