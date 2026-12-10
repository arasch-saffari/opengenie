// Decompile remaining init functions (0x08027888, 0x08027828, 0x08027a80, 0x08027ac8, 0x08034828)
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileRemaining extends GhidraScript {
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
        long[] addrs = {0x08027888L, 0x08027828L, 0x08027a80L, 0x08027ac8L, 0x08034828L};
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("decompiled_remaining.c")))) {
            for (long a : addrs) {
                Address addr = firmwareAddr(a);
                Function fn = getFunctionAt(addr);
                if (fn == null) fn = getFunctionContaining(addr);
                if (fn == null) {
                    out.printf("// No function at 0x%08x\n\n", a);
                    continue;
                }
                DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.printf("// === %s @ %s ===\n", fn.getName(), fn.getEntryPoint());
                    out.println(res.getDecompiledFunction().getC());
                    out.println();
                }
            }
        }
        println("Wrote analysis/generated/decompiled_remaining.c");
    }
}
