// Audit vector table targets, SystemInit, and RTC_BKP_DR2 (0x4555) callers
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class AuditBootAndVectors extends GhidraScript {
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

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("audit_boot.txt")))) {
            long[] vecTargets = {
                0x08021b54L, 0x08021ba4L, 0x08021cf8L, 0x08021d18L, 0x08021d28L, 0x08021d38L,
                0x08021d48L, 0x08021e04L, 0x08021e64L, 0x08021e88L, 0x08021eccL, 0x08021ef4L,
                0x08021f7cL, 0x08021fa4L, 0x08022028L, 0x08022034L, 0x08022038L
            };
            out.println("=== VECTOR TARGET INSPECTION ===");
            for (long a : vecTargets) {
                Address addr = firmwareAddr(a);
                Function fn = getFunctionContaining(addr);
                Instruction ins = getInstructionAt(addr);
                out.printf("0x%08x: func=%s (entry=%s) insn=%s\n",
                    a, fn != null ? fn.getName() : "NONE",
                    fn != null ? fn.getEntryPoint() : "NONE",
                    ins != null ? ins.toString() : "NO_INSN");
            }

            // Decompile SystemInit around 0x0803a280 and callers of 0x0803a280 / 0x08027a80
            out.println("\n=== SystemInit (0x0803a250..0x0803a2f8) & CALLERS ===");
            Function sysInit = getFunctionContaining(firmwareAddr(0x0803a288L));
            if (sysInit == null) {
                disassemble(firmwareAddr(0x0803a250L));
                sysInit = createFunction(firmwareAddr(0x0803a250L), "SystemInit_area");
            }
            if (sysInit != null) {
                DecompileResults res = decomp.decompileFunction(sysInit, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.printf("--- %s @ %s ---\n%s\n", sysInit.getName(), sysInit.getEntryPoint(), res.getDecompiledFunction().getC());
                }
                for (Reference r : getReferencesTo(sysInit.getEntryPoint())) {
                    out.printf("  SystemInit called from %s\n", r.getFromAddress());
                }
            }

            // Also check all callers of 0x08033a06 (which calls FUN_08027a80 -> RTC_BKP_DR2 = 0x4555)
            out.println("\n=== CALLERS OF FUN_08033a06 / FUN_08027a80 ===");
            for (long target : new long[]{0x08027a80L, 0x08033a06L}) {
                for (Reference r : getReferencesTo(firmwareAddr(target))) {
                    Function fn = getFunctionContaining(r.getFromAddress());
                    out.printf("  0x%08x called from %s @ %s\n", target, fn != null ? fn.getName() : "?", r.getFromAddress());
                }
            }
        }
        println("Wrote analysis/generated/audit_boot.txt");
    }
}
