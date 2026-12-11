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
            Address vectorBase = currentProgram.getMinAddress();
            long initialSp = Integer.toUnsignedLong(currentProgram.getMemory().getInt(vectorBase));
            long resetWord = Integer.toUnsignedLong(currentProgram.getMemory().getInt(vectorBase.add(4)));
            long resetValue = resetWord & ~1L;
            Address resetAddress = toAddr(resetValue);
            Function resetFunction = null;
            if (resetWord != 0 && currentProgram.getMemory().contains(resetAddress)) {
                resetFunction = getFunctionContaining(resetAddress);
                if (resetFunction == null) {
                    disassemble(resetAddress);
                    resetFunction = createFunction(resetAddress, "Reset_Handler");
                }
            }
            out.printf("=== VECTOR TABLE AT %s ===\n", vectorBase);
            out.printf("initial_sp=0x%08x reset_vector=0x%08x reset_entry=%s thumb=%s\n",
                initialSp, resetWord, resetAddress, (resetWord & 1) != 0);
            // The raw vector scan found nonzero entries through index 96.
            // Keep the entire currently supported table in the audit.
            for (int i = 1; i < 97; i++) {
                Address slot = vectorBase.add((long)i * 4);
                long word = Integer.toUnsignedLong(currentProgram.getMemory().getInt(slot));
                if (word == 0) continue;
                Address target = toAddr(word & ~1L);
                Function fn = currentProgram.getMemory().contains(target) ? getFunctionContaining(target) : null;
                Instruction ins = currentProgram.getMemory().contains(target) ? getInstructionAt(target) : null;
                if (currentProgram.getMemory().contains(target) && fn == null) {
                    // Interrupt vectors are independent code roots; default handlers
                    // commonly share one address. Seed each unique supported root.
                    if (ins == null) disassemble(target);
                    fn = createFunction(target, "Vector_Handler_" + i);
                    if (fn == null) fn = getFunctionContaining(target);
                }
                out.printf("vector[%02d] slot=%s value=0x%08x target=%s in_image=%s func=%s entry=%s insn=%s\n",
                    i, slot, word, target, currentProgram.getMemory().contains(target),
                    fn != null ? fn.getName() : "NONE",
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
