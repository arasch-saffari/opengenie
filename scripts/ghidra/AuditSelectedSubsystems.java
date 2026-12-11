// Focused audit of selected LCD functions, EEPROM callers and largest functions.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class AuditSelectedSubsystems extends GhidraScript {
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

    private void dumpCatalogAddress(DecompInterface decomp, PrintWriter out, long catalogAddress, String tag) throws Exception {
        Address addr = firmwareAddr(catalogAddress);
        Function fn = getFunctionAt(addr);
        if (fn == null) fn = getFunctionContaining(addr);
        if (fn == null) {
            disassemble(addr);
            fn = createFunction(addr, "FUN_" + addr);
        }
        if (fn == null) {
            out.printf("// [%s] No function at %s (legacy 0x%08x)\n\n", tag, addr, catalogAddress);
            return;
        }
        dumpFunction(decomp, out, fn, tag);
    }

    private void dumpFunction(DecompInterface decomp, PrintWriter out, Function fn, String tag) {
        DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
        if (res != null && res.decompileCompleted()) {
            out.printf("// === [%s] %s @ %s (size=%d) ===\n", tag, fn.getName(), fn.getEntryPoint(), fn.getBody().getNumAddresses());
            String c = res.getDecompiledFunction().getC();
            out.println(c);
            out.println();
        } else {
            String detail = res == null ? "no result" : res.getErrorMessage();
            out.printf("// [%s] Decompilation incomplete at %s: %s%n%n", tag, fn.getEntryPoint(), detail);
        }
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("full_audit.c")))) {
            // 1. LCD driver functions called in 0x0803af18
            long[] lcdFuncs = {0x0802a900L, 0x0802a9fcL, 0x0802aa0cL, 0x0802af8cL, 0x0803c608L, 0x0803c624L, 0x0803c62cL};
            Set<Function> dumped = new HashSet<>();
            for (long a : lcdFuncs) {
                Function fn = getFunctionContaining(firmwareAddr(a));
                if (fn == null || dumped.add(fn)) {
                    dumpCatalogAddress(decomp, out, a, "LCD_DRIVER");
                }
            }

            // 2. All callers of I2C EEPROM Read (0x0802b708) and Write (0x0802b8c0)
            out.println("// ### EEPROM READ CALLERS (0x0802b708) ###");
            for (Reference r : getReferencesTo(firmwareAddr(0x0802b708L))) {
                Function caller = getFunctionContaining(r.getFromAddress());
                if (caller != null) {
                    out.printf("//   read called from %s @ %s\n", caller.getName(), caller.getEntryPoint());
                    if (dumped.add(caller)) dumpFunction(decomp, out, caller, "EEPROM_READER");
                }
            }
            out.println("// ### EEPROM WRITE CALLERS (0x0802b8c0) ###");
            for (Reference r : getReferencesTo(firmwareAddr(0x0802b8c0L))) {
                Function caller = getFunctionContaining(r.getFromAddress());
                if (caller != null) {
                    out.printf("//   write called from %s @ %s\n", caller.getName(), caller.getEntryPoint());
                    if (dumped.add(caller)) dumpFunction(decomp, out, caller, "EEPROM_WRITER");
                }
            }

            // 3. Callers of USART_SendData / USART_Init (0x08022628) and largest functions in firmware
            out.println("// ### TOP 15 LARGEST FUNCTIONS (likely main, UI, USB, motion) ###");
            List<Function> allFuncs = new ArrayList<>();
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) allFuncs.add(it.next());
            allFuncs.sort((a, b) -> Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses()));
            for (int i = 0; i < Math.min(15, allFuncs.size()); i++) {
                Function f = allFuncs.get(i);
                out.printf("//   #%02d: %s @ %s (%d bytes)\n", i + 1, f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses());
            }
        }
        println("Wrote analysis/generated/full_audit.c");
    }
}
