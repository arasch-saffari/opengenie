// Focused audit of selected UI, GPIO, motion and EEPROM address ranges.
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

public class AuditSelectedHardwarePaths extends GhidraScript {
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
            out.printf("// [%s] Could not create/find function at %s (legacy 0x%08x)\n\n", tag, addr, catalogAddress);
            return;
        }
        dumpFunction(decomp, out, fn, tag);
    }

    private void dumpFunction(DecompInterface decomp, PrintWriter out, Function fn, String tag) {
        DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
        if (res != null && res.decompileCompleted()) {
            out.printf("// === [%s] %s @ %s ===\n", tag, fn.getName(), fn.getEntryPoint());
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

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("selected_hardware_paths.c")))) {
            // 1. Display / Buttons / Input helpers (GPIOC, GPIOE, EXTI, Input structs)
            long[] uiFuncs = {
                0x0803af18L, // ADC1 3-ch + GPIO init
                0x0802a058L, 0x0802b394L, 0x0802c994L, 0x0802cc64L,
                0x08036ff0L, 0x080371b8L, 0x080372ecL, 0x0803734cL, 0x08037624L,
                0x08037a14L, 0x080381bcL, 0x0803a9d4L, 0x0803aeecL, 0x0803b5a8L, 0x0803bbbcL
            };
            for (long a : uiFuncs) {
                // If literal pool address, scan backward/forward for actual function or try direct
                dumpCatalogAddress(decomp, out, a, "UI_OR_PERIPH");
            }

            // 2. Callers of SystemInit (0x0803a250) & main candidates
            Function sysInit = getFunctionContaining(firmwareAddr(0x0803a288L));
            if (sysInit != null) {
                out.printf("// === Callers of SystemInit (%s) ===\n", sysInit.getEntryPoint());
                for (Reference r : getReferencesTo(sysInit.getEntryPoint())) {
                    Function caller = getFunctionContaining(r.getFromAddress());
                    if (caller != null) {
                        dumpFunction(decomp, out, caller, "SYSINIT_CALLER");
                    }
                }
            }

            // 3. Motion / Bounce / Recording state machine (0x08024e28, 0x08025644, 0x080267b0, 0x08026b08)
            long[] motionFuncs = {0x08023d6cL, 0x08023fe8L, 0x08024028L, 0x08024068L, 0x08024098L, 0x080267b0L};
            for (long a : motionFuncs) {
                dumpCatalogAddress(decomp, out, a, "MOTION_HELPER");
            }
        }
        println("Wrote analysis/generated/selected_hardware_paths.c");
    }
}
