// Decompile GPIOC/GPIOE (LCD/Buttons) and trace callers of I2C write (0x0802b4f0) and RTC BKP flag (0x08027a80)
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

public class AnalyzeUiAndBrickRisks extends GhidraScript {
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

    private void dumpFunc(DecompInterface decomp, PrintWriter out, long addrLong, String tag) throws Exception {
        Address addr = firmwareAddr(addrLong);
        Function fn = getFunctionAt(addr);
        if (fn == null) fn = getFunctionContaining(addr);
        if (fn == null) {
            out.printf("// [%s] No function at 0x%08x\n\n", tag, addrLong);
            return;
        }
        DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
        if (res != null && res.decompileCompleted()) {
            out.printf("// === [%s] %s @ %s ===\n", tag, fn.getName(), fn.getEntryPoint());
            String c = res.getDecompiledFunction().getC();
            out.println(c);
            out.println();
        }
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ui_and_risks.c")))) {
            long[] uiAddrs = {
                0x0802a058L, 0x0802b394L, 0x0802c994L, 0x0802cc64L,
                0x08037a14L, 0x080381bcL, 0x0803a9d4L, 0x0803aeecL,
                0x0803b5a8L, 0x0803bbbcL
            };
            Set<Function> seen = new HashSet<>();
            for (long a : uiAddrs) {
                Function fn = getFunctionContaining(firmwareAddr(a));
                if (fn != null && seen.add(fn)) {
                    dumpFunc(decomp, out, fn.getEntryPoint().getOffset(), "UI_GPIO");
                }
            }

            long[] riskTargets = {0x08027a80L, 0x0802b4f0L};
            String[] riskNames = {"RTC_BKP_DR2_FLAG", "I2C1_EEPROM_WRITE"};
            for (int i = 0; i < riskTargets.length; i++) {
                out.printf("// ### CALLERS OF %s (0x%08x) ###\n", riskNames[i], riskTargets[i]);
                for (Reference r : getReferencesTo(firmwareAddr(riskTargets[i]))) {
                    Function fn = getFunctionContaining(r.getFromAddress());
                    if (fn != null) {
                        out.printf("//   called from %s @ %s (instr %s)\n", fn.getName(), fn.getEntryPoint(), r.getFromAddress());
                        if (seen.add(fn)) {
                            dumpFunc(decomp, out, fn.getEntryPoint().getOffset(), riskNames[i] + "_CALLER");
                        }
                    }
                }
                out.println();
            }
        }
        println("Wrote analysis/generated/ui_and_risks.c");
    }
}
