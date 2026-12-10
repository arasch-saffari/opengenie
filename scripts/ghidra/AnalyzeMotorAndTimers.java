// Analyze TIM2-TIM5, ADC1, and EEPROM 0x0180 motor config struct usage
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

public class AnalyzeMotorAndTimers extends GhidraScript {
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

        long[] targets = {
            // TIM3/4/5 functions seen in literal scan
            0x0803a350L, 0x0803a3c4L, 0x0803a404L, 0x0803a490L, 0x0803c8d4L,
            // Callers of FUN_08027888 (EEPROM 0x0180) and FUN_0802c638 (ADC1)
            0x08027888L, 0x0802c638L
        };

        Set<Function> funcs = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("motor_and_timers.c")))) {
            for (long t : targets) {
                Function fn = getFunctionContaining(firmwareAddr(t));
                if (fn != null) funcs.add(fn);
                for (Reference r : getReferencesTo(firmwareAddr(t))) {
                    Function caller = getFunctionContaining(r.getFromAddress());
                    if (caller != null) {
                        out.printf("// 0x%08x referenced from %s @ %s\n", t, caller.getName(), caller.getEntryPoint());
                        funcs.add(caller);
                    }
                }
            }

            // Revisit direct callers of the known ADC-reading helper; this is not a whole-ADC register scan.
            for (Reference r : getReferencesTo(firmwareAddr(0x0802c638L))) {
                Function caller = getFunctionContaining(r.getFromAddress());
                if (caller != null) funcs.add(caller);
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
        println("Wrote analysis/generated/motor_and_timers.c");
    }
}
