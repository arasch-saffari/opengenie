// Ghidra headless script to inspect Genie_v2.8.4.bin
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.*;

public class InspectGenie extends GhidraScript {
    // The address catalogue was recorded with a provisional 0x08020000 image base.
    // Rebase offsets from the assumed firmware base to the lowest loaded program address.
    private Address firmwareAddr(long catalogAddress) {
        long offset = catalogAddress - 0x08020000L;
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(currentProgram.getMinAddress().getOffset() + offset);
    }

    @Override
    public void run() throws Exception {
        println("=== STM32 PERIPHERAL CONSTANTS (0x400xxxxx / 0x500xxxxx) ===");
        Map<Long, Integer> periphCounts = new TreeMap<>();
        DataIterator dataIter = currentProgram.getListing().getDefinedData(true);
        while (dataIter.hasNext()) {
            Data d = dataIter.next();
            Object val = d.getValue();
            if (val != null) {
                String s = val.toString();
                if (s.startsWith("0x400") || s.startsWith("0x500")) {
                    try {
                        long addrInt = Long.parseUnsignedLong(s.substring(2), 16);
                        long base = addrInt & 0xFFFFFC00L;
                        periphCounts.put(base, periphCounts.getOrDefault(base, 0) + 1);
                    } catch (Exception ignored) {}
                }
            }
        }
        for (Map.Entry<Long, Integer> e : periphCounts.entrySet()) {
            println(String.format("  0x%08x (refs: %d)", e.getKey(), e.getValue()));
        }

        println("\n=== TARGET STRING XREFS ===");
        String[] targets = {"Bounce Back", "Return & Repeat", "Number of repeats", "Post recording", "Return Home", "Unlimited", "Motor turned"};
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        Set<Function> decompiledFuncs = new TreeSet<>(Comparator.comparing(f -> f.getEntryPoint()));

        dataIter = currentProgram.getListing().getDefinedData(true);
        while (dataIter.hasNext()) {
            Data d = dataIter.next();
            if (d.hasStringValue()) {
                String sv = d.getValue().toString();
                String lower = sv.toLowerCase();
                boolean match = false;
                for (String t : targets) {
                    if (lower.contains(t.toLowerCase())) {
                        match = true;
                        break;
                    }
                }
                if (match) {
                    Address addr = d.getAddress();
                    ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(addr);
                    List<Reference> refList = new ArrayList<>();
                    while (refs.hasNext()) refList.add(refs.next());
                    println(String.format("String at %s: \"%s\" (xrefs: %d)", addr, sv.replace("\n", "\\n"), refList.size()));
                    for (Reference r : refList) {
                        Function fn = getFunctionContaining(r.getFromAddress());
                        if (fn != null) {
                            println(String.format("  -> used in %s @ %s (from %s)", fn.getName(), fn.getEntryPoint(), r.getFromAddress()));
                            decompiledFuncs.add(fn);
                        }
                    }
                }
            }
        }

        println(String.format("\n=== DECOMPILED FUNCTIONS (%d) ===", decompiledFuncs.size()));
        for (Function fn : decompiledFuncs) {
            DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
            if (res != null && res.decompileCompleted()) {
                println(String.format("\n--- FUNCTION %s @ %s ---", fn.getName(), fn.getEntryPoint()));
                String c = res.getDecompiledFunction().getC();
                println(c);
            }
        }
    }
}
