// Ghidra headless script to decompile Reset_Handler, SystemInit, and scan STM32 peripherals
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class ExportFirmwareMap extends GhidraScript {
    // The address catalogue was recorded with a provisional 0x08020000 image base.
    // Rebase offsets from the assumed firmware base to the lowest loaded program address.
    private Address firmwareAddr(long catalogAddress) {
        long offset = catalogAddress - 0x08020000L;
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(currentProgram.getMinAddress().getOffset() + offset);
    }

    private Address resetVectorTarget() throws Exception {
        Address vectorBase = currentProgram.getMinAddress();
        long resetWord = Integer.toUnsignedLong(currentProgram.getMemory().getInt(vectorBase.add(4)));
        long resetAddress = resetWord & ~1L;
        if (resetWord == 0 || !currentProgram.getMemory().contains(toAddr(resetAddress))) {
            println(String.format("Reset vector 0x%08x is outside the loaded image", resetWord));
            return null;
        }
        println(String.format("Vector table at %s: initial_sp=0x%08x reset_vector=0x%08x reset_entry=%s",
            vectorBase, currentProgram.getMemory().getInt(vectorBase), resetWord, toAddr(resetAddress)));
        return toAddr(resetAddress);
    }

    private void decompileAt(DecompInterface decomp, long addrLong, String label) throws Exception {
        Address addr = firmwareAddr(addrLong);
        Function fn = getFunctionAt(addr);
        if (fn == null) fn = getFunctionContaining(addr);
        if (fn == null) {
            println(String.format("No function at 0x%08x (%s)", addrLong, label));
            return;
        }
        DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
        if (res != null && res.decompileCompleted()) {
            println(String.format("\n=== %s: %s @ %s ===", label, fn.getName(), fn.getEntryPoint()));
            String c = res.getDecompiledFunction().getC();
            println(c);
        }
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        println("=== FUNCTION COUNT ===");
        int count = 0;
        FunctionIterator fiter = currentProgram.getFunctionManager().getFunctions(true);
        while (fiter.hasNext()) { fiter.next(); count++; }
        println("Total functions discovered: " + count);

        // Read the actual vector word; do not rebase an absolute vector pointer as a catalogue offset.
        Address reset = resetVectorTarget();
        if (reset != null) {
            Function resetFunction = getFunctionContaining(reset);
            if (resetFunction == null) {
                disassemble(reset);
                resetFunction = createFunction(reset, "Reset_Handler");
            }
            if (resetFunction != null) {
                DecompileResults resetResult = decomp.decompileFunction(resetFunction, 30, monitor);
                println(String.format("\n=== Reset_Handler: %s @ %s ===", resetFunction.getName(), resetFunction.getEntryPoint()));
                if (resetResult != null && resetResult.decompileCompleted()) {
                    println(resetResult.getDecompiledFunction().getC());
                }
            }
        }

        // Scan Ghidra-defined data values and their references for peripheral-like constants; immediate values can be missed.
        println("\n=== PERIPHERAL LITERAL & INSTRUCTION SCAN ===");
        Map<String, Set<String>> periphFuncs = new TreeMap<>();
        DataIterator diter = currentProgram.getListing().getDefinedData(true);
        while (diter.hasNext()) {
            Data d = diter.next();
            Object v = d.getValue();
            if (v == null) continue;
            String s = v.toString();
            if (s.startsWith("0x400") || s.startsWith("0x500") || s.startsWith("0xe00")) {
                long addrVal;
                try {
                    addrVal = Long.parseUnsignedLong(s.substring(2), 16);
                } catch (Exception e) { continue; }
                String key = String.format("0x%08x", addrVal);
                for (Reference r : getReferencesTo(d.getAddress())) {
                    Function fn = getFunctionContaining(r.getFromAddress());
                    if (fn != null) {
                        periphFuncs.computeIfAbsent(key, k -> new TreeSet<>())
                            .add(fn.getName() + "@" + fn.getEntryPoint());
                    }
                }
            }
        }
        for (Map.Entry<String, Set<String>> e : periphFuncs.entrySet()) {
            println(String.format("  %s -> %s", e.getKey(), String.join(", ", e.getValue())));
        }
    }
}
