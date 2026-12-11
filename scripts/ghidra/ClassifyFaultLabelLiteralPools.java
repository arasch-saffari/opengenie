// Validate the text pointers loaded by the smaller vector fault handlers.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyFaultLabelLiteralPools extends GhidraScript {
    private static final long LOG_HELPER = 0x0802ba1cL;
    private static final class Entry {
        final long slot, load, target, pad;
        final String text;
        Entry(long slot, long load, long target, long pad, String text) {
            this.slot = slot; this.load = load; this.target = target; this.pad = pad; this.text = text;
        }
    }
    private static final Entry[] ENTRIES = {
        new Entry(0x08021d14L, 0x08021cfaL, 0x08032ad0L, 0, "Hard fault ASM handler\r"),
        new Entry(0x08021d24L, 0x08021d1aL, 0x08032ae8L, 0x08021d22L, "Memory management fault\r"),
        new Entry(0x08021d34L, 0x08021d2aL, 0x08032ac4L, 0x08021d32L, "Bus fault\r"),
        new Entry(0x08021d44L, 0x08021d3aL, 0x08032b04L, 0x08021d42L, "Usage fault\r")
    };

    private boolean readReference(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }
    private boolean callToLogger(Instruction load) {
        Instruction next = getInstructionAt(load.getAddress().add(load.getLength()));
        return next != null && "BL".equalsIgnoreCase(next.getMnemonicString()) && next.getFlows().length == 1 &&
            next.getFlows()[0].equals(toAddr(LOG_HELPER));
    }
    private void typeWord(long address, long value) throws Exception {
        if (Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address))) != value)
            throw new IllegalStateException(String.format("Fault-label pointer mismatch at 0x%08x", address));
        Data existing = getDataAt(toAddr(address));
        if (existing == null || !existing.isDefined() || existing.getLength() != 4) {
            clearListing(toAddr(address), toAddr(address + 3));
            createData(toAddr(address), DWordDataType.dataType);
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(toAddr(address));
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "LDR-referenced fault-label pointer, followed by a call to the shared handler logger. Exact pointer target and target text bytes are checked by ClassifyFaultLabelLiteralPools.java.");
    }
    private Instruction decode(long address, String mnemonic) throws Exception {
        Address at = toAddr(address);
        Instruction instruction = getInstructionAt(at);
        if (instruction == null) { disassemble(at); instruction = getInstructionAt(at); }
        if (instruction == null || !mnemonic.equalsIgnoreCase(instruction.getMnemonicString()) || instruction.getLength() != 2)
            throw new IllegalStateException(String.format("Unexpected instruction at 0x%08x", address));
        return instruction;
    }
    @Override public void run() throws Exception {
        int nops = 0;
        for (Entry entry : ENTRIES) {
            byte[] expected = (entry.text + "\0").getBytes("US-ASCII");
            for (int i = 0; i < expected.length; i++)
                if (currentProgram.getMemory().getByte(toAddr(entry.target + i)) != expected[i])
                    throw new IllegalStateException(String.format("Fault-label text mismatch at 0x%08x", entry.target + i));
            if (!readReference(entry.slot, entry.load))
                throw new IllegalStateException(String.format("Missing handler LDR 0x%08x -> pool 0x%08x", entry.load, entry.slot));
            Instruction load = getInstructionAt(toAddr(entry.load));
            if (load == null || !"LDR".equalsIgnoreCase(load.getMnemonicString()) || !callToLogger(load))
                throw new IllegalStateException(String.format("Missing LDR/logger path at 0x%08x", entry.load));
            typeWord(entry.slot, entry.target);
            if (entry.pad != 0) {
                Instruction nop = decode(entry.pad, "NOP");
                CodeUnit unit = currentProgram.getListing().getCodeUnitAt(nop.getAddress());
                if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
                    "NOP before the word-aligned, LDR-referenced fault-label literal pool; instruction and pool alignment are independently verified.");
                nops++;
            }
        }

        Instruction orphanReturn = decode(0x08021d12L, "POP");
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(orphanReturn.getAddress());
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Return-shaped Thumb instruction immediately before the Hard fault ASM handler literal pool. The preceding path tail-branches away; no direct entry root to this POP is known. Code-shaped candidate only; boundary/reachability remain unresolved.");
        println(String.format("Validated four fault-handler label pointers and logger calls; classified %d pool-alignment NOPs and decoded one unrooted POP candidate.", nops));
    }
}
