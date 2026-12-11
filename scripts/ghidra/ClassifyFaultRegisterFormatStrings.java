// Classify strings passed from the vector fault handler to its register printer.
// @category OpenGenie

import java.nio.charset.StandardCharsets;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyFaultRegisterFormatStrings extends GhidraScript {
    private static final long POOL_START = 0x08021c80L;
    private static final long PRINTER = 0x0802b92cL;

    private static final class Entry {
        final long slot, load, target;
        final String text;
        Entry(long slot, long load, long target, String text) { this.slot = slot; this.load = load; this.target = target; this.text = text; }
    }

    private static final Entry[] ENTRIES = {
        new Entry(0x08021c98L, 0x08021bfeL, 0x08032b58L, "R0 = %x\n"),
        new Entry(0x08021c9cL, 0x08021c08L, 0x08032b64L, "R1 = %x\n"),
        new Entry(0x08021ca0L, 0x08021c10L, 0x08032b70L, "R2 = %x\n"),
        new Entry(0x08021ca4L, 0x08021c18L, 0x08032b7cL, "R3 = %x\n"),
        new Entry(0x08021ca8L, 0x08021c20L, 0x08032b88L, "R12 = %x\n"),
        new Entry(0x08021cacL, 0x08021c2aL, 0x08032b94L, "LR [R14] = %x  subroutine call return address\n"),
        new Entry(0x08021cb0L, 0x08021c34L, 0x08032bc4L, "PC [R15] = %x  program counter\n"),
        new Entry(0x08021cb4L, 0x08021c3cL, 0x08032be4L, "PSR = %x\n"),
        new Entry(0x08021cbcL, 0x08021c44L, 0x08032bf0L, "BFAR = %x\n"),
        new Entry(0x08021cc4L, 0x08021c4eL, 0x08032bfcL, "CFSR = %x\n"),
        new Entry(0x08021cccL, 0x08021c58L, 0x08032c08L, "HFSR = %x\n"),
        new Entry(0x08021cd4L, 0x08021c62L, 0x08032c14L, "DFSR = %x\n"),
        new Entry(0x08021cdcL, 0x08021c6cL, 0x08032c20L, "AFSR = %x\n"),
        new Entry(0x08021ce4L, 0x08021c76L, 0x08032c2cL, "SCB_SHCSR = %x\n")
    };

    private byte[] nulTerminated(String text) {
        byte[] raw = text.getBytes(StandardCharsets.US_ASCII);
        byte[] result = new byte[raw.length + 1];
        System.arraycopy(raw, 0, result, 0, raw.length);
        return result;
    }

    private boolean readReference(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }

    private boolean reachesFormatterCall(Instruction load) {
        Address next = load.getAddress().add(load.getLength());
        for (int i = 0; i < 4; i++) {
            Instruction instruction = getInstructionAt(next);
            if (instruction == null) return false;
            if ("BL".equalsIgnoreCase(instruction.getMnemonicString()))
                return instruction.getFlows().length == 1 && instruction.getFlows()[0].equals(toAddr(PRINTER));
            String mnemonic = instruction.getMnemonicString().toUpperCase();
            if (mnemonic.startsWith("B") || mnemonic.startsWith("POP") || mnemonic.startsWith("BX")) return false;
            next = instruction.getAddress().add(instruction.getLength());
        }
        return false;
    }

    private void typeBytes(long address, byte[] bytes, String comment) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++)
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i])
                throw new IllegalStateException(String.format("Byte mismatch at 0x%08x", address + i));
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != bytes.length) {
            clearListing(start, start.add(bytes.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, bytes.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override public void run() throws Exception {
        Data pool = getDataAt(toAddr(POOL_START));
        if (pool == null || !pool.isDefined() || pool.getLength() != 120)
            throw new IllegalStateException("Expected the previously bounded 30-word fault-handler literal pool");

        long[] targets = new long[ENTRIES.length];
        for (int i = 0; i < ENTRIES.length; i++) {
            Entry entry = ENTRIES[i];
            long value = Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(entry.slot)));
            targets[i] = value;
            if (value != entry.target)
                throw new IllegalStateException(String.format("Literal pool target mismatch at 0x%08x: 0x%08x", entry.slot, value));
            if (!readReference(entry.slot, entry.load))
                throw new IllegalStateException(String.format("Missing handler LDR 0x%08x -> pool slot 0x%08x", entry.load, entry.slot));
            Instruction load = getInstructionAt(toAddr(entry.load));
            if (load == null || !"LDR".equalsIgnoreCase(load.getMnemonicString()) || !reachesFormatterCall(load))
                throw new IllegalStateException(String.format("Expected literal-load/formatter-call path at 0x%08x", entry.load));
            typeBytes(value, nulTerminated(entry.text),
                "Exact NUL-terminated fault-register format string. Its pointer is loaded from the bounded handler pool, then passed to the shared formatter at 0x0802b92c with the corresponding register value.");
        }

        int paddingBytes = 0;
        for (int i = 0; i + 1 < ENTRIES.length; i++) {
            long start = targets[i] + nulTerminated(ENTRIES[i].text).length;
            long next = targets[i + 1];
            if (start > next) throw new IllegalStateException("Fault format string ranges overlap");
            int length = (int)(next - start);
            if (length == 0) continue;
            if ((next & 3) != 0) throw new IllegalStateException("Next fault format string is not word-aligned");
            typeBytes(start, new byte[length],
                "Zero-valued separator/alignment bytes between individually referenced fault-register strings. Their alignment role is inferred from exact terminators and the next word-aligned literal target.");
            paddingBytes += length;
        }
        println(String.format("Validated %d fault-register/status format strings through 14 literal loads and formatter calls; typed %d zero separator/alignment bytes.", ENTRIES.length, paddingBytes));
    }

}
