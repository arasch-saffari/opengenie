// Validate status strings and callback pairs; recover referenced callback code and a Thumb function candidate.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyDateStatusDispatch extends GhidraScript {
    private static final long[][] ZERO_RUNS = {
        {0x08032f75L, 11}, {0x08032f88L, 8},
        {0x08032f9dL, 3}, {0x08032fa0L, 8}
    };

    private void define(Address start, int count, ghidra.program.model.data.DataType element,
            String comment) throws Exception {
        int length = count * element.getLength();
        Address end = start.add(length - 1);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(element, count, element.getLength()));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    private boolean referenced(long target) {
        return getReferencesTo(toAddr(target)).length > 0;
    }

    private Function seedFunction(long entryValue, String name, int expectedBytes) throws Exception {
        Address entry = toAddr(entryValue);
        Function fn = getFunctionAt(entry);
        if (fn == null) {
            Instruction instruction = getInstructionAt(entry);
            if (instruction == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble candidate entry " + entry);
            fn = createFunction(entry, name);
        }
        if (fn == null || fn.getBody().getNumAddresses() != expectedBytes) {
            throw new IllegalStateException("Unexpected candidate function body at " + entry + ": " +
                (fn == null ? "not created" : fn.getBody().getNumAddresses() + " bytes"));
        }
        return fn;
    }

    private void seedNop(long address) throws Exception {
        Address at = toAddr(address);
        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(at)) != 0xbf00) {
            throw new IllegalStateException("Expected 16-bit NOP at " + at);
        }
        if (getInstructionAt(at) == null && !disassemble(at)) throw new IllegalStateException("Could not decode boundary NOP at " + at);
        Instruction ins = getInstructionAt(at);
        if (ins == null || !"nop".equalsIgnoreCase(ins.getMnemonicString()) || ins.getLength() != 2) {
            throw new IllegalStateException("Boundary NOP decode mismatch at " + at);
        }
    }

    @Override
    public void run() throws Exception {
        Address fail = toAddr(0x08032f70L);
        Address date = toAddr(0x08032f98L);
        byte[] failText = {'F','A','I','L',0};
        byte[] dateText = {'D','a','t','e',0};
        if (!referenced(0x08032f70L) || !referenced(0x08032f80L) ||
            !referenced(0x08032f90L) || !referenced(0x08032f98L)) {
            throw new IllegalStateException("Status-string or callback-table references are missing");
        }
        for (int i = 0; i < failText.length; i++) {
            if (currentProgram.getMemory().getByte(fail.add(i)) != failText[i] ||
                currentProgram.getMemory().getByte(date.add(i)) != dateText[i]) {
                throw new IllegalStateException("FAIL/Date string bytes failed validation");
            }
        }

        long[] slots = {0x08032f80L, 0x08032f84L, 0x08032f90L, 0x08032f94L};
        long[] values = {0x08024651L, 0x0802464dL, 0x08024725L, 0x08024721L};
        for (int i = 0; i < slots.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(slots[i])));
            if (actual != values[i] || (actual & 1) == 0) {
                throw new IllegalStateException(String.format("Callback slot 0x%08x mismatch: 0x%08x", slots[i], actual));
            }
        }
        if (getInstructionAt(toAddr(0x08024650L)) == null) {
            throw new IllegalStateException("Existing callback target 0x08024650 is not an instruction start");
        }

        for (long[] run : ZERO_RUNS) {
            Address start = toAddr(run[0]);
            for (int i = 0; i < (int)run[1]; i++) {
                if (currentProgram.getMemory().getByte(start.add(i)) != 0) {
                    throw new IllegalStateException("Unexpected nonzero status-metadata byte at " + start.add(i));
                }
            }
            define(start, (int)run[1], ByteDataType.dataType,
                "Verified zero bytes in status/callback metadata; exact field meaning is unresolved.");
        }
        define(fail, failText.length, ByteDataType.dataType,
            "Referenced status string `FAIL\\0`.");
        define(date, dateText.length, ByteDataType.dataType,
            "Referenced status/type string `Date\\0`.");
        define(toAddr(0x08032f80L), 2, DWordDataType.dataType,
            "Two odd Thumb callback pointers: 0x08024651 and 0x0802464d.");
        define(toAddr(0x08032f90L), 2, DWordDataType.dataType,
            "Two odd Thumb callback pointers: 0x08024725 and 0x08024721.");

        seedFunction(0x0802464cL, "NullReturnCallback_0802464c", 4);
        seedFunction(0x08024720L, "NullReturnCallback_08024720", 4);
        seedFunction(0x08024724L, "StatusRecordCallback_08024724", 52);
        seedNop(0x0802464aL);
        println("Validated FAIL/Date strings, two callback pairs, zero fields, two 4-byte null-return callbacks, and a 52-byte status callback candidate.");
    }
}
