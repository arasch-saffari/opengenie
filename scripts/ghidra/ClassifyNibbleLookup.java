// Validate the bounded 16-entry byte lookup table used by FUN_08013350.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyNibbleLookup extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private void expectInstruction(long address, byte[] bytes) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i]) {
                throw new IllegalStateException("Instruction-byte mismatch at " + start.add(i));
            }
        }
    }

    @Override
    public void run() throws Exception {
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x0b398)));
        if (pointer != 0x08031984L) {
            throw new IllegalStateException(String.format("Unexpected lookup-table pointer 0x%08x", pointer));
        }
        // Disassembly at 0x08013386 compares the computed index to 15, and
        // 0x0801338c performs LDRB [base,index]. Confirm both opcodes.
        expectInstruction(0x08013386L, new byte[] {0x0f,0x28});
        expectInstruction(0x0801338cL, new byte[] {0x18,0x5c});
        int[] expected = {5,4,4,2,4,3,2,0,4,2,3,0,2,0,0,1};
        Address table = toAddr(pointer);
        for (int i = 0; i < expected.length; i++) {
            int actual = Byte.toUnsignedInt(currentProgram.getMemory().getByte(table.add(i)));
            if (actual != expected[i]) {
                throw new IllegalStateException(String.format("Lookup table[%d]=%d, expected %d", i, actual, expected[i]));
            }
        }
        Address end = table.add(expected.length - 1);
        Data existing = getDataAt(table);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(table, end);
            createData(table, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(table);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "16-entry byte lookup table; caller FUN_08013350 bounds its computed index to 0..15 before LDRB. Values verified; table semantics unresolved.");
        println("Validated bounded 16-byte lookup table at 0x08031984; adjacent eight zero bytes remain unclassified.");
    }
}
