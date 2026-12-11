// Validate the bounded integer multiplier table used by the numeric formatter.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyDecimalMultipliers extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    @Override
    public void run() throws Exception {
        // The literal at 0x0802fd10 loads this base. The code at 0x0802fd06
        // masks an argument to 0..3, and the nonzero branch decrements it,
        // so the indexed word read at 0x0802fd16 reaches only entries 0..2.
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x27d98)));
        if (pointer != 0x080335e8L) {
            throw new IllegalStateException(String.format("Unexpected multiplier table pointer 0x%08x", pointer));
        }
        Address table = toAddr(pointer);
        int[] expected = {5, 25, 125};
        for (int i = 0; i < expected.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(table.add(i * 4L)));
            if (actual != expected[i]) {
                throw new IllegalStateException(String.format("Multiplier table[%d]=%d, expected %d", i, actual, expected[i]));
            }
        }
        Address end = table.add(11);
        Data existing = getDataAt(table);
        if (existing == null || !existing.isDefined() || existing.getLength() != 12) {
            clearListing(table, end);
            createData(table, new ArrayDataType(DWordDataType.dataType, 3, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(table);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Three DWORD multipliers (5, 25, 125), selected by bounded index 0..2 in numeric helper 0x0802fd00; the following data is not included.");
        println("Validated bounded DWORD multiplier table at 0x080335e8 (5, 25, 125); classified 12 bytes.");
    }
}
