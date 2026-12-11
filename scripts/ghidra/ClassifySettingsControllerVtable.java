// Validate the second settings-controller vtable address point.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifySettingsControllerVtable extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    @Override public void run() throws Exception {
        long startAddress = 0x08031f70L;
        long[] expected = {0, 0, 0x08017e79L, 0x08017e71L, 0x08017e75L,
                           0x08017f39L, 0x08017e7dL, 0x08018179L, 0x08017e75L};
        for (int i = 0; i < expected.length; i++) {
            long actual = word(startAddress + 4L * i);
            if (actual != expected[i]) throw new IllegalStateException(String.format("Settings-controller vtable word %d mismatch: 0x%08x", i, actual));
        }
        boolean initializerReference = false;
        for (Reference ref : getReferencesTo(toAddr(0x08031f78L)))
            if (ref.getFromAddress().equals(toAddr(0x0802a4e0L))) initializerReference = true;
        if (!initializerReference) throw new IllegalStateException("Constructor no longer stores vtable address point 0x08031f78");
        for (int i = 0; i < 7; i++) {
            long target = expected[i + 2] & ~1L;
            Instruction instruction = getInstructionAt(toAddr(target));
            if (instruction == null) throw new IllegalStateException(String.format("Vtable target 0x%08x is not an instruction start", target));
        }
        Address start = toAddr(startAddress);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 36) {
            clearListing(start, start.add(35));
            createData(start, new ArrayDataType(DWordDataType.dataType, 9, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Probable C++ settings-controller vtable: two zero prefix DWORDs and seven Thumb method pointers. Constructor at 0x0802a4d8 stores address point 0x08031f78 into an object. All seven targets are decoded instruction starts; four are not separate function entries and one slot is repeated. The ABI-prefix interpretation remains inferred. Three preceding zero bytes are excluded.");
        println("Validated the 36-byte settings-controller vtable and constructor reference at 0x08031f70..0x08031f93.");
    }
}
