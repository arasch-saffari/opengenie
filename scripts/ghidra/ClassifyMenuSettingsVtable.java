// Validate the menu/settings object's seven-entry C++ vtable address point.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyMenuSettingsVtable extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    @Override public void run() throws Exception {
        long startAddress = 0x08031f30L;
        long[] expected = {0, 0, 0x08029cd9L, 0x08017951L, 0x08017855L,
                           0x080174bdL, 0x080173ddL, 0x0801791dL, 0x08029aadL};
        for (int i = 0; i < expected.length; i++) {
            long actual = word(startAddress + 4L * i);
            if (actual != expected[i]) throw new IllegalStateException(String.format("Menu/settings vtable word %d mismatch: 0x%08x", i, actual));
        }
        boolean initializerReference = false;
        for (Reference ref : getReferencesTo(toAddr(0x08031f38L)))
            if (ref.getFromAddress().equals(toAddr(0x08017e26L))) initializerReference = true;
        if (!initializerReference) throw new IllegalStateException("Constructor no longer stores the vtable address point at 0x08031f38");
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
            "Probable C++ vtable: two zero prefix DWORDs and seven verified odd Thumb method pointers. Constructor code at 0x08017e18 stores address point 0x08031f38 into its object. Every pointer target matches a Ghidra instruction start; four are not currently separate function entries. The common ABI prefix interpretation remains inferred. Three preceding zero bytes are excluded as unresolved padding.");
        println("Validated the 36-byte menu/settings vtable and constructor reference at 0x08031f30..0x08031f53.");
    }
}
