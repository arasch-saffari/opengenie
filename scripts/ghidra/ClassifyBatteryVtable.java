// Validate the battery-object vtable address point and its referenced methods.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyBatteryVtable extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean referencedFrom(long target, long instruction) {
        for (Reference ref : getReferencesTo(toAddr(target)))
            if (ref.getFromAddress().equals(toAddr(instruction))) return true;
        return false;
    }

    @Override public void run() throws Exception {
        long startAddress = 0x08031a3cL;
        long[] expected = {0, 0, 0x0801454dL, 0x08014551L};
        for (int i = 0; i < expected.length; i++) {
            long actual = word(startAddress + 4L * i);
            if (actual != expected[i]) throw new IllegalStateException(String.format("Battery vtable word %d mismatch: 0x%08x", i, actual));
        }
        if (!referencedFrom(0x08031a44L, 0x0801455eL))
            throw new IllegalStateException("Object initializer no longer references vtable address point 0x08031a44");
        if (getFunctionAt(toAddr(0x08014550L)) == null)
            throw new IllegalStateException("Second vtable method is not a recognized function entry");

        Address firstMethod = toAddr(0x0801454cL);
        Instruction existingInstruction = getInstructionAt(firstMethod);
        if (existingInstruction == null) {
            clearListing(firstMethod, firstMethod.add(1));
            disassemble(firstMethod);
            existingInstruction = getInstructionAt(firstMethod);
        }
        if (existingInstruction == null || !"BX".equalsIgnoreCase(existingInstruction.getMnemonicString()) || existingInstruction.getLength() != 2)
            throw new IllegalStateException("First vtable target does not decode as the expected 16-bit BX instruction");
        Function firstFunction = getFunctionAt(firstMethod);
        if (firstFunction == null) firstFunction = createFunction(firstMethod, "BatteryVtableNullMethod_0801454c");
        if (firstFunction == null || !firstFunction.getEntryPoint().equals(firstMethod))
            throw new IllegalStateException("Could not establish the vtable-rooted first method function");

        Address start = toAddr(startAddress);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 16) {
            clearListing(start, start.add(15));
            createData(start, new ArrayDataType(DWordDataType.dataType, 4, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Probable C++ vtable: two zero prefix words followed by Thumb method pointers 0x0801454d (one-instruction BX LR stub) and 0x08014551 (function 0x08014550). Initializer at 0x0801455c stores address point 0x08031a44. The Itanium-style prefix interpretation is ABI inference; the bytes, initializer reference and targets are checked.");
        println("Validated battery object vtable bytes, initializer reference, and both method targets at 0x08031a3c..0x08031a4b.");
    }
}
