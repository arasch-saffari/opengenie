// Validate the six-method vtable used by three related object constructors.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyPeripheralObjectVtable extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean referencedAt(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source))) return true;
        return false;
    }

    @Override public void run() throws Exception {
        long startAddress = 0x08033054L;
        long[] expected = {0, 0, 0x08026d15L, 0x0802692dL, 0x08026f29L,
                           0x08026931L, 0x08026ce1L, 0x08026eedL};
        for (int i = 0; i < expected.length; i++) {
            long slot = startAddress + 4L * i;
            long actual = word(slot);
            if (actual != expected[i]) throw new IllegalStateException(String.format("Peripheral-object vtable word %d mismatch: 0x%08x", i, actual));
            if (i >= 2) {
                if ((actual & 1) == 0) throw new IllegalStateException("Expected Thumb vtable pointer is even");
                Instruction target = getInstructionAt(toAddr(actual & ~1L));
                if (target == null) throw new IllegalStateException(String.format("Vtable target 0x%08x is not an instruction start", actual & ~1L));
            }
        }
        long[] roots = {0x08026ceaL, 0x08026ef6L, 0x08027132L};
        for (long root : roots)
            if (!referencedAt(0x0803305cL, root))
                throw new IllegalStateException(String.format("Missing constructor store reference at 0x%08x", root));

        Address start = toAddr(startAddress);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 32) {
            clearListing(start, start.add(31));
            createData(start, new ArrayDataType(DWordDataType.dataType, 8, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Probable constructor-rooted six-method C++ vtable: two zero prefix DWORDs and six verified Thumb pointers, all targeting decoded instruction starts. Three constructors at 0x08026cea, 0x08026ef6 and 0x08027132 store address point 0x0803305c. Exact object/class role and ABI prefix interpretation remain inferred; three preceding zero bytes are excluded.");
        println("Validated the six-method peripheral-object vtable and three constructor stores at 0x08033054..0x08033073.");
    }
}
