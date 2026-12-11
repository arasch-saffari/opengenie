// Validate two adjacent Thumb function-pointer values used by object setup routines.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ClassifyObjectFunctionPointers extends GhidraScript {
    private long wordAt(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean referencedBy(long slot, long caller) {
        Function expectedSource = getFunctionAt(toAddr(caller));
        if (expectedSource == null) throw new IllegalStateException("Expected object setup routine missing");
        for (Reference ref : getReferencesTo(toAddr(slot))) {
            Function source = getFunctionContaining(ref.getFromAddress());
            if (source != null && source.getEntryPoint().equals(expectedSource.getEntryPoint())) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        long[] slots = {0x08033028L, 0x0803302cL};
        long[] pointers = {0x08026375L, 0x080265a5L};
        for (int i = 0; i < slots.length; i++) {
            long actual = wordAt(slots[i]);
            if (actual != pointers[i] || (actual & 1) == 0) {
                throw new IllegalStateException(String.format("Unexpected Thumb pointer at 0x%08x: 0x%08x", slots[i], actual));
            }
            if (getFunctionAt(toAddr(actual & ~1L)) == null) {
                throw new IllegalStateException(String.format("Pointer target 0x%08x is not a function entry", actual & ~1L));
            }
        }
        if (!referencedBy(0x08033028L, 0x0802641cL) || !referencedBy(0x08033028L, 0x08026434L)) {
            throw new IllegalStateException("Expected object setup references to pointer data at 0x08033028 were not found");
        }

        Address start = toAddr(slots[0]);
        Address end = start.add(7);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 8) {
            clearListing(start, end);
            createData(start, new ArrayDataType(DWordDataType.dataType, 2, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Two verified odd Thumb function pointers stored at 0x08033028/0x0803302c; targets are function entries 0x08026374/0x080265a4. Object setup routines 0x0802641c and 0x08026434 reference the first slot. Wider table extent and slot semantics unresolved.");
        println("Validated two Thumb function-pointer DWORDs at 0x08033028..0x0803302f; surrounding zeros excluded.");
    }
}
