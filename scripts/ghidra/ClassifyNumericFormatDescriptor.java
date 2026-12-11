// Validate the four-word floating-point formatting descriptor used by FUN_0802cc14.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyNumericFormatDescriptor extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean referencedFrom(long target, long instruction) {
        for (Reference ref : getReferencesTo(toAddr(target))) {
            if (ref.getFromAddress().equals(toAddr(instruction))) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        long[] slots = {0x0802d430L,0x0802d434L,0x0802d438L,0x0802d43cL};
        long[] values = {0x080333eaL,0x7fefffffL,0x080333daL,0x080333deL};
        for (int i = 0; i < slots.length; i++) {
            if (word(slots[i]) != values[i]) {
                throw new IllegalStateException(String.format("Numeric format descriptor slot %d mismatch: 0x%08x", i, word(slots[i])));
            }
        }
        long[][] uses = {{0x0802d1a6L},{0x0802d308L,0x0802d318L},{0x0802d33cL},{0x0802d33eL}};
        for (int i = 0; i < slots.length; i++) {
            for (long use : uses[i]) {
                if (!referencedFrom(slots[i], use)) {
                    throw new IllegalStateException(String.format("Missing numeric descriptor read 0x%08x -> 0x%08x", use, slots[i]));
                }
            }
        }
        Address start = toAddr(0x0802d430L);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 16) {
            clearListing(start, start.add(15));
            createData(start, new ArrayDataType(DWordDataType.dataType, 4, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Four-field numeric formatting descriptor: uppercase hexadecimal digit table pointer; binary64 maximum-finite high word 0x7fefffff; `INF` and `inf` string pointers. Every slot is loaded by the formatter at the checked instruction sites.");
        println("Validated all four fields and five code reads for numeric format descriptor at 0x0802d430..0x0802d43f.");
    }
}
