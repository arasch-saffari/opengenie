// Validate the literal pool used by the renderer at 0x080131e4.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyCrosscheckedLiteralPool extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean readAt(long target, long instruction) {
        for (Reference ref : getReferencesTo(toAddr(target))) {
            if (ref.getFromAddress().equals(toAddr(instruction)) && ref.getReferenceType().isRead()) return true;
        }
        return false;
    }

    @Override public void run() throws Exception {
        long startAddress = 0x08013304L;
        long[] values = {0x200097d0L, 0x200097dcL, 0x60010000L};
        long[][] uses = {{0x080131f6L, 0x0801326eL}, {0x08013204L, 0x0801325aL}, {0x0801323cL}};
        for (int i = 0; i < values.length; i++) {
            long slot = startAddress + i * 4;
            if (word(slot) != values[i]) throw new IllegalStateException(String.format("Literal mismatch at 0x%08x", slot));
            for (long use : uses[i]) if (!readAt(slot, use))
                throw new IllegalStateException(String.format("Missing literal load 0x%08x -> 0x%08x", use, slot));
        }
        Address start = toAddr(startAddress);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 12) {
            clearListing(start, start.add(11));
            createData(start, new ArrayDataType(DWordDataType.dataType, 3, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Three DWORD literals loaded by Crosschecked_80131e4: two SRAM addresses (0x200097d0 and 0x200097dc) and constant 0x60010000. The latter's runtime role is unresolved; exact instruction references are checked.");
        println("Validated three literal words and five reads at 0x08013304..0x0801330f.");
    }
}
