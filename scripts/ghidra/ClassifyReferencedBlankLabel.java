// Validate the referenced nine-space, NUL-terminated label near "Save as".
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedBlankLabel extends GhidraScript {
    private boolean referencedBy(long address, long caller) {
        Function expected = getFunctionAt(toAddr(caller));
        if (expected == null) throw new IllegalStateException("Expected referencing function missing");
        for (Reference ref : getReferencesTo(toAddr(address))) {
            Function source = getFunctionContaining(ref.getFromAddress());
            if (source != null && source.getEntryPoint().equals(expected.getEntryPoint())) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        Address start = toAddr(0x080325c0L);
        for (int i = 0; i < 9; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != 0x20) {
                throw new IllegalStateException("Expected space in blank label at " + start.add(i));
            }
        }
        if (currentProgram.getMemory().getByte(start.add(9)) != 0) {
            throw new IllegalStateException("Expected NUL terminator at 0x080325c9");
        }
        if (!referencedBy(0x080325c0L, 0x0801b0c8L) ||
            !referencedBy(0x080325c8L, 0x0801bab8L)) {
            throw new IllegalStateException("Expected setting-routine references to blank-label start/interior are missing");
        }
        // Validate the neighboring known label and the next nonzero pointer boundary,
        // while leaving the intervening zero fields unclassified.
        byte[] previous = {'S','a','v','e',' ','a','s',0};
        Address prev = start.subtract(previous.length);
        for (int i = 0; i < previous.length; i++) {
            if (currentProgram.getMemory().getByte(prev.add(i)) != previous[i]) {
                throw new IllegalStateException("Expected preceding Save as string boundary");
            }
        }
        for (int i = 10; i < 20; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != 0) {
                throw new IllegalStateException("Expected unresolved zero field at " + start.add(i));
            }
        }
        long nextPointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(start.add(20)));
        if (nextPointer != 0x08029cd9L) {
            throw new IllegalStateException(String.format("Unexpected next pointer boundary 0x%08x", nextPointer));
        }

        Address end = start.add(9);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 10) {
            clearListing(start, end);
            createData(start, new ArrayDataType(ByteDataType.dataType, 10, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Referenced byte string of nine spaces plus NUL; FUN_0801b0c8 references its start and FUN_0801bab8 references its final space. Purpose of blank label unresolved. Following ten zero bytes are excluded.");
        println("Validated referenced nine-space blank label at 0x080325c0; ten following zero bytes remain unclassified.");
    }
}
