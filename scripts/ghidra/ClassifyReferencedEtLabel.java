// Validate the exact `E-T` label referenced by the UI builder.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedEtLabel extends GhidraScript {
    @Override public void run() throws Exception {
        Address start = toAddr(0x08033274L);
        byte[] expected = {'E','-','T',0};
        for (int i = 0; i < expected.length; i++)
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i])
                throw new IllegalStateException("E-T label byte mismatch at " + start.add(i));
        boolean found = false;
        for (Reference ref : getReferencesTo(start))
            if (ref.getFromAddress().equals(toAddr(0x0802984cL))) found = true;
        if (!found) throw new IllegalStateException("UI builder reference to E-T label is missing");
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(start, start.add(expected.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Referenced NUL-terminated `E-T` UI label. Instruction 0x0802984c loads its address through a literal. Eight preceding zero bytes remain unclassified.");
        println("Validated referenced four-byte `E-T\\0` label at 0x08033274..0x08033277.");
    }
}
