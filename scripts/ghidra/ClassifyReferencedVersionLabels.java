// Validate the two referenced version-like labels in the battery UI data.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedVersionLabels extends GhidraScript {
    private void classify(long address, byte[] bytes, long caller, String label) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++)
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i])
                throw new IllegalStateException(label + " byte mismatch at " + start.add(i));
        boolean found = false;
        for (Reference ref : getReferencesTo(start))
            if (ref.getFromAddress().equals(toAddr(caller))) found = true;
        if (!found) throw new IllegalStateException(String.format("Missing %s label reference from 0x%08x", label, caller));
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != bytes.length) {
            clearListing(start, start.add(bytes.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, bytes.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Referenced NUL-terminated version-like label `" + label + "`; exact bytes and caller reference checked. Three preceding zero bytes remain unclassified.");
    }

    @Override public void run() throws Exception {
        classify(0x08031d40L, new byte[]{'0','.','4',0}, 0x0801681aL, "0.4");
        classify(0x08031d44L, new byte[]{'2','.','5',0}, 0x08016824L, "2.5");
        println("Validated referenced `0.4\\0` and `2.5\\0` labels at 0x08031d40 and 0x08031d44.");
    }
}
