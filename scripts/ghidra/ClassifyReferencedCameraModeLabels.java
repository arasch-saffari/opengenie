// Validate the exact `On` and `HDR` camera-mode labels and their callers.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedCameraModeLabels extends GhidraScript {
    private void classify(long address, byte[] bytes, long[] callers, String label) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++)
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i])
                throw new IllegalStateException(label + " bytes mismatch at " + start.add(i));
        for (long caller : callers) {
            boolean found = false;
            for (Reference ref : getReferencesTo(start))
                if (ref.getFromAddress().equals(toAddr(caller))) found = true;
            if (!found) throw new IllegalStateException(String.format("Missing %s reference from 0x%08x", label, caller));
        }
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != bytes.length) {
            clearListing(start, start.add(bytes.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, bytes.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "NUL-terminated camera-mode label `" + label + "`, validated from its exact caller reference(s). Adjacent zero bytes are excluded.");
    }

    @Override public void run() throws Exception {
        classify(0x08031b58L, new byte[]{'O','n',0}, new long[]{0x0801551cL,0x0801699aL,0x0801c1b6L}, "On");
        classify(0x08031b5cL, new byte[]{'H','D','R',0}, new long[]{0x080155b6L}, "HDR");
        classify(0x08031cd0L, new byte[]{'M','o','d','e',0}, new long[]{0x08015f9cL,0x08016dfeL}, "Mode");
        println("Validated caller-referenced `On\\0`, `HDR\\0`, and `Mode\\0` labels at 0x08031b58, 0x08031b5c, and 0x08031cd0; surrounding zero bytes remain unclassified.");
    }
}
