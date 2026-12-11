// Validate the two signed binary64 zero constants selected by the formatter.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifySignedZeroConstants extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address pointerLiteral = toAddr(0x0802adb4L);
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(pointerLiteral));
        if (pointer != 0x08033300L) {
            throw new IllegalStateException(String.format("Unexpected signed-zero table pointer 0x%08x", pointer));
        }

        // The helper selects entry 0 or 1 using sign << 3, then loads both
        // DWORD halves from the selected 8-byte binary64 value.
        boolean lowHalfRead = false;
        boolean highHalfRead = false;
        for (Reference ref : getReferencesTo(toAddr(0x08033300L))) {
            if (ref.getFromAddress().equals(toAddr(0x0802ac1cL))) lowHalfRead = true;
        }
        for (Reference ref : getReferencesTo(toAddr(0x08033304L))) {
            if (ref.getFromAddress().equals(toAddr(0x0802ac1cL))) highHalfRead = true;
        }
        if (!lowHalfRead || !highHalfRead) {
            throw new IllegalStateException("Expected paired DWORD reads from signed-zero table at 0x0802ac1c");
        }

        int[] expected = {0, 0, 0, 0x80000000};
        Address start = toAddr(0x08033300L);
        for (int i = 0; i < expected.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(start.add(i * 4L)));
            if (actual != Integer.toUnsignedLong(expected[i])) {
                throw new IllegalStateException(String.format("Signed-zero table DWORD[%d]=0x%08x", i, actual));
            }
        }
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 16) {
            clearListing(start, start.add(15));
            createData(start, new ArrayDataType(DWordDataType.dataType, 4, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Two binary64 signed-zero constants (+0.0, -0.0), selected by sign at 0x0802ac1c; represented as raw DWORDs. Three preceding zero bytes are alignment padding.");

        Address padding = start.subtract(3);
        for (int i = 0; i < 3; i++) {
            if (currentProgram.getMemory().getByte(padding.add(i)) != 0) {
                throw new IllegalStateException("Unexpected nonzero alignment byte at " + padding.add(i));
            }
        }
        Data padData = getDataAt(padding);
        if (padData == null || !padData.isDefined() || padData.getLength() != 3) {
            clearListing(padding, padding.add(2));
            createData(padding, new ArrayDataType(ghidra.program.model.data.ByteDataType.dataType, 3, 1));
        }
        println("Validated two bounded binary64 signed-zero constants at 0x08033300 and three alignment bytes.");
    }
}
