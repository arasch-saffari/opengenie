// Validate the embedded Newlib floating-point special-value strings.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyNewlibSpecialStrings extends GhidraScript {
    private long wordAt(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private void typeBytes(long address, byte[] expected, String comment) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < expected.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i]) {
                throw new IllegalStateException("Newlib string byte mismatch at " + start.add(i));
            }
        }
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(start, start.add(expected.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        if (wordAt(0x0802ba0cL) != 0x080333d8L ||
            wordAt(0x0802bf80L) != 0x080333daL ||
            wordAt(0x0802caa4L) != 0x080333e2L ||
            wordAt(0x0802caa8L) != 0x080333e6L ||
            wordAt(0x0802df88L) != 0x080333e2L ||
            wordAt(0x0802df8cL) != 0x080333e6L) {
            throw new IllegalStateException("Unexpected Newlib special-string pointer values");
        }

        typeBytes(0x080333d8L, new byte[] {0x0a}, "Line-feed control byte at the start of the Newlib floating-point special-value string block.");
        typeBytes(0x080333d9L, new byte[] {0}, "Referenced empty-string terminator separating the line-feed byte from the Newlib special-value strings.");
        typeBytes(0x080333daL, new byte[] {'I','N','F',0}, "NUL-terminated uppercase infinity abbreviation; one caller references the `NF` interior substring.");
        typeBytes(0x080333deL, new byte[] {'i','n','f',0}, "NUL-terminated lowercase infinity abbreviation adjacent to Newlib special-value strings.");
        typeBytes(0x080333e2L, new byte[] {'N','A','N',0}, "Referenced NUL-terminated uppercase NaN abbreviation.");
        typeBytes(0x080333e6L, new byte[] {'n','a','n',0}, "Referenced NUL-terminated lowercase NaN abbreviation.");
        println("Validated six Newlib special-value string/control bytes at 0x080333d8..0x080333e9.");
    }
}
