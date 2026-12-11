// Classify pointer- and content-validated libc locale and decimal conversion tables.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyLocaleAndPow10 extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private void defineArray(Address start, int count, ghidra.program.model.data.DataType element, String comment) throws Exception {
        Address end = start.add((long) count * element.getLength() - 1);
        if (!currentProgram.getMemory().contains(start) || !currentProgram.getMemory().contains(end)) {
            throw new IllegalStateException("Table range is outside loaded image: " + start + ".." + end);
        }
        Data data = getDataAt(start);
        int length = count * element.getLength();
        if (data != null && data.isDefined()) {
            if (data.getLength() != length) throw new IllegalStateException(String.format("Existing data at %s has length %d, expected %d", start, data.getLength(), length));
        } else {
            createData(start, new ArrayDataType(element, count, element.getLength()));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        // Decimal-power table is selected by an indexed LDRD path in the
        // formatter at 0x0802e320. Its literal at file offset 0x2663c points
        // to the table, and its 25 doubles exactly equal 10^0 through 10^24.
        Address powLiteral = fileOffset(0x2663c);
        long powAddress = Integer.toUnsignedLong(currentProgram.getMemory().getInt(powLiteral));
        Address powTable = toAddr(powAddress);
        if (powAddress != 0x08033520L) throw new IllegalStateException(String.format("Unexpected pow10 pointer 0x%08x", powAddress));
        for (int i = 0; i < 25; i++) {
            double actual = Double.longBitsToDouble(currentProgram.getMemory().getLong(powTable.add((long) i * 8)));
            double expected = Math.pow(10.0, i);
            if (Double.doubleToLongBits(actual) != Double.doubleToLongBits(expected)) {
                throw new IllegalStateException(String.format("pow10[%d] mismatch: %.17g != %.17g", i, actual, expected));
            }
        }
        defineArray(powTable, 25, DoubleDataType.dataType,
            "25 IEEE-754 binary64 constants, exactly 10^0..10^24; indexed by the numeric formatter at 0x0802e320.");

        // Initialized RAM-image globals point to a locale decimal separator
        // and to the adjacent 257-byte character-class table.
        long separatorPointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x341fc)));
        long ctypePointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x341f8)));
        Address separator = toAddr(separatorPointer);
        Address ctype = toAddr(ctypePointer);
        if (separatorPointer != 0x0803361eL || ctypePointer != 0x08033620L ||
            currentProgram.getMemory().getByte(separator) != (byte)'.' ||
            currentProgram.getMemory().getByte(separator.add(1)) != 0 ||
            !ctype.equals(separator.add(2))) {
            throw new IllegalStateException(String.format("Unexpected locale pointer map: decimal=0x%08x ctype=0x%08x", separatorPointer, ctypePointer));
        }
        defineArray(separator, 2, ByteDataType.dataType, "Locale decimal separator string: \".\" followed by NUL; pointer stored in initialized RAM image.");
        defineArray(ctype, 257, ByteDataType.dataType,
            "257-byte libc character-class table candidate (Newlib-compatible layout); pointer stored in initialized RAM image. Exact flag semantics not yet decoded.");

        Address alignment = ctype.add(257);
        for (int i = 0; i < 3; i++) {
            if (currentProgram.getMemory().getByte(alignment.add(i)) != 0) {
                throw new IllegalStateException("Expected zero alignment byte after 257-byte character-class table at " + alignment.add(i));
            }
        }
        defineArray(alignment, 3, ByteDataType.dataType, "Three zero bytes aligning the next Thumb code at 0x08033724.");
        println("Validated and classified 25 pow10 doubles (200 bytes), locale decimal separator (2 bytes), 257-byte character-class table, and three zero alignment bytes.");
    }
}
