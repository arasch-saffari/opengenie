// Validate the special-value strings and extended decimal powers used by Newlib formatting.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyNewlibNumericData extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private void replaceWithArray(Address start, int count,
            ghidra.program.model.data.DataType element, String comment) throws Exception {
        int length = count * element.getLength();
        Address end = start.add(length - 1);
        if (!currentProgram.getMemory().contains(start) || !currentProgram.getMemory().contains(end)) {
            throw new IllegalStateException("Array outside loaded image: " + start + ".." + end);
        }
        Data existing = getDataAt(start);
        if (existing != null && existing.isDefined() && existing.getLength() == length) {
            CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
            if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
            return;
        }
        clearListing(start, end);
        createData(start, new ArrayDataType(element, count, element.getLength()));
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    private long wordAt(long offset) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(offset)));
    }

    @Override
    public void run() throws Exception {
        // Literal words in the Newlib formatter point to NaN, Infinity, and the
        // extended powers table. Validate these links before assigning semantics.
        if (wordAt(0x2662c) != 0x08033493L ||
            wordAt(0x26630) != 0x0803348aL ||
            wordAt(0x26640) != 0x080334f8L) {
            throw new IllegalStateException("Unexpected Newlib special-value or power-table pointers");
        }

        Address nan = toAddr(0x08033493L);
        byte[] nanBytes = new byte[] {'N', 'a', 'N', 0};
        for (int i = 0; i < nanBytes.length; i++) {
            if (currentProgram.getMemory().getByte(nan.add(i)) != nanBytes[i]) {
                throw new IllegalStateException("NaN string validation failed at " + nan.add(i));
            }
        }
        replaceWithArray(nan, nanBytes.length, ByteDataType.dataType,
            "Newlib floating-point special-value string \"NaN\\0\"; reached through a literal pointer in formatter 0x0802e320.");

        // The zero run is bounded by the validated NaN string and the separately
        // referenced double table. Its bytes are certain; its purpose is not.
        Address zeroRun = nan.add(4);
        for (int i = 0; i < 97; i++) {
            if (currentProgram.getMemory().getByte(zeroRun.add(i)) != 0) {
                throw new IllegalStateException("Expected zero in unresolved run at " + zeroRun.add(i));
            }
        }
        replaceWithArray(zeroRun, 97, ByteDataType.dataType,
            "97 zero bytes between the NaN string and the referenced extended decimal-power table; byte values verified, purpose unresolved (not assumed to be padding).");

        Address extendedPowers = toAddr(0x080334f8L);
        int[] exponents = {16, 32, 64, 128, 256};
        for (int i = 0; i < exponents.length; i++) {
            double actual = Double.longBitsToDouble(currentProgram.getMemory().getLong(extendedPowers.add((long)i * 8)));
            double expected = Math.pow(10.0, exponents[i]);
            if (Double.doubleToLongBits(actual) != Double.doubleToLongBits(expected)) {
                throw new IllegalStateException(String.format("extended pow10[%d] mismatch: %.17g != %.17g", i, actual, expected));
            }
        }
        replaceWithArray(extendedPowers, exponents.length, DoubleDataType.dataType,
            "Five IEEE-754 binary64 constants exactly 10^16, 10^32, 10^64, 10^128, 10^256; referenced by LDRD operations in formatter 0x0802e320.");
        println("Validated NaN string, 97-byte unresolved zero run, and five extended decimal powers (10^16..10^256)." );
    }
}
