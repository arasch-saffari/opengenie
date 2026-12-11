// Validate the bounded signed-halfword table used by the format parser.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyFormatModifierTable extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private void expect(long address, byte[] bytes) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i]) {
                throw new IllegalStateException("Instruction/boundary byte mismatch at " + start.add(i));
            }
        }
    }

    private byte[] le16(int value) {
        return new byte[] {(byte)value, (byte)(value >>> 8)};
    }

    @Override
    public void run() throws Exception {
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x28e4c)));
        if (pointer != 0x080335f4L) {
            throw new IllegalStateException(String.format("Unexpected format table pointer 0x%08x", pointer));
        }
        // Confirm the two signed indexed loads and every direct r9 initializer
        // found on paths leading to them. Table outputs remain within 1..16.
        expect(0x08030dceL, new byte[] {0x30,(byte)0xf9,0x19,(byte)0x90});
        expect(0x08030ddaL, new byte[] {0x30,(byte)0xf9,0x19,(byte)0x90});
        expect(0x0803075aL, new byte[] {0x00,0x23, (byte)0x99,0x46}); // zero then mov r9,r3
        expect(0x08030880L, new byte[] {(byte)0x4f,(byte)0xf0,0x10,0x09}); // r9=16
        expect(0x08030888L, new byte[] {(byte)0x4f,(byte)0xf0,0x00,0x09}); // r9=0
        expect(0x08030906L, new byte[] {(byte)0x4f,(byte)0xf0,0x08,0x09}); // r9=8
        expect(0x08030912L, new byte[] {(byte)0x4f,(byte)0xf0,0x0a,0x09}); // r9=10
        expect(0x08030d80L, new byte[] {(byte)0x4f,(byte)0xf0,0x10,0x09}); // r9=16
        expect(0x08030d90L, new byte[] {(byte)0x4f,(byte)0xf0,0x08,0x09}); // r9=8

        int[] values = new int[17];
        values[0] = 10;
        for (int i = 1; i < values.length; i++) values[i] = i;
        Address table = toAddr(pointer);
        for (int i = 0; i < values.length; i++) {
            int actual = currentProgram.getMemory().getShort(table.add((long)i * 2));
            if (actual != values[i]) {
                throw new IllegalStateException(String.format("format table[%d]=%d, expected %d", i, actual, values[i]));
            }
        }
        Address end = table.add(values.length * 2L - 1);
        if (currentProgram.getMemory().getByte(end.add(1)) != 'C' ||
            currentProgram.getMemory().getByte(end.add(2)) != 0) {
            throw new IllegalStateException("Expected separate C\\0 locale string immediately after the table");
        }
        Data existing = getDataAt(table);
        if (existing == null || !existing.isDefined() || existing.getLength() != values.length * 2) {
            clearListing(table, end);
            createData(table, new ArrayDataType(ShortDataType.dataType, values.length, 2));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(table);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "17 signed halfwords {10,1..16}; loaded with signed indexed LDRSH in FUN_08030738. Verified direct r9 initializers and lookup outputs keep indices in 0..16. Locale string C\\0 begins immediately after the table; table purpose remains partially interpreted as format-parser state.");
        Address cLocale = toAddr(0x08033616L);
        if (currentProgram.getMemory().getByte(cLocale) != 'C' ||
            currentProgram.getMemory().getByte(cLocale.add(1)) != 0) {
            throw new IllegalStateException("Expected C\\0 locale-name candidate after the table");
        }
        byte[] posix = {'P','O','S','I','X',0};
        for (int i = 0; i < posix.length; i++) {
            if (currentProgram.getMemory().getByte(cLocale.add(2 + i)) != posix[i]) {
                throw new IllegalStateException("Expected POSIX\\0 immediately after C\\0");
            }
        }
        Data cExisting = getDataAt(cLocale);
        if (cExisting == null || !cExisting.isDefined() || cExisting.getLength() != 2) {
            clearListing(cLocale, cLocale.add(1));
            createData(cLocale, new ArrayDataType(ByteDataType.dataType, 2, 1));
        }
        CodeUnit cUnit = currentProgram.getListing().getCodeUnitAt(cLocale);
        if (cUnit != null) cUnit.setComment(CodeUnit.PRE_COMMENT,
            "ASCII locale-name candidate `C\\0` immediately before the separately defined `POSIX\\0`; no direct use reference established.");
        println("Validated bounded 17-entry format table and adjacent C\\0 locale-name candidate.");
    }
}
