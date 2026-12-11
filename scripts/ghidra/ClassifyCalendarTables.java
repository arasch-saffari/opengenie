// Validate the month/day lookup block used by the firmware's time conversion routines.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyCalendarTables extends GhidraScript {
    private static final long START = 0x08033344L;
    private static final long MONTH_START = 0x08033314L;
    private static final int[] MONTH_LENGTHS = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    private static final int[] WORDS = {
        0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334,
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
        31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };

    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private boolean hasReferenceTo(Address target) {
        for (Reference ref : getReferencesTo(target)) {
            if (ref.getFromAddress().compareTo(target) < 0) return true;
        }
        return false;
    }

    private void defineDwordArray(Address start, int count, String comment) throws Exception {
        Address end = start.add((long)count * 4 - 1);
        int length = count * 4;
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(DWordDataType.dataType, count, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        Address start = toAddr(START);
        Address monthStart = toAddr(MONTH_START);
        Address offsets = toAddr(0x08033344L);
        Address commonMonths = toAddr(0x08033374L);
        Address leapMonths = toAddr(0x080333a4L);

        if (Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x23618))) != MONTH_START ||
            !hasReferenceTo(monthStart) || !hasReferenceTo(offsets) ||
            !hasReferenceTo(commonMonths) || !hasReferenceTo(leapMonths)) {
            throw new IllegalStateException("Expected code references to calendar table bases/elements were not found");
        }
        for (int i = 0; i < MONTH_LENGTHS.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(monthStart.add((long)i * 4)));
            if (actual != MONTH_LENGTHS[i]) {
                throw new IllegalStateException(String.format("Month-length word[%d] mismatch: %d != %d", i, actual, MONTH_LENGTHS[i]));
            }
        }
        for (int i = 0; i < WORDS.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(start.add((long)i * 4)));
            if (actual != WORDS[i]) {
                throw new IllegalStateException(String.format("Calendar table word[%d] mismatch: %d != %d", i, actual, WORDS[i]));
            }
        }

        defineDwordArray(monthStart, MONTH_LENGTHS.length,
            "12 month lengths [31,28,31,30,31,30,31,31,30,31,30,31], referenced by calendar normalization code; duplicate common-year layout also follows the day-offset table.");
        defineDwordArray(start, WORDS.length,
            "36 validated calendar words used by time conversion: 12 common-year day offsets, 12 common-year month lengths, and 12 leap-year month lengths. Direct/indexed code references reach these regions; byte values verified against their calendar pattern.");
        println("Validated and classified 192 calendar-table bytes: month lengths, common-year offsets, common-year month lengths, and leap-year month lengths.");
    }
}
