// Validate parser identifiers and their adjacent callback-pointer pairs.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class ClassifyIdentifierDispatchData extends GhidraScript {
    private static final long[][] ZERO_RUNS = {
        {0x0803327eL, 2}, {0x08033285L, 3}, {0x0803328dL, 3},
        {0x08033290L, 8}, {0x080332a0L, 8}, {0x080332b0L, 8}
    };

    private void define(Address start, int count, ghidra.program.model.data.DataType element,
            String comment) throws Exception {
        int length = count * element.getLength();
        Address end = start.add(length - 1);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(element, count, element.getLength()));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    private boolean hasReferenceTo(long address) {
        return getReferencesTo(toAddr(address)).length > 0;
    }

    private void validateAndSeedStub(long pointer, long nextEntry, String name) throws Exception {
        if ((pointer & 1) == 0) throw new IllegalStateException("Expected Thumb bit in callback pointer " + Long.toHexString(pointer));
        Address entry = toAddr(pointer & ~1L);
        if (currentProgram.getMemory().getInt(entry) != 0x47702000) {
            throw new IllegalStateException("Expected `movs r0,#0; bx lr` stub at " + entry);
        }
        Address next = toAddr(nextEntry);
        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(next)) != 0xb470 &&
            Short.toUnsignedInt(currentProgram.getMemory().getShort(next)) != 0xb5f8) {
            throw new IllegalStateException("Next code boundary changed after callback stub " + entry);
        }
        Instruction ins = getInstructionAt(entry);
        if (ins == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble callback stub " + entry);
        Function fn = getFunctionAt(entry);
        if (fn == null) fn = createFunction(entry, name);
        if (fn == null) throw new IllegalStateException("Could not create callback stub function at " + entry);
        if (fn.getBody().getNumAddresses() != 4) {
            throw new IllegalStateException("Callback stub body is not exactly four bytes at " + entry + ": " + fn.getBody().getNumAddresses());
        }
    }

    @Override
    public void run() throws Exception {
        Address num5 = toAddr(0x08033280L);
        Address num6 = toAddr(0x08033288L);
        byte[] expected5 = new byte[] {'N','U','M','5',0};
        byte[] expected6 = new byte[] {'N','U','M','6',0};
        if (!hasReferenceTo(0x08033280L) || !hasReferenceTo(0x08033288L)) {
            throw new IllegalStateException("Parser code references to NUM5/NUM6 identifiers are missing");
        }
        for (int i = 0; i < expected5.length; i++) {
            if (currentProgram.getMemory().getByte(num5.add(i)) != expected5[i] ||
                currentProgram.getMemory().getByte(num6.add(i)) != expected6[i]) {
                throw new IllegalStateException("NUM5/NUM6 identifier byte validation failed");
            }
        }

        long[] pointers = {0x0802987dL, 0x08029759L, 0x080299e1L, 0x080299ddL};
        long[] slots = {0x08033298L, 0x0803329cL, 0x080332a8L, 0x080332acL};
        for (int i = 0; i < pointers.length; i++) {
            long actual = Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(slots[i])));
            if (actual != pointers[i]) throw new IllegalStateException(String.format("Callback pointer slot 0x%08x: 0x%08x != 0x%08x", slots[i], actual, pointers[i]));
        }
        if (getInstructionAt(toAddr(0x0802987cL)) == null || getInstructionAt(toAddr(0x080299e0L)) == null) {
            throw new IllegalStateException("Existing Thumb callback targets are not instruction starts");
        }
        if (!hasReferenceTo(0x08033298L) || !hasReferenceTo(0x080332a8L)) {
            throw new IllegalStateException("Expected parser/object references to callback-pointer pairs were not found");
        }
        for (long[] run : ZERO_RUNS) {
            Address start = toAddr(run[0]);
            for (int i = 0; i < (int)run[1]; i++) {
                if (currentProgram.getMemory().getByte(start.add(i)) != 0) {
                    throw new IllegalStateException("Unexpected nonzero byte in bounded zero field at " + start.add(i));
                }
            }
            define(start, (int)run[1], ByteDataType.dataType,
                "Verified zero bytes in parser dispatch metadata; field meaning remains unknown.");
        }
        define(num5, 5, ByteDataType.dataType, "Parser identifier `NUM5\\0`; referenced by the state/config parser.");
        define(num6, 5, ByteDataType.dataType, "Parser identifier `NUM6\\0`; referenced by the state/config parser.");
        define(toAddr(0x08033298L), 2, DWordDataType.dataType,
            "Two validated odd Thumb callback pointers: 0x0802987d and 0x08029759. Exact dispatch roles unresolved.");
        define(toAddr(0x080332a8L), 2, DWordDataType.dataType,
            "Two validated odd Thumb callback pointers: 0x080299e1 and 0x080299dd. Exact dispatch roles unresolved.");

        validateAndSeedStub(0x08029759L, 0x0802975cL, "NullReturnCallback_08029758");
        validateAndSeedStub(0x080299ddL, 0x080299e0L, "NullReturnCallback_080299dc");
        Address nop = toAddr(0x08029756L);
        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(nop)) != 0xbf00) {
            throw new IllegalStateException("Expected alignment NOP before first callback stub");
        }
        if (getInstructionAt(nop) == null && !disassemble(nop)) throw new IllegalStateException("Could not decode callback alignment NOP");
        println("Validated NUM5/NUM6 parser identifiers, two Thumb callback pairs, bounded zero fields, and two 4-byte null-return callbacks.");
    }
}
