// Validate a two-word format literal pool through its Thumb LDR users.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyFormatLiteralPool extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }
    private boolean readAt(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }
    @Override public void run() throws Exception {
        if (word(0x0802dd40L) != 0x0803340cL || word(0x0802dd44L) != 0x0803347aL)
            throw new IllegalStateException("Format literal pool values mismatch");
        if (!readAt(0x0802dd40L, 0x0802dac6L) ||
            !readAt(0x0802dd44L, 0x0802db16L) || !readAt(0x0802dd44L, 0x0802dbf8L) ||
            !readAt(0x0802dd44L, 0x0802dc88L))
            throw new IllegalStateException("Expected LDR references to format literal pool are missing");
        Instruction nop = getInstructionAt(toAddr(0x0802dd3eL));
        if (nop == null) { disassemble(toAddr(0x0802dd3eL)); nop = getInstructionAt(toAddr(0x0802dd3eL)); }
        if (nop == null || !"NOP".equalsIgnoreCase(nop.getMnemonicString()) || nop.getLength() != 2)
            throw new IllegalStateException("Expected alignment NOP at 0x0802dd3e");
        Data existing = getDataAt(toAddr(0x0802dd40L));
        if (existing == null || !existing.isDefined() || existing.getLength() != 8) {
            clearListing(toAddr(0x0802dd40L), toAddr(0x0802dd47L));
            createData(toAddr(0x0802dd40L), new ArrayDataType(DWordDataType.dataType, 2, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(toAddr(0x0802dd40L));
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Two-word literal pool proven by LDR reads: 0x0803340c is read at 0x0802dac6; 0x0803347a is read at 0x0802db16, 0x0802dbf8 and 0x0802dc88. Targets lie in initialized read-only image bytes; their exact string/format semantics are not inferred here. NOP at 0x0802dd3e aligns this pool.");
        println("Validated NOP and two-word LDR-referenced literal pool at 0x0802dd3e..0x0802dd47.");
    }
}
