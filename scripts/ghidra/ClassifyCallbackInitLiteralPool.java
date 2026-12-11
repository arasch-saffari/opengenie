// Validate the initializer's two-word literal pool and its alignment NOP.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyCallbackInitLiteralPool extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean readAt(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }

    @Override public void run() throws Exception {
        if (word(0x0802f184L) != 0x08033310L || word(0x08033310L) != 0x20008394L ||
            word(0x0802f188L) != 0x0802f065L)
            throw new IllegalStateException("Callback initializer literal words mismatch");
        if (!readAt(0x0802f184L, 0x0802f134L) || !readAt(0x0802f188L, 0x0802f136L))
            throw new IllegalStateException("Expected two literal loads from callback initializer are missing");
        if (getInstructionAt(toAddr(0x0802f120L)) == null || getInstructionAt(toAddr(0x0802f18cL)) == null)
            throw new IllegalStateException("Adjacent function bodies are not decoded as expected");

        Address nopAddress = toAddr(0x0802f182L);
        Instruction nop = getInstructionAt(nopAddress);
        if (nop == null) {
            disassemble(nopAddress);
            nop = getInstructionAt(nopAddress);
        }
        if (nop == null || !"NOP".equalsIgnoreCase(nop.getMnemonicString()) || nop.getLength() != 2)
            throw new IllegalStateException("Expected alignment NOP at 0x0802f182 is missing");

        Address start = toAddr(0x0802f184L);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 8) {
            clearListing(start, start.add(7));
            createData(start, new ArrayDataType(DWordDataType.dataType, 2, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Two-word initializer literal pool: pointer to initialized global at 0x08033310 (which contains SRAM address 0x20008394) and Thumb pointer 0x0802f065 to candidate wrapper at 0x0802f064. Exact values and LDR references at 0x0802f134/0x0802f136 are checked. The target wrapper is structurally validated, but its runtime reachability remains unproven.");
        println("Validated callback initializer NOP and two literal words at 0x0802f182..0x0802f18b.");
    }
}
