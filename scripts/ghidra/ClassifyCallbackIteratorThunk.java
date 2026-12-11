// Decode the unrooted literal-load/tail-branch wrapper for the callback iterator.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyCallbackIteratorThunk extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private boolean readReference(long slot, long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }

    @Override public void run() throws Exception {
        long startAddress = 0x0802f064L;
        if (word(0x0802f06cL) != 0x08030fe9L)
            throw new IllegalStateException("Callback iterator thunk literal is not 0x08030fe9");
        if (getFunctionAt(toAddr(0x08030fe8L)) == null || getFunctionAt(toAddr(0x0802f6d8L)) == null)
            throw new IllegalStateException("Callback thunk source or destination function is not present");

        Address start = toAddr(startAddress);
        Instruction first = getInstructionAt(start);
        if (first == null) {
            clearListing(start, start.add(5));
            disassemble(start);
            first = getInstructionAt(start);
        }
        if (first == null || !"LDR".equalsIgnoreCase(first.getMnemonicString()) || first.getLength() != 2)
            throw new IllegalStateException("Thunk does not begin with the expected 16-bit LDR literal");
        Instruction branch = getInstructionAt(start.add(2));
        if (branch == null) branch = disassemble(start.add(2)) ? getInstructionAt(start.add(2)) : null;
        if (branch == null || branch.getLength() != 4 || branch.getFlows().length != 1 ||
            !branch.getFlows()[0].equals(toAddr(0x0802f6d8L)))
            throw new IllegalStateException("Thunk tail branch does not resolve to callback iterator 0x0802f6d8");
        if (!readReference(0x0802f06cL, 0x0802f064L))
            throw new IllegalStateException("LDR literal reference from 0x0802f064 is missing");

        Function thunk = getFunctionAt(start);
        if (thunk == null) thunk = createFunction(start, "CallbackIteratorThunk_0802f064");
        if (thunk == null || !thunk.getEntryPoint().equals(start))
            throw new IllegalStateException("Could not establish thunk candidate function");
        Address nop = start.add(6);
        Instruction alignment = getInstructionAt(nop);
        if (alignment == null) {
            disassemble(nop);
            alignment = getInstructionAt(nop);
        }
        if (alignment == null || !"NOP".equalsIgnoreCase(alignment.getMnemonicString()) || alignment.getLength() != 2)
            throw new IllegalStateException("Expected two-byte NOP after thunk tail branch");
        Address literal = toAddr(0x0802f06cL);
        Data existing = getDataAt(literal);
        if (existing == null || !existing.isDefined() || existing.getLength() != 4) {
            clearListing(literal, literal.add(3));
            createData(literal, DWordDataType.dataType);
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Unrooted candidate wrapper: loads Thumb pointer 0x08030fe9 into r1, then tail-branches to callback iterator 0x0802f6d8. Literal target 0x08030fe8 is an analyzed function. Instructions, literal, and branch target are checked; no incoming root is established.");
        println("Validated callback iterator thunk bytes, literal target, tail branch, and alignment NOP at 0x0802f064..0x0802f06f; reachability remains unproven.");
    }
}
