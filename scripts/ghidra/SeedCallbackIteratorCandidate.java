// Seed a callback-driven iterator bounded by a referenced literal and the next function prologue.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class SeedCallbackIteratorCandidate extends GhidraScript {
    private static final long NOP = 0x0802f6d2L;
    private static final long LITERAL = 0x0802f6d4L;
    private static final long ENTRY = 0x0802f6d8L;
    private static final long NEXT_ENTRY = 0x0802f714L;
    private static final long LITERAL_READER = 0x0802f46eL;

    private boolean hasLiteralReadFromExpectedCode(Address literal) {
        for (Reference ref : getReferencesTo(literal)) {
            if (ref.getFromAddress().getOffset() == LITERAL_READER && ref.getReferenceType().isRead()) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        Address nop = toAddr(NOP);
        Address literal = toAddr(LITERAL);
        Address entry = toAddr(ENTRY);
        Address nextEntry = toAddr(NEXT_ENTRY);

        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(nop)) != 0xbf00 ||
            Integer.toUnsignedLong(currentProgram.getMemory().getInt(literal)) != 0x7ffffc00L ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry)) != 0xe92d ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(nextEntry)) != 0xe92d ||
            !hasLiteralReadFromExpectedCode(literal)) {
            throw new IllegalStateException("NOP/literal/function boundary evidence failed validation");
        }

        if (getDataAt(literal) == null) {
            createData(literal, DWordDataType.dataType);
        }
        CodeUnit literalUnit = currentProgram.getListing().getCodeUnitAt(literal);
        if (literalUnit != null) literalUnit.setComment(CodeUnit.PRE_COMMENT,
            "32-bit literal 0x7ffffc00 read by preceding code at 0x0802f46e; separates prior routine from callback iterator entry at 0x0802f6d8.");

        Instruction nopInstruction = getInstructionAt(nop);
        if (nopInstruction == null && !disassemble(nop)) throw new IllegalStateException("Could not disassemble boundary NOP");
        nopInstruction = getInstructionAt(nop);
        if (nopInstruction == null || !"nop".equalsIgnoreCase(nopInstruction.getMnemonicString()) || nopInstruction.getLength() != 2) {
            throw new IllegalStateException("Expected single 16-bit NOP before literal pool");
        }

        Function existing = getFunctionContaining(entry);
        if (existing == null) {
            Instruction instruction = getInstructionAt(entry);
            if (instruction == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble callback iterator entry");
            existing = createFunction(entry, "CallbackIterator_0802f6d8");
        }
        if (existing == null) throw new IllegalStateException("Could not create bounded callback iterator function");
        println(String.format("Validated NOP at %s, referenced literal at %s, and seeded function %s; next function prologue at %s.",
            nop, literal, existing.getEntryPoint(), nextEntry));
    }
}
