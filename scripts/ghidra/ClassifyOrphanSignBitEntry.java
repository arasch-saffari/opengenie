// Decode an unrooted sign-bit helper entry that tail-branches into shared code.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class ClassifyOrphanSignBitEntry extends GhidraScript {
    private Instruction decode(long address) throws Exception {
        Address at = toAddr(address);
        Instruction instruction = getInstructionAt(at);
        if (instruction == null) {
            disassemble(at);
            instruction = getInstructionAt(at);
        }
        if (instruction == null) throw new IllegalStateException(String.format("Could not decode instruction at 0x%08x", address));
        return instruction;
    }

    @Override public void run() throws Exception {
        Instruction leadingNop = decode(0x08008beaL);
        if (!"NOP".equalsIgnoreCase(leadingNop.getMnemonicString()) || leadingNop.getLength() != 2)
            throw new IllegalStateException("Expected alignment NOP at 0x08008bea");
        Instruction signFlip = decode(0x08008becL);
        if (!"EOR".equalsIgnoreCase(signFlip.getMnemonicString()) || signFlip.getLength() != 4)
            throw new IllegalStateException("Expected 32-bit EOR sign-bit operation at 0x08008bec");
        Instruction branch = decode(0x08008bf0L);
        if (!"B".equalsIgnoreCase(branch.getMnemonicString()) || branch.getLength() != 2 ||
            branch.getFlows().length != 1 || !branch.getFlows()[0].equals(toAddr(0x08008bf8L)))
            throw new IllegalStateException("Expected tail branch to shared helper at 0x08008bf8");
        Instruction secondNop = decode(0x08008bf2L);
        if (!"NOP".equalsIgnoreCase(secondNop.getMnemonicString()) || secondNop.getLength() != 2)
            throw new IllegalStateException("Expected alignment NOP at 0x08008bf2");
        if (getInstructionAt(toAddr(0x08008bf8L)) == null)
            throw new IllegalStateException("Shared branch target 0x08008bf8 is not decoded");

        Address entry = toAddr(0x08008becL);
        Function candidate = getFunctionAt(entry);
        if (candidate == null) candidate = createFunction(entry, "OrphanSignBitEntry_08008bec");
        if (candidate == null || !candidate.getEntryPoint().equals(entry))
            throw new IllegalStateException("Could not establish the orphan sign-bit entry candidate");

        CodeUnit firstNopUnit = currentProgram.getListing().getCodeUnitAt(toAddr(0x08008beaL));
        if (firstNopUnit != null) firstNopUnit.setComment(CodeUnit.PRE_COMMENT,
            "Two-byte alignment NOP after the preceding helper return; adjacent code entry at 0x08008bec is decoded independently.");
        CodeUnit codeUnit = currentProgram.getListing().getCodeUnitAt(entry);
        if (codeUnit != null) codeUnit.setComment(CodeUnit.PRE_COMMENT,
            "Unrooted code candidate: toggles bit 31 of r0, then tail-branches to shared helper code at 0x08008bf8. The two instruction boundaries and exact branch target are verified; no external entry root is known. The NOP at 0x08008bf2 aligns the separately referenced entry at 0x08008bf4.");
        println("Validated NOP alignment and two-instruction orphan sign-bit entry at 0x08008bea..0x08008bf3; external reachability remains unknown.");
    }
}
