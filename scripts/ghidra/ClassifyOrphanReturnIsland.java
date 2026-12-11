// Decode an unreferenced return-shaped instruction island before a rooted function.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class ClassifyOrphanReturnIsland extends GhidraScript {
    private Instruction expect(long address, String mnemonic, int length) throws Exception {
        Address at = toAddr(address);
        Instruction instruction = getInstructionAt(at);
        if (instruction == null) {
            disassemble(at);
            instruction = getInstructionAt(at);
        }
        if (instruction == null || !mnemonic.equalsIgnoreCase(instruction.getMnemonicString()) || instruction.getLength() != length)
            throw new IllegalStateException(String.format("Unexpected instruction at 0x%08x", address));
        return instruction;
    }

    @Override public void run() throws Exception {
        expect(0x0800c29eL, "NOP", 2);
        expect(0x0800c2a0L, "BX", 2);
        expect(0x0800c2a2L, "NOP", 2);
        Address entry = toAddr(0x0800c2a0L);
        Function candidate = getFunctionAt(entry);
        if (candidate == null) candidate = createFunction(entry, "OrphanReturnIsland_0800c2a0");
        if (candidate == null || !candidate.getEntryPoint().equals(entry))
            throw new IllegalStateException("Could not establish return-island candidate");
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(entry);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Unreferenced return-shaped code candidate: BX LR at 0x0800c2a0, with NOPs at 0x0800c29e and 0x0800c2a2. GNU objdump confirms the encodings and boundaries. No incoming branch or pointer root is known. The four zero bytes at 0x0800c2a4..0x0800c2a7 remain unclassified; they may be fill/alignment but that is not established.");
        println("Validated unreferenced NOP/BX LR/NOP island at 0x0800c29e..0x0800c2a3; four following zeros remain unknown.");
    }
}
