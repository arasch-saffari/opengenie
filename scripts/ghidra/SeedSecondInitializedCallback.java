// Recover a second compact callback rooted in initialized firmware data.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class SeedSecondInitializedCallback extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    @Override
    public void run() throws Exception {
        Address entry = toAddr(0x080312b0L);
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x341f0)));
        if (pointer != 0x080312b1L || (pointer & 1) == 0 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry)) != 0xb082 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry.add(24))) != 0x4770 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry.add(34))) != 0xe7f8) {
            throw new IllegalStateException(String.format("Second initialized callback boundary/pointer validation failed: 0x%08x", pointer));
        }

        Address nop = toAddr(0x080312a2L);
        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(nop)) != 0xbf00) {
            throw new IllegalStateException("Expected Thumb alignment NOP before literal pool");
        }
        if (getInstructionAt(nop) == null && !disassemble(nop)) throw new IllegalStateException("Could not decode literal-pool NOP");
        Instruction nopIns = getInstructionAt(nop);
        if (nopIns == null || !"nop".equalsIgnoreCase(nopIns.getMnemonicString()) || nopIns.getLength() != 2) {
            throw new IllegalStateException("Literal-pool NOP decode mismatch");
        }

        Function fn = getFunctionAt(entry);
        if (fn == null) {
            Instruction instruction = getInstructionAt(entry);
            if (instruction == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble initialized callback");
            fn = createFunction(entry, "InitializedCallback_080312b0");
        }
        if (fn == null || fn.getBody().getNumAddresses() != 36) {
            throw new IllegalStateException("Second initialized callback is not the expected 36-byte body");
        }
        println(String.format("Seeded callback %s from initialized Thumb pointer at file offset 0x341f0; body is %d bytes.",
            fn.getEntryPoint(), fn.getBody().getNumAddresses()));
    }
}
