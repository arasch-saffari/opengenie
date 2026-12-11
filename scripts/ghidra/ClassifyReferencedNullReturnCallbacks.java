// Decode tiny BX LR callbacks reached through explicit Thumb pointer arguments.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedNullReturnCallbacks extends GhidraScript {
    private static final long[][] ROOTS = {
        {0x08018360L, 0x080184c2L},
        {0x080185a8L, 0x080184baL},
        {0x08029f58L, 0x0802a866L}
    };

    private boolean hasRoot(long pointer, long source) {
        for (Reference ref : getReferencesTo(toAddr(pointer)))
            if (ref.getFromAddress().equals(toAddr(source))) return true;
        return false;
    }

    private Instruction decode(long address) throws Exception {
        Address at = toAddr(address);
        Instruction instruction = getInstructionAt(at);
        if (instruction == null) { disassemble(at); instruction = getInstructionAt(at); }
        if (instruction == null) throw new IllegalStateException(String.format("Cannot decode callback instruction at 0x%08x", address));
        return instruction;
    }

    @Override public void run() throws Exception {
        for (long[] root : ROOTS) {
            long entryAddress = root[0], caller = root[1], pointer = entryAddress | 1L;
            if (!hasRoot(pointer, caller))
                throw new IllegalStateException(String.format("Missing Thumb pointer reference 0x%08x -> 0x%08x", caller, pointer));
            Instruction ret = decode(entryAddress);
            Instruction nop = decode(entryAddress + 2);
            if (!"BX".equalsIgnoreCase(ret.getMnemonicString()) || ret.getLength() != 2 ||
                !"NOP".equalsIgnoreCase(nop.getMnemonicString()) || nop.getLength() != 2)
                throw new IllegalStateException(String.format("Expected BX LR/NOP callback body at 0x%08x", entryAddress));
            if (!ret.toString().toLowerCase().contains("lr"))
                throw new IllegalStateException(String.format("BX instruction does not return through LR at 0x%08x", entryAddress));
            Function function = getFunctionAt(toAddr(entryAddress));
            if (function == null) function = createFunction(toAddr(entryAddress), String.format("ReferencedNullReturn_%08x", entryAddress));
            if (function == null || !function.getEntryPoint().equals(toAddr(entryAddress)))
                throw new IllegalStateException(String.format("Could not create callback function at 0x%08x", entryAddress));
            CodeUnit unit = currentProgram.getListing().getCodeUnitAt(toAddr(entryAddress));
            if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
                String.format("Referenced one-instruction null-return callback: exact Thumb pointer 0x%08x is passed from 0x%08x. BX LR and the following two-byte NOP are byte-checked; the following NOP is alignment/padding, not part of the callback body.", pointer, caller));
            println(String.format("Validated BX LR/NOP callback at 0x%08x rooted by pointer 0x%08x from 0x%08x.", entryAddress, pointer, caller));
        }
    }
}
