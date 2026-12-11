// Seed a strongly rooted Thumb function identified from a data-table callback pointer.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class SeedVtableFunctionCandidate extends GhidraScript {
    private static final long POINTER_SLOT = 0x08033028L;
    private static final long FUNCTION_ENTRY = 0x08026374L;
    private static final long EXPECTED_THUMB_POINTER = 0x08026375L;

    @Override
    public void run() throws Exception {
        Address slot = toAddr(POINTER_SLOT);
        Address entry = toAddr(FUNCTION_ENTRY);
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(slot));
        if (pointer != EXPECTED_THUMB_POINTER ||
            !currentProgram.getMemory().contains(entry) ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry)) != 0x68c3 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry.add(2))) != 0xe92d) {
            throw new IllegalStateException(String.format("Callback pointer/prologue validation failed: slot=0x%08x value=0x%08x", POINTER_SLOT, pointer));
        }
        Function existing = getFunctionContaining(entry);
        if (existing != null) {
            println(String.format("Vtable-rooted function already represented: %s @ %s", existing.getName(), existing.getEntryPoint()));
            return;
        }
        Instruction instruction = getInstructionAt(entry);
        if (instruction == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble vtable-rooted function entry");
        Function created = createFunction(entry, "VtableRooted_08026374");
        if (created == null) throw new IllegalStateException("Could not create function at validated vtable callback");
        println(String.format("Seeded vtable-rooted Thumb function %s @ %s from %s -> 0x%08x.",
            created.getName(), created.getEntryPoint(), slot, pointer));
    }
}
