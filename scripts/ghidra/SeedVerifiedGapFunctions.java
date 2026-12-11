// Seed prior-only function roots with body and instruction boundaries independently matched by GNU objdump.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class SeedVerifiedGapFunctions extends GhidraScript {
    // These exact old-project function body ranges were independently decoded
    // by GNU ARM objdump: 1,859 starts / 4,492 bytes, with zero mismatches.
    // Crosschecked gap portions are 867 starts / 2,206 bytes. 0x0802cf24 has
    // 2 incoming call refs; 0x08030fe8 has 1. The other roots have no recorded
    // direct callers and remain lower-confidence candidates.
    private static final long[][] ROOTS = {
        {0x0802cf24L, 0x0802cf24L, 0x0802d087L},
        {0x0802cf24L, 0x0802d13aL, 0x0802d193L},
        {0x0802cf24L, 0x0802d1a0L, 0x0802d42fL},
        {0x0802cf24L, 0x0802d440L, 0x0802d7dbL},
        {0x0802cf24L, 0x0802d7e8L, 0x0802dab1L},
        {0x0802cf24L, 0x0802dac0L, 0x0802dd3dL},
        {0x0802cf24L, 0x0802dd48L, 0x0802df7dL},
        {0x08030fe8L, 0x08030fe8L, 0x080310b1L},
        {0x080131e4L, 0x080131e4L, 0x080132fdL},
        {0x0802987cL, 0x0802987cL, 0x080298bbL}
    };

    @Override
    public void run() throws Exception {
        long base = currentProgram.getMinAddress().getOffset();
        long end = currentProgram.getMaxAddress().getOffset();
        int created = 0;
        int existing = 0;
        for (long[] tuple : ROOTS) {
            long value = tuple[0];
            if (value < base || value > end) {
                throw new IllegalStateException(String.format("Evidence root 0x%08x is outside loaded image %s..%s", value,
                    currentProgram.getMinAddress(), currentProgram.getMaxAddress()));
            }
            Address root = toAddr(value);
            Function fn = getFunctionAt(root);
            if (fn == null) {
                Instruction instruction = getInstructionAt(root);
                if (instruction == null && !disassemble(root)) {
                    throw new IllegalStateException(String.format("Could not disassemble evidence root 0x%08x", value));
                }
                fn = createFunction(root, "Crosschecked_" + Long.toHexString(value));
                if (fn == null) throw new IllegalStateException(String.format("Could not create function at evidence root 0x%08x", value));
                created++;
            } else {
                existing++;
            }
        }

        long decoded = 0;
        long preservedInstructions = 0;
        long conflicts = 0;
        for (long[] tuple : ROOTS) {
            Address cursor = toAddr(tuple[1]);
            Address limit = toAddr(tuple[2]);
            while (cursor.compareTo(limit) <= 0) {
                Instruction instruction = getInstructionAt(cursor);
                if (instruction != null) {
                    preservedInstructions += instruction.getLength();
                    cursor = cursor.add(instruction.getLength());
                    continue;
                }
                ghidra.program.model.listing.Data data = currentProgram.getListing().getDefinedDataContaining(cursor);
                if (data != null) {
                    conflicts++;
                    cursor = cursor.add(2);
                    continue;
                }
                if (!disassemble(cursor) || getInstructionAt(cursor) == null) {
                    conflicts++;
                    cursor = cursor.add(2);
                    continue;
                }
                instruction = getInstructionAt(cursor);
                decoded += instruction.getLength();
                cursor = cursor.add(instruction.getLength());
            }
        }
        println(String.format("Processed %d GNU-objdump-crosschecked body ranges (%d roots created, %d already represented); decoded %d new bytes, preserved %d existing instruction bytes, range conflicts/failures=%d.",
            ROOTS.length, created, existing, decoded, preservedInstructions, conflicts));
    }
}
