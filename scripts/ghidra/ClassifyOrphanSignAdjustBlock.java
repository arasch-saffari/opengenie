// Decode the validated orphan sign-adjustment helper block without inventing a function root.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class ClassifyOrphanSignAdjustBlock extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address start = toAddr(0x08008500L);
        int[] expected = {
            0x50,0xea,0x01,0x02, 0x08,0xbf,0x70,0x47,
            0x30,0xb5, 0x11,0xf0,0x00,0x45, 0x02,0xd5,
            0x40,0x42, 0x61,0xeb,0x41,0x01
        };
        for (int i = 0; i < expected.length; i++) {
            int actual = currentProgram.getMemory().getByte(start.add(i)) & 0xff;
            if (actual != expected[i]) {
                throw new IllegalStateException(String.format("Orphan block byte mismatch at %s: %02x", start.add(i), actual));
            }
        }

        // The preceding function's unconditional branch skips this block and
        // enters the shared tail at 0x08008516. The candidate's own conditional
        // branch also reaches that tail. Preserve this cross-entry structure.
        Instruction predecessor = getInstructionAt(toAddr(0x080084feL));
        if (predecessor == null || !predecessor.getMnemonicString().equalsIgnoreCase("b")) {
            throw new IllegalStateException("Expected preceding helper branch at 0x080084fe");
        }
        Instruction sharedTail = getInstructionAt(toAddr(0x08008516L));
        if (sharedTail == null) throw new IllegalStateException("Expected decoded shared tail at 0x08008516");

        int[] offsets = {0,4,6,8,10,14,16,18};
        int[] lengths = {4,2,2,2,4,2,2,4};
        for (int i = 0; i < offsets.length; i++) {
            Address at = start.add(offsets[i]);
            Instruction instruction = getInstructionAt(at);
            if (instruction == null) {
                disassemble(at);
                instruction = getInstructionAt(at);
            }
            if (instruction == null || instruction.getLength() != lengths[i]) {
                throw new IllegalStateException("Unexpected instruction boundary at " + at);
            }
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Orphan sign-adjusting numeric-helper entry candidate. Eight Thumb instructions (22 bytes) independently match GNU objdump and share the tail at 0x08008516 with the preceding helper. No incoming call or pointer root is known; instructions are classified, but function boundary and runtime reachability remain unproven.");
        println("Validated and decoded 22-byte orphan sign-adjustment block at 0x08008500; no function root asserted.");
    }
}
