// Decode validated Thumb entry stubs that converge on referenced helper bodies.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;

public class ClassifyOrphanSharedEntryPreamble extends GhidraScript {
    private void decodeBlock(long startValue, int[] expected, int[] offsets, int[] lengths, String comment)
            throws Exception {
        Address start = toAddr(startValue);
        for (int i = 0; i < expected.length; i++) {
            int actual = currentProgram.getMemory().getByte(start.add(i)) & 0xff;
            if (actual != expected[i]) throw new IllegalStateException("Shared-entry preamble byte mismatch at " + start.add(i));
        }
        for (int i = 0; i < offsets.length; i++) {
            Address at = start.add(offsets[i]);
            Instruction instruction = getInstructionAt(at);
            if (instruction == null) {
                disassemble(at);
                instruction = getInstructionAt(at);
            }
            if (instruction == null || instruction.getLength() != lengths[i]) {
                throw new IllegalStateException("Unexpected shared-entry instruction boundary at " + at);
            }
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        if (getFunctionAt(toAddr(0x080090b8L)) == null) {
            throw new IllegalStateException("Expected referenced helper body at 0x080090b8");
        }
        int[] first = {0x00,0xbf, 0x4f,0xf0,0xff,0x3c, 0x06,0xe0,
                       0x00,0xbf, 0x4f,0xf0,0x01,0x0c, 0x02,0xe0, 0x00,0xbf};
        decodeBlock(0x080090a6L, first, new int[] {0,2,6,8,10,14,16},
            new int[] {2,4,2,2,4,2,2},
            "Two unrooted Thumb entry stubs set r12 to -1 or +1 and branch to the shared helper at 0x080090bc; intervening NOPs align the stubs. The third entry at 0x080090b8 is a referenced function. Bytes and instruction boundaries validate, but incoming roots for 0x080090a8 and 0x080090b0 are unknown; no standalone function is asserted.");

        if (getFunctionAt(toAddr(0x08008990L)) == null || getInstructionAt(toAddr(0x08008994L)) == null) {
            throw new IllegalStateException("Expected shared helper tail at 0x08008994");
        }
        int[] second = {0x4f,0xf0,0xff,0x3c, 0x06,0xe0, 0x00,0xbf,
                        0x4f,0xf0,0x01,0x0c, 0x02,0xe0, 0x00,0xbf};
        decodeBlock(0x08008980L, second, new int[] {0,4,6,8,12,14},
            new int[] {4,2,2,4,2,2},
            "Two unrooted Thumb entry stubs set r12 to -1 or +1 and branch to shared helper code at 0x08008994; NOPs align the entries. They are instruction-classified, but no independent function roots are known.");
        println("Validated 18-byte and 16-byte shared-entry preambles at 0x080090a6 and 0x08008980; independent entry roots remain unknown.");
    }
}
