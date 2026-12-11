// Decode two code-shaped, unrooted blocks adjacent to Newlib-style math helpers.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;

public class ClassifyOrphanMathTailBlocks extends GhidraScript {
    private Instruction decode(long address) throws Exception {
        Address at = toAddr(address);
        Instruction instruction = getInstructionAt(at);
        if (instruction == null) {
            disassemble(at);
            instruction = getInstructionAt(at);
        }
        if (instruction == null) {
            throw new IllegalStateException(String.format("Could not decode instruction at 0x%08x", address));
        }
        return instruction;
    }

    private void expect(long address, String mnemonic, int length) throws Exception {
        Instruction instruction = decode(address);
        if (!mnemonic.equalsIgnoreCase(instruction.getMnemonicString()) || instruction.getLength() != length) {
            throw new IllegalStateException(String.format("Unexpected instruction at 0x%08x: %s (%d bytes)",
                address, instruction.getMnemonicString(), instruction.getLength()));
        }
    }

    private void exactBytes(long address, int... expected) throws Exception {
        byte[] actual = getBytes(toAddr(address), expected.length);
        for (int i = 0; i < expected.length; i++) {
            if ((actual[i] & 0xff) != expected[i]) {
                throw new IllegalStateException(String.format("Unexpected byte at 0x%08x", address + i));
            }
        }
    }

    private void comment(long address, String text) {
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(toAddr(address));
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, text);
    }

    @Override public void run() throws Exception {
        // EOR r1, r1, #0x80000000; B 0x080081f8; NOP.
        exactBytes(0x080081ecL, 0x81, 0xf0, 0x00, 0x41, 0x02, 0xe0, 0x00, 0xbf);
        expect(0x080081ecL, "EOR", 4);
        Instruction wrapperBranch = decode(0x080081f0L);
        if (!"B".equalsIgnoreCase(wrapperBranch.getMnemonicString()) || wrapperBranch.getLength() != 2 ||
            wrapperBranch.getFlows().length != 1 || !wrapperBranch.getFlows()[0].equals(toAddr(0x080081f8L))) {
            throw new IllegalStateException("Expected sign-bit wrapper branch to shared body at 0x080081f8");
        }
        expect(0x080081f2L, "NOP", 2);
        if (getInstructionAt(toAddr(0x080081f8L)) == null) {
            throw new IllegalStateException("Shared helper body at 0x080081f8 is not decoded");
        }
        comment(0x080081ecL,
            "Unrooted Thumb code candidate: toggles bit 31 in r1, then branches to shared helper body 0x080081f8. Exact bytes, boundaries, and target are verified; no external call or pointer entry root is known. The NOP at 0x080081f2 is included in this bounded sequence.");

        // ORR lr, r5, r6; B 0x0800863a.
        exactBytes(0x08008918L, 0x45, 0xea, 0x06, 0x0e, 0x8d, 0xe6);
        expect(0x08008918L, "ORR.W", 4);
        Instruction exitBranch = decode(0x0800891cL);
        if (!"B".equalsIgnoreCase(exitBranch.getMnemonicString()) || exitBranch.getLength() != 2 ||
            exitBranch.getFlows().length != 1 || !exitBranch.getFlows()[0].equals(toAddr(0x0800863aL))) {
            throw new IllegalStateException("Expected shared-exit branch to 0x0800863a");
        }
        if (getInstructionAt(toAddr(0x0800863aL)) == null) {
            throw new IllegalStateException("Shared exit target at 0x0800863a is not decoded");
        }
        comment(0x08008918L,
            "Unrooted Thumb code-block candidate: combines r5 and r6 into lr, then branches to shared code at 0x0800863a. Exact bytes, boundaries, and target are verified; no incoming call or pointer root is known. Do not infer runtime reachability from the valid decode alone.");

        println("Validated two unrooted math-helper code candidates: 0x080081ec..0x080081f3 and 0x08008918..0x0800891d; external reachability remains unknown.");
    }
}
