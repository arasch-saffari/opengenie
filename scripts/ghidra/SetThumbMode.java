// Set Thumb decoding for executable blocks in a raw Cortex-M image before analysis.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;

public class SetThumbMode extends GhidraScript {
    @Override
    public void run() throws Exception {
        Register tMode = currentProgram.getProgramContext().getRegister("TMode");
        if (tMode == null) {
            throw new IllegalStateException("Processor language has no TMode context register; do not analyze in an assumed instruction mode.");
        }
        int configured = 0;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isExecute()) continue;
            Address start = block.getStart();
            Address end = block.getEnd();
            currentProgram.getProgramContext().setValue(tMode, start, end, BigInteger.ONE);
            configured++;
            println("Set Thumb mode on executable block " + block.getName() + " " + start + ".." + end);
        }
        if (configured == 0) {
            throw new IllegalStateException("No executable memory blocks found; refusing to set a guessed code range.");
        }
    }
}
