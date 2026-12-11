// Classify the statically verified Cortex-M vector words at the loaded image base.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;

public class ClassifyVectorTable extends GhidraScript {
    // Cortex-M core entries (16) plus the 81 STM32F2 external IRQ entries
    // observed in the raw table. The following word at +0x184 is left open.
    private static final int VECTOR_WORDS = 97;

    @Override
    public void run() throws Exception {
        Address base = currentProgram.getMinAddress();
        long imageStart = base.getOffset();
        long imageEnd = currentProgram.getMaxAddress().getOffset();
        long initialSp = Integer.toUnsignedLong(currentProgram.getMemory().getInt(base));
        long resetWord = Integer.toUnsignedLong(currentProgram.getMemory().getInt(base.add(4)));
        Address reset = toAddr(resetWord & ~1L);
        if (initialSp < 0x20000000L || initialSp > 0x20040000L) {
            throw new IllegalStateException(String.format("Unexpected vector MSP 0x%08x", initialSp));
        }
        if ((resetWord & 1L) == 0 || !currentProgram.getMemory().contains(reset)) {
            throw new IllegalStateException(String.format("Reset vector 0x%08x is not an in-image Thumb address", resetWord));
        }

        int created = 0;
        int existing = 0;
        for (int i = 0; i < VECTOR_WORDS; i++) {
            Address slot = base.add((long)i * 4);
            long word = Integer.toUnsignedLong(currentProgram.getMemory().getInt(slot));
            if (i > 0 && word != 0) {
                Address target = toAddr(word & ~1L);
                if ((word & 1L) == 0 || target.getOffset() < imageStart || target.getOffset() > imageEnd) {
                    throw new IllegalStateException(String.format("Vector[%d] 0x%08x is not an in-image Thumb pointer", i, word));
                }
            }
            Data item = getDataAt(slot);
            if (item != null && item.getLength() == 4) {
                existing++;
                continue;
            }
            Instruction instruction = getInstructionAt(slot);
            if (instruction != null) {
                throw new IllegalStateException(String.format("Vector[%d] overlaps instruction at %s", i, slot));
            }
            if (item != null) {
                clearListing(slot, slot.add(item.getLength() - 1));
            }
            createData(slot, DWordDataType.dataType);
            CodeUnit unit = currentProgram.getListing().getCodeUnitAt(slot);
            if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, "Cortex-M vector table word " + i);
            created++;
        }
        println(String.format("Classified %d missing vector words as DWords at %s (%d existing); initial_sp=0x%08x reset_vector=0x%08x. Left the following word at +0x184 unclassified.",
            created, base, existing, initialSp, resetWord));
    }
}
