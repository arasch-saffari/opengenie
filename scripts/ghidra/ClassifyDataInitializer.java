// Classify unlisted bytes in the reset handler's verified .data copy source.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;

public class ClassifyDataInitializer extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address base = currentProgram.getMinAddress();
        Address reset = toAddr(Integer.toUnsignedLong(currentProgram.getMemory().getInt(base.add(4))) & ~1L);
        if (!currentProgram.getMemory().contains(reset)) {
            throw new IllegalStateException("Reset target is not in the loaded image");
        }

        // Reset_Handler's literal pool, confirmed against its copy/zero loops:
        // reset+0x38 = flash source, +0x3c = RAM destination start,
        // +0x40 = end of initialized RAM, +0x44 = BSS start, +0x48 = BSS end.
        long source = Integer.toUnsignedLong(currentProgram.getMemory().getInt(reset.add(0x38)));
        long ramStart = Integer.toUnsignedLong(currentProgram.getMemory().getInt(reset.add(0x3c)));
        long initEnd = Integer.toUnsignedLong(currentProgram.getMemory().getInt(reset.add(0x40)));
        long bssStart = Integer.toUnsignedLong(currentProgram.getMemory().getInt(reset.add(0x44)));
        long bssEnd = Integer.toUnsignedLong(currentProgram.getMemory().getInt(reset.add(0x48)));

        long initLength = initEnd - ramStart;
        Address sourceStart = toAddr(source);
        Address sourceEnd = sourceStart.add(initLength - 1);
        if (ramStart != 0x20000000L || initEnd != 0x20008a50L ||
            bssStart != initEnd || bssEnd != 0x2000b168L ||
            initLength <= 0 || !currentProgram.getMemory().contains(sourceStart) ||
            !currentProgram.getMemory().contains(sourceEnd) ||
            sourceEnd.getOffset() != currentProgram.getMaxAddress().getOffset()) {
            throw new IllegalStateException(String.format(
                "Unexpected reset copy map: src=0x%08x RAM=[0x%08x,0x%08x) BSS=[0x%08x,0x%08x)",
                source, ramStart, initEnd, bssStart, bssEnd));
        }

        long added = 0;
        long already = 0;
        long code = 0;
        long annotatedRuns = 0;
        Address runStart = null;
        for (long offset = 0; offset < initLength; ) {
            Address at = sourceStart.add(offset);
            CodeUnit existing = currentProgram.getListing().getCodeUnitContaining(at);
            if (existing instanceof Instruction || (existing instanceof Data && ((Data) existing).isDefined())) {
                if (runStart != null) {
                    annotate(runStart, "Unlisted bytes in verified reset-handler .data initializer source; exact RAM copy destination is 0x20000000..0x20008a4f.");
                    annotatedRuns++;
                    runStart = null;
                }
                long step = Math.max(1, existing.getLength());
                if (existing instanceof Instruction) code += Math.min(step, initLength - offset);
                else already += Math.min(step, initLength - offset);
                offset += step;
                continue;
            }
            createData(at, ByteDataType.dataType);
            if (runStart == null) runStart = at;
            added++;
            offset++;
        }
        if (runStart != null) {
            annotate(runStart, "Unlisted bytes in verified reset-handler .data initializer source; exact RAM copy destination is 0x20000000..0x20008a4f.");
            annotatedRuns++;
        }
        println(String.format(
            "Verified .data source %s..%s (%d bytes) copied to RAM 0x%08x..0x%08x; BSS zeroed 0x%08x..0x%08x. Classified %d unlisted source bytes as byte data across %d runs; preserved %d existing data bytes and %d instruction bytes.",
            sourceStart, sourceEnd, initLength, ramStart, initEnd - 1, bssStart, bssEnd - 1,
            added, annotatedRuns, already, code));
    }

    private void annotate(Address address, String comment) {
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(address);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }
}
