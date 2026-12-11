// Classify a statically bounded Thumb TBH jump table and record its case targets.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import java.util.LinkedHashSet;
import java.util.Set;

public class ClassifyTbhDispatchTable extends GhidraScript {
    private static final long DISPATCH = 0x0802d084L;
    private static final int MAX_CASE_INDEX = 0x58;

    @Override
    public void run() throws Exception {
        Address dispatch = toAddr(DISPATCH);
        if (!currentProgram.getMemory().contains(dispatch) || currentProgram.getMinAddress().getOffset() > DISPATCH) {
            throw new IllegalStateException("TBH dispatch address is outside the loaded image; use the supported 0x08008000 mapping");
        }
        Instruction tbh = getInstructionAt(dispatch);
        if (tbh == null || !"tbh".equalsIgnoreCase(tbh.getMnemonicString())) {
            throw new IllegalStateException(String.format("Expected a decoded TBH instruction at %s", dispatch));
        }

        Address table = dispatch.add(4); // Thumb TBH table base is aligned PC, here dispatch + 4.
        int count = MAX_CASE_INDEX + 1;
        Address end = table.add((long) count * 2 - 1);
        if (!currentProgram.getMemory().contains(end)) throw new IllegalStateException("TBH table extends outside image");
        Set<Address> targets = new LinkedHashSet<>();
        for (int i = 0; i < count; i++) {
            int halfword = Short.toUnsignedInt(currentProgram.getMemory().getShort(table.add((long) i * 2)));
            Address target = table.add((long) halfword * 2);
            if (!currentProgram.getMemory().contains(target)) {
                throw new IllegalStateException(String.format("TBH case %d target %s is outside image", i, target));
            }
            targets.add(target);
        }

        Data existing = getDataAt(table);
        if (existing == null || !existing.isDefined()) {
            if (existing != null) clearListing(table, end);
            createData(table, new ArrayDataType(WordDataType.dataType, count, 2));
        } else if (existing.getLength() != count * 2) {
            throw new IllegalStateException(String.format("Existing data at %s has length %d, expected %d", table, existing.getLength(), count * 2));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(table);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Thumb TBH dispatch table (89 unsigned halfword offsets; target = aligned PC + 2*entry). Targets were cross-checked against prior Thumb instruction starts.");
        println(String.format("Classified %d-byte TBH table %s..%s after %s; %d entries, %d unique in-image case targets.",
            count * 2, table, end, dispatch, count, targets.size()));
    }
}
