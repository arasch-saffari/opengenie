// Classify a literal pool bounded by an infinite-loop branch and the next handler entry.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyFaultLiteralPool extends GhidraScript {
    private static final long START = 0x08021c80L;
    private static final long END_EXCLUSIVE = 0x08021cf8L;

    @Override
    public void run() throws Exception {
        Address start = toAddr(START);
        Address end = toAddr(END_EXCLUSIVE - 1);
        Address prior = toAddr(START - 2);
        Address next = toAddr(END_EXCLUSIVE);
        Instruction loop = getInstructionAt(prior);
        Instruction nextHandler = getInstructionAt(next);
        if (loop == null || !loop.toString().contains("08021c7e") ||
            nextHandler == null || !"push".equalsIgnoreCase(nextHandler.getMnemonicString())) {
            throw new IllegalStateException("Literal-pool control-flow boundaries failed validation");
        }

        int referenced = 0;
        for (int i = 0; i < 30; i++) {
            Address item = start.add((long)i * 4);
            boolean hasCodeReference = false;
            for (Reference ref : getReferencesTo(item)) {
                if (ref.getFromAddress().compareTo(start) < 0 && ref.getReferenceType().isData()) {
                    hasCodeReference = true;
                    break;
                }
            }
            if (!hasCodeReference) throw new IllegalStateException("No preceding code literal reference for " + item);
            referenced++;
        }

        Data existing = getDataAt(start);
        int length = (int)(END_EXCLUSIVE - START);
        if (existing != null && existing.isDefined()) {
            if (existing.getLength() != length) throw new IllegalStateException("Existing data length does not match pool extent");
        } else {
            createData(start, new ArrayDataType(DWordDataType.dataType, 30, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "30-entry handler literal pool; every 32-bit word has a code READ reference from the preceding handler; bounded by a self-loop and next handler prologue.");
        println(String.format("Classified %d-byte, 30-word handler literal pool %s..%s; all %d entries are read from preceding code.",
            length, start, end, referenced));
    }
}
