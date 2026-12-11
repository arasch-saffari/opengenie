// Validate the referenced `Test` UI label without absorbing adjacent zero fields.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedTestLabel extends GhidraScript {
    private boolean referencedBy(long caller) {
        Function expected = getFunctionAt(toAddr(caller));
        if (expected == null) throw new IllegalStateException("Expected label caller missing at " + toAddr(caller));
        for (Reference ref : getReferencesTo(toAddr(0x080329b0L))) {
            Function actual = getFunctionContaining(ref.getFromAddress());
            if (actual != null && actual.getEntryPoint().equals(expected.getEntryPoint())) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        Address start = toAddr(0x080329b0L);
        byte[] expected = {'T','e','s','t',0};
        for (int i = 0; i < expected.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i]) {
                throw new IllegalStateException("`Test` label byte mismatch at " + start.add(i));
            }
        }
        if (!referencedBy(0x0801d4dcL) || !referencedBy(0x0801ed60L)) {
            throw new IllegalStateException("Expected two independent references to `Test` label are missing");
        }
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(start, start.add(expected.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Referenced NUL-terminated UI label `Test` used from FUN_0801d4dc and FUN_0801ed60. The two leading and eleven trailing zero bytes are excluded because their object/alignment boundaries are unproven.");
        println("Validated five-byte referenced `Test\\0` label at 0x080329b0; surrounding zero fields remain unclassified.");
    }
}
