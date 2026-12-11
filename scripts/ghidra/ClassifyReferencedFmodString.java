// Validate the referenced NUL-terminated `fmod` string without interpreting adjacent data.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedFmodString extends GhidraScript {
    private boolean hasReferenceFrom(long caller) {
        Function function = getFunctionAt(toAddr(caller));
        if (function == null) throw new IllegalStateException("Expected referencing function not found");
        for (Reference ref : getReferencesTo(toAddr(0x080332f8L))) {
            Function source = getFunctionContaining(ref.getFromAddress());
            if (source != null && source.getEntryPoint().equals(function.getEntryPoint())) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        Address start = toAddr(0x080332f8L);
        byte[] expected = {'f','m','o','d',0};
        for (int i = 0; i < expected.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i]) {
                throw new IllegalStateException("`fmod` string byte mismatch at " + start.add(i));
            }
        }
        if (!hasReferenceFrom(0x0802ab08L)) {
            throw new IllegalStateException("No incoming reference to `fmod` from FUN_0802ab08");
        }
        Address end = start.add(expected.length - 1);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Referenced NUL-terminated string `fmod` in FUN_0802ab08; adjacent zeros and 0x80000000 are excluded and unresolved.");
        println("Validated referenced five-byte `fmod\\0` string; adjacent data left unresolved.");
    }
}
