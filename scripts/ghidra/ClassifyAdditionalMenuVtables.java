// Validate two constructor-rooted seven-method menu vtables.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyAdditionalMenuVtables extends GhidraScript {
    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }

    private void validate(long prefix, long root, long[] methods, String label) throws Exception {
        if (word(prefix) != 0 || word(prefix + 4) != 0)
            throw new IllegalStateException(label + " zero prefix mismatch");
        boolean found = false;
        for (Reference ref : getReferencesTo(toAddr(prefix + 8)))
            if (ref.getFromAddress().equals(toAddr(root))) found = true;
        if (!found) throw new IllegalStateException(label + " constructor address-point reference is missing");
        for (int i = 0; i < methods.length; i++) {
            long slot = prefix + 8 + 4L * i;
            if (word(slot) != methods[i] || (methods[i] & 1) == 0)
                throw new IllegalStateException(String.format("%s method pointer mismatch at 0x%08x", label, slot));
            if (getInstructionAt(toAddr(methods[i] & ~1L)) == null)
                throw new IllegalStateException(String.format("%s target 0x%08x is not an instruction start", label, methods[i] & ~1L));
        }
        Address start = toAddr(prefix);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != 36) {
            clearListing(start, start.add(35));
            createData(start, new ArrayDataType(DWordDataType.dataType, 9, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Probable constructor-rooted C++ menu vtable: two zero prefix DWORDs and seven checked Thumb method pointers, all landing on decoded instruction starts. Constructor reference: 0x" + Long.toHexString(root) + ". ABI-prefix interpretation remains inferred; adjacent string-tail zeros are excluded.");
    }

    private void validateFourMethodVtable(long prefix, long[] roots, long[] methods) throws Exception {
        if (word(prefix) != 0 || word(prefix + 4) != 0)
            throw new IllegalStateException("Four-method vtable zero prefix mismatch");
        for (long root : roots) {
            boolean found = false;
            for (Reference ref : getReferencesTo(toAddr(prefix + 8)))
                if (ref.getFromAddress().equals(toAddr(root))) found = true;
            if (!found) throw new IllegalStateException(String.format("Missing constructor reference at 0x%08x", root));
        }
        for (int i = 0; i < methods.length; i++) {
            long slot = prefix + 8 + 4L * i;
            if (word(slot) != methods[i] || (methods[i] & 1) == 0)
                throw new IllegalStateException(String.format("Four-method vtable pointer mismatch at 0x%08x", slot));
            if (getInstructionAt(toAddr(methods[i] & ~1L)) == null)
                throw new IllegalStateException(String.format("Four-method vtable target 0x%08x is not an instruction start", methods[i] & ~1L));
        }
        Address start = toAddr(prefix);
        Data existing = getDataAt(start);
        int length = 8 + 4 * methods.length;
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, start.add(length - 1));
            createData(start, new ArrayDataType(DWordDataType.dataType, 2 + methods.length, 4));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT,
            "Probable constructor-rooted four-method C++ vtable: two zero prefix DWORDs and four verified Thumb method pointers, each targeting a decoded instruction start. Constructors at 0x0802506c and 0x080250b4 store address point 0x08032ff8. ABI-prefix interpretation remains inferred; three preceding zeros are excluded.");
    }

    @Override public void run() throws Exception {
        validate(0x080320dcL, 0x0802a29cL,
            new long[]{0x0801889dL,0x080188a1L,0x080188a5L,0x08018911L,0x080188a9L,0x08018a1dL,0x08029aadL}, "Stop/continue menu");
        validate(0x0803253cL, 0x0802a1aaL,
            new long[]{0x08029cd9L,0x0801ab91L,0x0801ab95L,0x0801ac19L,0x0801ab99L,0x08029aadL,0x08029aadL}, "Back/cancel menu");
        validate(0x080329b8L, 0x0802a1f4L,
            new long[]{0x0801d429L,0x0801d421L,0x0801d425L,0x0801d4ddL,0x0801d42dL,0x08029aadL,0x08029aadL}, "Test/panorama menu");
        validateFourMethodVtable(0x08032ff0L, new long[]{0x0802506cL,0x080250b4L},
            new long[]{0x080251a5L,0x08024f65L,0x08024f81L,0x08026931L});
        println("Validated three additional seven-method menu vtables and one four-method vtable at 0x08032ff0.");
    }
}
