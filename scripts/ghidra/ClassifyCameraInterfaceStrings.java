// Validate the camera-interface option labels referenced by the settings routine.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ClassifyCameraInterfaceStrings extends GhidraScript {
    private static final long SETTINGS_ROUTINE = 0x0801bf30L;

    private void verifyBytes(long address, byte[] expected) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < expected.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i]) {
                throw new IllegalStateException("Byte mismatch at " + start.add(i));
            }
        }
    }

    private boolean referencedBySettingsRoutine(long address) {
        Function target = getFunctionAt(toAddr(SETTINGS_ROUTINE));
        if (target == null) throw new IllegalStateException("Settings routine not found");
        for (Reference ref : getReferencesTo(toAddr(address))) {
            Function source = getFunctionContaining(ref.getFromAddress());
            if (source != null && source.getEntryPoint().equals(target.getEntryPoint())) return true;
        }
        return false;
    }

    private void defineByteArray(long address, int length, String comment) throws Exception {
        Address start = toAddr(address);
        Address end = start.add(length - 1);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(ByteDataType.dataType, length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    private byte[] asciiNul(String value) {
        byte[] bytes = new byte[value.length() + 1];
        for (int i = 0; i < value.length(); i++) bytes[i] = (byte)value.charAt(i);
        bytes[value.length()] = 0;
        return bytes;
    }

    @Override
    public void run() throws Exception {
        long[] starts = {0x080327c0L, 0x080327c8L, 0x080327ccL, 0x080327d0L, 0x080327d8L};
        String[] labels = {"LINK", "USB", "IR", "LANC", "RED"};
        for (int i = 0; i < starts.length; i++) {
            byte[] expected = asciiNul(labels[i]);
            verifyBytes(starts[i], expected);
            if (!referencedBySettingsRoutine(starts[i])) {
                throw new IllegalStateException("No incoming reference from settings routine for " + labels[i]);
            }
            defineByteArray(starts[i], expected.length,
                "NUL-terminated camera-interface option label; referenced by settings routine 0x0801bf30.");
        }

        // The surrounding bytes are exactly zero and bounded by referenced labels.
        long[][] zeroRuns = {{0x080327bdL,3},{0x080327c5L,3},{0x080327cfL,1},{0x080327d5L,3}};
        for (long[] run : zeroRuns) {
            byte[] zeros = new byte[(int)run[1]];
            verifyBytes(run[0], zeros);
            defineByteArray(run[0], (int)run[1],
                "Zero-valued separator/reserved bytes between referenced camera-interface option labels; exact bytes verified, purpose unresolved.");
        }
        println("Validated five referenced camera-interface labels and 10 adjacent zero bytes (31 total bytes).");
    }
}
