// Validate the embedded version/build strings and adjacent bounded zero fields.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;

public class ClassifyBuildMetadataStrings extends GhidraScript {
    private void defineBytes(long address, int length, String comment) throws Exception {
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

    private void expect(long address, byte[] bytes) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < bytes.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != bytes[i]) {
                throw new IllegalStateException("Build metadata byte mismatch at " + start.add(i));
            }
        }
    }

    @Override
    public void run() throws Exception {
        expect(0x08032aa4L, new byte[] {'v','2','.','8','.','4',0});
        expect(0x08032aabL, new byte[] {0});
        expect(0x08032aacL, new byte[] {'1','3',':','1','8',':','0','1',0});
        expect(0x08032ab5L, new byte[] {0,0,0});
        expect(0x08032ab8L, new byte[] {'M','a','r',' ','2','7',' ','2','0','1','9',0});
        expect(0x08032a80L, new byte[] {0,0,0,0,0,0,0,0});

        defineBytes(0x08032a80L, 8,
            "Eight zero bytes between adjacent fault-report pointer groups; field purpose unresolved.");
        defineBytes(0x08032aa4L, 7,
            "NUL-terminated firmware version string `v2.8.4`.");
        defineBytes(0x08032aabL, 1,
            "Zero byte following the firmware version string; separator/padding role unresolved.");
        defineBytes(0x08032aacL, 9,
            "NUL-terminated embedded build time string `13:18:01`.");
        defineBytes(0x08032ab5L, 3,
            "Three zero bytes between embedded build time and build date strings.");
        defineBytes(0x08032ab8L, 12,
            "NUL-terminated embedded build date string `Mar 27 2019`.");
        println("Validated and classified 40 bytes of version/build strings and bounded zero fields.");
    }
}
