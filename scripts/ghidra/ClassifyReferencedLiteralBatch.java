// Type exact caller-referenced format/UI literals while preserving adjacent fields.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedLiteralBatch extends GhidraScript {
    private boolean hasReferenceFrom(long target, long source) {
        for (Reference ref : getReferencesTo(toAddr(target))) {
            if (ref.getFromAddress().equals(toAddr(source))) return true;
        }
        return false;
    }

    private void type(long address, byte[] expected, long[] sources, String comment) throws Exception {
        Address start = toAddr(address);
        for (int i = 0; i < expected.length; i++) {
            if (currentProgram.getMemory().getByte(start.add(i)) != expected[i]) {
                throw new IllegalStateException("Referenced literal byte mismatch at " + start.add(i));
            }
        }
        for (long source : sources) {
            if (!hasReferenceFrom(address, source)) {
                throw new IllegalStateException(String.format("Missing literal reference 0x%08x -> 0x%08x", source, address));
            }
        }
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != expected.length) {
            clearListing(start, start.add(expected.length - 1));
            createData(start, new ArrayDataType(ByteDataType.dataType, expected.length, 1));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        type(0x080320d4L, new byte[] {'S','t','o','p',0},
            new long[] {0x08018970L,0x0801ae38L}, "Referenced NUL-terminated UI/action label `Stop`; trailing zero fields are outside the string.");
        type(0x08032fe8L, new byte[] {'%','0','2','d',0},
            new long[] {0x0802521cL,0x08025342L}, "Referenced decimal format string `%02d\\0`; surrounding zero bytes remain unclassified.");
        type(0x080326bcL, new byte[] {'G','o','!',0},
            new long[] {0x0801b5f2L}, "Referenced NUL-terminated UI label `Go!`.");
        type(0x08031c48L, new byte[] {'%','d','s',0},
            new long[] {0x08015a56L}, "Referenced format string `%ds\\0`; adjacent zero fields remain unclassified.");
        type(0x08033210L, new byte[] {'%','d',' ',0},
            new long[] {0x08029054L,0x080291f8L}, "Referenced format string `%d ` used by two parser/formatter paths.");
        type(0x08031e50L, new byte[] {'%','d','\'',0},
            new long[] {0x080172daL,0x0801d3b2L}, "Referenced four-byte format fragment `%d'\\0`.");
        type(0x08031e54L, new byte[] {'%','d','\'',' ','%','d','\'','\'',0},
            new long[] {0x080172f4L,0x0801d3d4L}, "Referenced composite format string `%d' %d''\\0`; another caller references the interior substring at 0x08031e58.");
        type(0x08031e88L, new byte[] {'E','d','i','t',0},
            new long[] {0x080171c8L,0x0801d1f6L}, "Referenced UI label `Edit\\0`; surrounding zero-valued fields are not included.");
        type(0x08031ef8L, new byte[] {'S','a','v','e',0},
            new long[] {0x08017668L,0x0801e0ceL}, "Referenced UI label `Save\\0`; neighboring setup/previews labels are separate data.");
        type(0x080327a4L, new byte[] {'H','e','l','p',0},
            new long[] {0x0801bf80L}, "Referenced UI label `Help\\0`.");
        type(0x08032814L, new byte[] {'S','o','n','y',0},
            new long[] {0x0801c04aL}, "Referenced camera vendor label `Sony\\0`.");
        type(0x08032f60L, new byte[] {'P','A','S','S',0},
            new long[] {0x08024512L,0x08024520L,0x0802452eL,0x0802453cL,0x0802454aL,
                        0x08024558L,0x0802457aL,0x08024588L,0x08024596L,0x080245a4L},
            "Referenced label `PASS\\0`, used at ten parameter sites in the camera-interface builder.");
        type(0x08033431L, new byte[] {'G','M','T',0},
            new long[] {0x0802cc3eL,0x0802cc4aL,0x0802cc4cL},
            "Referenced timezone abbreviation `GMT\\0` in the date parsing path; adjacent `TZ\\0` is separate.");
        type(0x08033457L, new byte[] {'/'},
            new long[] {0x0802ce22L},
            "Referenced slash delimiter preceding the bounded `%hu%n:%hu%n:%hu%n` date format string at 0x08033458.");
        type(0x08031a78L, new byte[] {'v','1',0},
            new long[] {0x08014edaL}, "Referenced version label `v1\\0` between the `About` and `Genie` labels.");
        type(0x08031b34L, new byte[] {'m','s',0},
            new long[] {0x080154d6L,0x0801c518L,0x0801c544L,0x0801c696L},
            "Referenced unit label `ms\\0` used by UI/settings paths; the following zero byte is separate.");
        type(0x08031c10L, new byte[] {' ',' ',0},
            new long[] {0x080158aeL}, "Referenced two-space blank UI label; adjacent zero fields remain outside the string.");
        type(0x08031ee4L, new byte[] {'d','e','g',0},
            new long[] {0x080175fcL,0x0801e07aL}, "Referenced unit label `deg\\0` used at two setting call sites.");
        type(0x080320b4L, new byte[] {'|','|',0},
            new long[] {0x0801891cL,0x0801ae02L}, "Referenced `||\\0` label at two call sites; adjacent zero bytes remain separate.");
        type(0x08032120L, new byte[] {'T','i','m','e',0},
            new long[] {0x08018bd4L,0x080192e0L,0x080199dcL,0x080199feL,0x0801a16cL,0x0801a3d0L,0x080262f6L},
            "Referenced time label `Time\\0` at seven UI call sites.");
        type(0x08032920L, new byte[] {'1','0','s',0},
            new long[] {0x0801d1c0L}, "Referenced interval label `10s\\0`; adjacent zeros remain outside the string.");
        type(0x0803340cL, new byte[] {'0',0},
            new long[] {0x0802c53cL,0x0802c608L,0x0802e3e4L}, "Referenced single-character string `0\\0` in parser/formatting paths.");
        println("Validated twenty-two exact caller-referenced format/UI/date literals; adjacent zero fields remain unclassified.");
    }
}
