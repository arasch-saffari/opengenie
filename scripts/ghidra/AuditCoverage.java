// Export Ghidra's current analysis inventory without claiming the analysis is complete.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

public class AuditCoverage extends GhidraScript {
    private File outputFile(String name) throws Exception {
        String configured = System.getenv("OPENGENIE_OUTPUT_DIR");
        File output = new File(configured == null || configured.isBlank()
            ? "analysis/generated" : configured, name);
        File parent = output.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new java.io.IOException("Could not create output directory: " + parent);
        }
        return output;
    }

    private static String csv(String value) {
        return "\"" + value.replace("\"", "\"\"").replace("\n", " ").replace("\r", " ") + "\"";
    }

    private static String json(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 3);
        for (byte value : bytes) text.append(String.format("%02x ", value & 0xff));
        return text.toString().trim();
    }

    private static String bodyRanges(AddressSetView body) {
        List<String> ranges = new ArrayList<>();
        AddressRangeIterator iterator = body.getAddressRanges();
        while (iterator.hasNext()) {
            AddressRange range = iterator.next();
            ranges.add(range.getMinAddress() + "-" + range.getMaxAddress());
        }
        return String.join(";", ranges);
    }

    private static void mark(byte[] map, MemoryBlock block, Address start, int length, byte kind) {
        long offset = start.getOffset() - block.getStart().getOffset();
        if (offset < 0 || offset >= map.length) return;
        int begin = (int) offset;
        int end = (int) Math.min((long) map.length, offset + length);
        for (int i = begin; i < end; i++) map[i] |= kind;
    }

    private static MemoryBlock containing(List<MemoryBlock> blocks, Address address) {
        for (MemoryBlock block : blocks) if (block.contains(address)) return block;
        return null;
    }

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        int functionCount = 0;
        int instructionCount = 0;
        long instructionBytes = 0;
        long dataBytes = 0;
        long referenceCount = 0;
        List<MemoryBlock> blocks = new ArrayList<>();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) blocks.add(block);
        java.util.Map<MemoryBlock, byte[]> byteMap = new java.util.LinkedHashMap<>();
        for (MemoryBlock block : blocks) {
            if (block.isInitialized() && block.getSize() <= Integer.MAX_VALUE) {
                byteMap.put(block, new byte[(int) block.getSize()]);
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_functions.csv")))) {
            out.println("entry,name,min,max,address_count,body_ranges,thunk,calling_convention,call_references,calls");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                Function fn = it.next();
                functionCount++;
                int callers = 0;
                for (Reference ref : getReferencesTo(fn.getEntryPoint())) {
                    if (ref.getReferenceType().isCall()) callers++;
                }
                List<String> callees = new ArrayList<>();
                for (Function callee : fn.getCalledFunctions(monitor)) callees.add(callee.getName() + "@" + callee.getEntryPoint());
                callees.sort(Comparator.naturalOrder());
                out.printf("%s,%s,%s,%s,%d,%s,%s,%s,%d,%s%n",
                    fn.getEntryPoint(), csv(fn.getName()), fn.getBody().getMinAddress(),
                    fn.getBody().getMaxAddress(), fn.getBody().getNumAddresses(), csv(bodyRanges(fn.getBody())), fn.isThunk(),
                    csv(fn.getCallingConventionName()), callers, csv(String.join("; ", callees)));
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_instructions.asm")))) {
            InstructionIterator it = listing.getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                instructionCount++;
                instructionBytes += ins.getLength();
                MemoryBlock owner = containing(blocks, ins.getAddress());
                if (owner != null && byteMap.containsKey(owner)) mark(byteMap.get(owner), owner, ins.getAddress(), ins.getLength(), (byte) 1);
                out.printf("%s  %-24s %s%n", ins.getAddress(), hex(ins.getBytes()), ins.toString());
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_defined_data.csv")))) {
            out.println("address,length,type,value,reference_count");
            DataIterator it = listing.getDefinedData(true);
            while (it.hasNext()) {
                Data datum = it.next();
                dataBytes += datum.getLength();
                MemoryBlock owner = containing(blocks, datum.getAddress());
                if (owner != null && byteMap.containsKey(owner)) mark(byteMap.get(owner), owner, datum.getAddress(), datum.getLength(), (byte) 2);
                Reference[] refs = getReferencesTo(datum.getAddress());
                referenceCount += refs.length;
                out.printf("%s,%d,%s,%s,%d%n", datum.getAddress(), datum.getLength(),
                    csv(datum.getDataType().getName()), csv(String.valueOf(datum.getValue())), refs.length);
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_references.csv")))) {
            out.println("from,to,type,source_function");
            InstructionIterator it = listing.getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                for (Reference ref : getReferencesFrom(ins.getAddress())) {
                    Function source = getFunctionContaining(ref.getFromAddress());
                    out.printf("%s,%s,%s,%s%n", ref.getFromAddress(), ref.getToAddress(),
                        ref.getReferenceType(), csv(source == null ? "" : source.getName()));
                }
            }
        }

        long loadedBytes = 0;
        long classifiedBytes = 0;
        long overlappingBytes = 0;
        long unclassifiedBytes = 0;
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_unclassified_ranges.csv")))) {
            out.println("block,start,end,length,executable,classification");
            for (MemoryBlock block : blocks) {
                if (!block.isInitialized()) continue;
                loadedBytes += block.getSize();
                byte[] map = byteMap.get(block);
                if (map == null) continue;
                for (byte state : map) {
                    if (state != 0) classifiedBytes++;
                    if (state == 3) overlappingBytes++;
                    if (state == 0) unclassifiedBytes++;
                }
                int i = 0;
                while (i < map.length) {
                    if (map[i] != 0) { i++; continue; }
                    int start = i;
                    while (i < map.length && map[i] == 0) i++;
                    long startAddress = block.getStart().getOffset() + start;
                    long endAddress = block.getStart().getOffset() + i - 1;
                    out.printf("%s,0x%08x,0x%08x,%d,%s,unclassified_by_Ghidra_listing%n",
                        csv(block.getName()), startAddress, endAddress, i - start, block.isExecute());
                }
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_memory_blocks.csv")))) {
            out.println("name,start,end,size,initialized,read,write,execute");
            for (MemoryBlock block : blocks) {
                out.printf("%s,%s,%s,%d,%s,%s,%s,%s%n", csv(block.getName()), block.getStart(),
                    block.getEnd(), block.getSize(), block.isInitialized(), block.isRead(),
                    block.isWrite(), block.isExecute());
            }
        }

        double coverage = loadedBytes == 0 ? 0.0 : (100.0 * classifiedBytes / loadedBytes);
        MessageDigest imageDigest = MessageDigest.getInstance("SHA-256");
        for (MemoryBlock block : blocks) {
            if (!block.isInitialized()) continue;
            if (block.getSize() > Integer.MAX_VALUE) throw new IllegalStateException("Memory block too large to hash: " + block.getName());
            byte[] contents = new byte[(int) block.getSize()];
            currentProgram.getMemory().getBytes(block.getStart(), contents);
            imageDigest.update(contents);
        }
        StringBuilder digestHex = new StringBuilder();
        for (byte value : imageDigest.digest()) digestHex.append(String.format("%02x", value & 0xff));
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("ghidra_summary.json")))) {
            out.printf(Locale.ROOT, "{\"program\":\"%s\",\"language\":\"%s\",\"compiler\":\"%s\",\"image_base\":\"%s\",\"lowest_loaded_address\":\"%s\",\"loaded_bytes\":%d,\"memory_sha256\":\"%s\",\"functions\":%d,\"instructions\":%d,\"instruction_bytes\":%d,\"defined_data_bytes\":%d,\"classified_bytes\":%d,\"unclassified_bytes\":%d,\"overlap_bytes\":%d,\"classified_percent\":%.2f}%n",
                json(currentProgram.getName()), json(currentProgram.getLanguageID().toString()),
                json(currentProgram.getCompilerSpec().getCompilerSpecID().toString()), currentProgram.getImageBase(),
                currentProgram.getMinAddress(), loadedBytes, digestHex, functionCount, instructionCount,
                instructionBytes, dataBytes, classifiedBytes, unclassifiedBytes, overlappingBytes, coverage);
        }

        println("Ghidra inventory only; this does not certify complete disassembly or code/data classification.");
        println("Image base metadata: " + currentProgram.getImageBase() + "; lowest loaded address: " + currentProgram.getMinAddress());
        println("Functions: " + functionCount + "; instructions: " + instructionCount
            + " (" + instructionBytes + " instruction bytes); defined data bytes: " + dataBytes
            + "; references to defined data: " + referenceCount);
        println("Initialized bytes: " + loadedBytes + "; unique bytes classified as instruction/data: "
            + classifiedBytes + " (" + String.format(Locale.ROOT, "%.2f", coverage) + "%); unclassified listing bytes: "
            + unclassifiedBytes + "; overlapping instruction/data bytes: " + overlappingBytes);
        println("Exported functions, instructions, defined data, references, memory blocks and unclassified ranges to analysis/generated.");
    }
}
