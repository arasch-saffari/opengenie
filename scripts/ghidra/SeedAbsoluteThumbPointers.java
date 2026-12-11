// Seed candidate functions from runs of in-image absolute Thumb pointers.
// Run only in an isolated project and review the generated CSV before promotion.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class SeedAbsoluteThumbPointers extends GhidraScript {
    private static class Candidate {
        Address table;
        int value;
        Address target;
        int runLength;
    }

    private File outputFile() throws Exception {
        String configured = System.getenv("OPENGENIE_OUTPUT_DIR");
        File output = new File(configured == null || configured.isBlank()
            ? "analysis/generated" : configured, "absolute_thumb_pointer_seeds.csv");
        File parent = output.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new java.io.IOException("Could not create output directory: " + parent);
        }
        return output;
    }

    private static String csv(String value) {
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    private int readLe32(Memory memory, Address address) throws Exception {
        return (memory.getByte(address) & 0xff)
            | ((memory.getByte(address.add(1)) & 0xff) << 8)
            | ((memory.getByte(address.add(2)) & 0xff) << 16)
            | ((memory.getByte(address.add(3)) & 0xff) << 24);
    }

    private boolean pointsIntoImage(int value, long pointerBase, long imageEnd) {
        long target = Integer.toUnsignedLong(value) & ~1L;
        return (value & 1) != 0 && target >= pointerBase && target < imageEnd;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long pointerBase = args.length > 0 ? Long.decode(args[0]) : 0x08000000L;
        int minRun = args.length > 1 ? Integer.parseInt(args[1]) : 3;
        if (minRun < 2) throw new IllegalArgumentException("Minimum run must be at least 2");

        Memory memory = currentProgram.getMemory();
        Register tMode = currentProgram.getProgramContext().getRegister("TMode");
        if (tMode == null) throw new IllegalStateException("No TMode register in current processor language");
        List<Candidate> candidates = new ArrayList<>();
        long imageEnd = pointerBase + memory.getSize();

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isInitialized() || block.getSize() < 4) continue;
            long first = block.getStart().getOffset();
            long aligned = (first + 3) & ~3L;
            Address runStart = null;
            List<Integer> runValues = new ArrayList<>();
            for (long offset = aligned; offset + 4 <= block.getEnd().getOffset() + 1; offset += 4) {
                Address slot = toAddr(offset);
                int value = readLe32(memory, slot);
                if (pointsIntoImage(value, pointerBase, imageEnd)) {
                    if (runStart == null) runStart = slot;
                    runValues.add(value);
                } else {
                    recordRun(candidates, runStart, runValues, pointerBase, minRun);
                    runStart = null;
                    runValues.clear();
                }
            }
            recordRun(candidates, runStart, runValues, pointerBase, minRun);
        }

        Map<Long, Candidate> unique = new LinkedHashMap<>();
        for (Candidate candidate : candidates) unique.putIfAbsent(candidate.target.getOffset(), candidate);

        int seeded = 0;
        int existing = 0;
        try (PrintWriter report = new PrintWriter(new FileWriter(outputFile()))) {
            report.println("table_address,raw_pointer,target,run_length,status,detail");
            for (Candidate candidate : unique.values()) {
                monitor.checkCancelled();
                String status;
                String detail = "";
                try {
                    Function containing = currentProgram.getFunctionManager().getFunctionContaining(candidate.target);
                    if (containing != null && containing.getEntryPoint().equals(candidate.target)) {
                        status = "existing_function";
                        existing++;
                    } else if (containing != null) {
                        status = "inside_existing_function";
                        detail = containing.getEntryPoint().toString();
                    } else {
                        disassemble(candidate.target);
                        Function created = createFunction(candidate.target, "candidate_ptr_" + candidate.target.toString());
                        if (created == null) {
                            status = "not_created";
                            detail = "Ghidra did not create a function";
                        } else {
                            status = "seeded_candidate";
                            seeded++;
                        }
                    }
                } catch (Exception ex) {
                    status = "seed_error";
                    detail = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                }
                report.printf("%s,0x%08x,%s,%d,%s,%s%n", candidate.table, candidate.value,
                    candidate.target, candidate.runLength, status, csv(detail));
            }
        }
        println("Pointer-run scan found " + candidates.size() + " candidate table entries and "
            + unique.size() + " unique targets; seeded " + seeded + ", already defined " + existing
            + ". These remain candidate code roots pending review.");
    }

    private void recordRun(List<Candidate> out, Address start, List<Integer> values,
            long pointerBase, int minRun) {
        if (start == null || values.size() < minRun) return;
        int index = 0;
        for (int value : values) {
            Candidate candidate = new Candidate();
            candidate.table = start.add((long) index * 4);
            candidate.value = value;
            long target = (Integer.toUnsignedLong(value) & ~1L) - pointerBase
                + currentProgram.getMinAddress().getOffset();
            candidate.target = toAddr(target);
            candidate.runLength = values.size();
            out.add(candidate);
            index++;
        }
    }
}
