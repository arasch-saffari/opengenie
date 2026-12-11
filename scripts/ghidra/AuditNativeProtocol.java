// Inventory exported message templates and decompile native framing/dispatch paths.
// @category OpenGenie

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;

public class AuditNativeProtocol extends GhidraScript {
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

    @Override
    public void run() throws Exception {
        String program = currentProgram.getName().replaceAll("[^A-Za-z0-9._-]", "_");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        int protocolSymbols = 0;
        int decompiledFunctions = 0;
        Set<String> decompiledEntries = new HashSet<>();
        try (PrintWriter inventory = new PrintWriter(new FileWriter(outputFile("protocol-" + program + "-symbols.csv")));
             PrintWriter code = new PrintWriter(new FileWriter(outputFile("protocol-" + program + "-core.c")))) {
            inventory.println("address,name,symbol_type,source,function_entry,call_references,category");
            SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
            while (symbols.hasNext()) {
                monitor.checkCancelled();
                Symbol symbol = symbols.next();
                String name = symbol.getName();
                String lower = name.toLowerCase();
                boolean message = lower.contains("message_reader") || lower.contains("message_writer");
                boolean framing = lower.contains("message_header") || lower.contains("raw_message_")
                    || lower.contains("ble_message_") || lower.contains("dispatcher::")
                    || lower.contains("stream_adaptor_base::");
                if (!message && !framing) continue;
                protocolSymbols++;
                Function function = currentProgram.getFunctionManager().getFunctionAt(symbol.getAddress());
                if (function == null && lower.contains("message_header")
                        && (lower.contains("set_message_type") || lower.contains("message_type"))) {
                    try {
                        disassemble(symbol.getAddress());
                        function = createFunction(symbol.getAddress(), name.replaceAll("[^A-Za-z0-9_.$]", "_"));
                    } catch (Exception ignored) {
                        // Keep the symbol in the inventory if Ghidra cannot make a safe function boundary.
                    }
                }
                Function containing = function == null
                    ? currentProgram.getFunctionManager().getFunctionContaining(symbol.getAddress()) : function;
                int callers = 0;
                if (containing != null) {
                    for (ghidra.program.model.symbol.Reference ref : getReferencesTo(containing.getEntryPoint())) {
                        if (ref.getReferenceType().isCall()) callers++;
                    }
                }
                String entry = containing == null ? "" : containing.getEntryPoint().toString();
                inventory.printf("%s,%s,%s,%s,%s,%d,%s%n", symbol.getAddress(), csv(name), symbol.getSymbolType(),
                    symbol.getSource(), entry, callers, message ? "message-template" : "framing-or-dispatch");
                if ((!framing && !message) || function == null || !decompiledEntries.add(function.getEntryPoint().toString())) continue;
                DecompileResults result = decompiler.decompileFunction(function, 15, monitor);
                code.println("\n// === " + name + " @ " + symbol.getAddress() + " ===");
                if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    code.println(result.getDecompiledFunction().getC());
                    decompiledFunctions++;
                } else {
                    code.println("// Decompilation unavailable: " + (result == null ? "no result" : result.getErrorMessage()));
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Exported " + protocolSymbols + " protocol-related symbols; decompiled " + decompiledFunctions
            + " framing/dispatch functions for " + currentProgram.getName());
    }
}
