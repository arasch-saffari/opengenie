// Inventory selected Ghidra functions and callers of known GPIO helper functions.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class AuditKnownGpioCallers extends GhidraScript {
    // The address catalogue was recorded with a provisional 0x08020000 image base.
    // Rebase offsets from the assumed firmware base to the lowest loaded program address.
    private Address firmwareAddr(long catalogAddress) {
        long offset = catalogAddress - 0x08020000L;
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(currentProgram.getMinAddress().getOffset() + offset);
    }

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

    private static final Map<Long, String> PERIPH_BASES = new TreeMap<>();
    static {
        PERIPH_BASES.put(0x40000000L, "TIM2");
        PERIPH_BASES.put(0x40000400L, "TIM3");
        PERIPH_BASES.put(0x40000800L, "TIM4");
        PERIPH_BASES.put(0x40000C00L, "TIM5");
        PERIPH_BASES.put(0x40001000L, "TIM6");
        PERIPH_BASES.put(0x40001400L, "TIM7");
        PERIPH_BASES.put(0x40002800L, "RTC");
        PERIPH_BASES.put(0x40003800L, "SPI2");
        PERIPH_BASES.put(0x40004400L, "USART2");
        PERIPH_BASES.put(0x40005400L, "I2C1");
        PERIPH_BASES.put(0x40007000L, "PWR");
        PERIPH_BASES.put(0x40007400L, "DAC");
        PERIPH_BASES.put(0x40010000L, "TIM1");
        PERIPH_BASES.put(0x40010400L, "TIM8");
        PERIPH_BASES.put(0x40011000L, "USART1");
        PERIPH_BASES.put(0x40012000L, "ADC1");
        PERIPH_BASES.put(0x40013800L, "SYSCFG");
        PERIPH_BASES.put(0x40013C00L, "EXTI");
        PERIPH_BASES.put(0x40020000L, "GPIOA");
        PERIPH_BASES.put(0x40020400L, "GPIOB");
        PERIPH_BASES.put(0x40020800L, "GPIOC");
        PERIPH_BASES.put(0x40020C00L, "GPIOD");
        PERIPH_BASES.put(0x40021000L, "GPIOE");
        PERIPH_BASES.put(0x40023800L, "RCC");
        PERIPH_BASES.put(0x40023C00L, "FLASH");
        PERIPH_BASES.put(0x50000000L, "USB_OTG_FS");
        PERIPH_BASES.put(0x60000000L, "FSMC_LCD_CMD");
        PERIPH_BASES.put(0x60010000L, "FSMC_LCD_DATA");
        PERIPH_BASES.put(0xA0000000L, "FSMC_CTRL");
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        // 1. Dump complete function catalog
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("function_catalog.txt")))) {
            FunctionIterator fiter = currentProgram.getFunctionManager().getFunctions(true);
            int total = 0;
            while (fiter.hasNext()) {
                Function fn = fiter.next();
                total++;
                Set<String> calls = new TreeSet<>();
                for (Function callee : fn.getCalledFunctions(monitor)) {
                    calls.add(callee.getName());
                }
                int callers = 0;
                for (Reference r : getReferencesTo(fn.getEntryPoint())) {
                    if (r.getReferenceType().isCall()) callers++;
                }
                out.printf("%s | size=%4d | callers=%2d | calls=%s\n",
                    fn.getEntryPoint(), fn.getBody().getNumAddresses(), callers,
                    calls.size() > 12 ? calls.size() + " funcs" : calls.toString());
            }
            out.printf("\nTotal functions: %d\n", total);
        }

        // 2. Decompile ALL callers of GPIO_ReadInputDataBit (0x08021920), GPIO_ReadInputData (0x08021924?),
        //    GPIO_Init (0x08021870), GPIO_PinAFConfig (0x08021948), and FSMC/LCD init
        long[] gpioHelpers = {0x08021870L, 0x08021920L, 0x0802192cL, 0x08021930L, 0x08021934L, 0x08021948L};
        Set<Function> gpioCallers = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("all_gpio_callers.c")))) {
            for (long h : gpioHelpers) {
                out.printf("// Helper 0x%08x callers:\n", h);
                for (Reference r : getReferencesTo(firmwareAddr(h))) {
                    Function fn = getFunctionContaining(r.getFromAddress());
                    if (fn != null) {
                        out.printf("//   %s @ %s (call at %s)\n", fn.getName(), fn.getEntryPoint(), r.getFromAddress());
                        gpioCallers.add(fn);
                    }
                }
            }
            // Also include key UI/FSMC/USB functions
            long[] extra = {0x0802a058L, 0x0802b394L, 0x0802c994L, 0x0802cc64L, 0x0802aa1cL, 0x08043b0cL, 0x08046320L, 0x08034828L, 0x08038a1cL};
            for (long e : extra) {
                Function fn = getFunctionContaining(firmwareAddr(e));
                if (fn != null) gpioCallers.add(fn);
            }

            out.printf("\n// === DECOMPILED %d GPIO/UI/SYSTEM FUNCTIONS ===\n", gpioCallers.size());
            for (Function fn : gpioCallers) {
                DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.printf("\n// --- %s @ %s (size=%d) ---\n", fn.getName(), fn.getEntryPoint(), fn.getBody().getNumAddresses());
                    String c = res.getDecompiledFunction().getC();
                    out.println(c);
                }
            }
        }
        println("Wrote function_catalog.txt and all_gpio_callers.c");
    }
}
