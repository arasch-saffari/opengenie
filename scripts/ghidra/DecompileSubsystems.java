// Decompile key subsystem functions in Genie_v2.8.4.bin
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileSubsystems extends GhidraScript {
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

    @Override
    public void run() throws Exception {
        long[] addrs = {
            // RCC & Init & ADC & GPIO init
            0x08021bc0L, 0x08021be0L, 0x08021c78L, 0x0802c314L, 0x0802c568L, 0x0802c638L, 0x0802c76cL, 0x0802c784L,
            // TIM1 + GPIOB (motor / encoder / PWM?)
            0x08025ae8L, 0x08025d80L, 0x08025f60L, 0x08026248L, 0x08026398L, 0x08026570L, 0x08026b08L, 0x08026e70L,
            // I2C1
            0x0802b4f0L, 0x0802b634L, 0x0802b708L,
            // GPIOA / GPIOD (Display / Buttons / Shutter?)
            0x080299c0L, 0x08029aacL, 0x08029b3cL, 0x08029bb8L, 0x0802bce0L,
            // ISRs (USART2, EXTI1, EXTI15_10, TIM1_UP, TIM2, TIM3, TIM4, TIM5, RTC_Alarm, OTG_FS)
            0x080216a0L, 0x08021e04L, 0x08021d48L, 0x08021e64L, 0x08021e88L, 0x08021f7cL, 0x08021eccL, 0x08021ef4L, 0x08021fa4L, 0x08022028L
        };

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(new FileWriter(outputFile("decompiled_subsystems.c")))) {
            for (long a : addrs) {
                Address addr = firmwareAddr(a);
                Function fn = getFunctionAt(addr);
                if (fn == null) fn = getFunctionContaining(addr);
                if (fn == null) {
                    out.printf("// No function at 0x%08x\n\n", a);
                    continue;
                }
                DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.printf("// === %s @ %s (queried 0x%08x) ===\n", fn.getName(), fn.getEntryPoint(), a);
                    out.println(res.getDecompiledFunction().getC());
                    out.println();
                } else {
                    out.printf("// Failed to decompile 0x%08x\n\n", a);
                }
            }
        }
        println("Wrote analysis/generated/decompiled_subsystems.c");
    }
}
