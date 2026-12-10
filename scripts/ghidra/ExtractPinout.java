// Extract all GPIO_Init (0x08021870) and GPIO_SetBits/ResetBits/WriteBit calls + literal pool addresses
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class ExtractPinout extends GhidraScript {
    // The address catalogue was recorded with a provisional 0x08020000 image base.
    // Rebase offsets from the assumed firmware base to the lowest loaded program address.
    private Address firmwareAddr(long catalogAddress) {
        long offset = catalogAddress - 0x08020000L;
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(currentProgram.getMinAddress().getOffset() + offset);
    }

    private static final Map<Long, String> PERIPH_NAMES = new HashMap<>();
    static {
        PERIPH_NAMES.put(0x40020000L, "GPIOA");
        PERIPH_NAMES.put(0x40020400L, "GPIOB");
        PERIPH_NAMES.put(0x40020800L, "GPIOC");
        PERIPH_NAMES.put(0x40020c00L, "GPIOD");
        PERIPH_NAMES.put(0x40021000L, "GPIOE");
        PERIPH_NAMES.put(0x40023800L, "RCC");
        PERIPH_NAMES.put(0x40010000L, "TIM1");
        PERIPH_NAMES.put(0x40010400L, "TIM8");
        PERIPH_NAMES.put(0x40011000L, "USART1");
        PERIPH_NAMES.put(0x40004400L, "USART2");
        PERIPH_NAMES.put(0x40000000L, "TIM2");
        PERIPH_NAMES.put(0x40000400L, "TIM3");
        PERIPH_NAMES.put(0x40000800L, "TIM4");
        PERIPH_NAMES.put(0x40000c00L, "TIM5");
        PERIPH_NAMES.put(0x40005400L, "I2C1");
        PERIPH_NAMES.put(0x40007000L, "PWR");
        PERIPH_NAMES.put(0x40007400L, "DAC");
        PERIPH_NAMES.put(0x40012000L, "ADC1");
        PERIPH_NAMES.put(0x40013c00L, "EXTI");
        PERIPH_NAMES.put(0x50000000L, "USB_OTG_FS");
    }

    @Override
    public void run() throws Exception {
        // List all callers of GPIO_Init (0x08021870) and RCC_AHB1/APB1/APB2 clock enables
        long[] helpers = {0x08021870L, 0x08021cc0L, 0x08021cf0L, 0x08021d08L, 0x0802192cL, 0x08021930L, 0x08021934L, 0x08021948L};
        String[] names = {"GPIO_Init", "RCC_APB2PeriphClockCmd", "RCC_AHB1PeriphClockCmd", "RCC_APB1PeriphClockCmd", "GPIO_SetBits", "GPIO_ResetBits", "GPIO_WriteBit", "GPIO_PinAFConfig"};

        for (int i = 0; i < helpers.length; i++) {
            Address target = firmwareAddr(helpers[i]);
            Set<String> callers = new TreeSet<>();
            for (Reference r : getReferencesTo(target)) {
                Function fn = getFunctionContaining(r.getFromAddress());
                if (fn != null) {
                    callers.add(fn.getName() + "@" + fn.getEntryPoint());
                }
            }
            println(String.format("=== %s (0x%08x): %d callers ===", names[i], helpers[i], callers.size()));
            for (String c : callers) {
                println("  " + c);
            }
        }
    }
}
