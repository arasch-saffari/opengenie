// Recover a callback rooted by an initialized Thumb pointer in the firmware image.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class SeedInitializedCallbackCandidate extends GhidraScript {
    private Address fileOffset(long offset) { return currentProgram.getMinAddress().add(offset); }

    private void define(Address start, int count, ghidra.program.model.data.DataType element,
            String comment) throws Exception {
        int length = count * element.getLength();
        Address end = start.add(length - 1);
        Data existing = getDataAt(start);
        if (existing == null || !existing.isDefined() || existing.getLength() != length) {
            clearListing(start, end);
            createData(start, new ArrayDataType(element, count, element.getLength()));
        }
        CodeUnit unit = currentProgram.getListing().getCodeUnitAt(start);
        if (unit != null) unit.setComment(CodeUnit.PRE_COMMENT, comment);
    }

    @Override
    public void run() throws Exception {
        Address entry = toAddr(0x08031858L);
        Address nop = toAddr(0x0803184eL);
        Address literals = toAddr(0x08031850L);
        Address tailZeros = toAddr(0x08031872L);
        long pointer = Integer.toUnsignedLong(currentProgram.getMemory().getInt(fileOffset(0x341ec)));
        if (pointer != 0x08031859L || (pointer & 1) == 0) {
            throw new IllegalStateException(String.format("Initialized callback pointer mismatch: 0x%08x", pointer));
        }
        if (Integer.toUnsignedLong(currentProgram.getMemory().getInt(literals)) != 0x20008390L ||
            Integer.toUnsignedLong(currentProgram.getMemory().getInt(literals.add(4))) != 0x200088e4L) {
            throw new IllegalStateException("Adjacent RAM literal values changed");
        }
        if (Short.toUnsignedInt(currentProgram.getMemory().getShort(nop)) != 0xbf00 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry)) != 0xb149 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry.add(20))) != 0x4770 ||
            Short.toUnsignedInt(currentProgram.getMemory().getShort(entry.add(24))) != 0x4770 ||
            currentProgram.getMemory().getShort(tailZeros) != 0) {
            throw new IllegalStateException("Callback code/literal boundary bytes failed validation");
        }
        define(literals, 2, DWordDataType.dataType,
            "Two RAM-address literals 0x20008390 and 0x200088e4 read by preceding code at 0x08031812/0x08031818/0x0803183e.");
        define(tailZeros, 2, ByteDataType.dataType,
            "Two zero bytes between callback return and following constant table; purpose unresolved.");

        if (getInstructionAt(nop) == null && !disassemble(nop)) throw new IllegalStateException("Could not decode boundary NOP");
        Instruction nopIns = getInstructionAt(nop);
        if (nopIns == null || !"nop".equalsIgnoreCase(nopIns.getMnemonicString()) || nopIns.getLength() != 2) {
            throw new IllegalStateException("Boundary NOP decode mismatch");
        }
        Function fn = getFunctionAt(entry);
        if (fn == null) {
            Instruction instruction = getInstructionAt(entry);
            if (instruction == null && !disassemble(entry)) throw new IllegalStateException("Could not disassemble initialized callback target");
            fn = createFunction(entry, "InitializedCallback_08031858");
        }
        if (fn == null || fn.getBody().getNumAddresses() != 26) {
            throw new IllegalStateException("Initialized callback does not have the expected 26-byte body");
        }
        println(String.format("Seeded callback %s from initialized Thumb pointer at file offset 0x341ec; body is %d bytes and bounded by BX LR returns.",
            fn.getEntryPoint(), fn.getBody().getNumAddresses()));
    }
}
