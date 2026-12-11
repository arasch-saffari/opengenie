// Type isolated DWORD pools only after matching the exact Thumb literal reads.
// @category OpenGenie

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ClassifyReferencedLiteralPoolBatch extends GhidraScript {
    private static final class Entry {
        final long slot, load, value, pad;
        final String note;
        Entry(long slot, long load, long value, long pad, String note) {
            this.slot=slot; this.load=load; this.value=value; this.pad=pad; this.note=note;
        }
    }
    private static final Entry[] ENTRIES = {
        new Entry(0x0802b958L,0x0802b92eL,0x20008390L,0,"RAM-address literal; exact runtime role of the pointed-to object remains open."),
        new Entry(0x0802ba28L,0x0802ba1cL,0x20008390L,0x0802ba26L,"RAM-address literal; exact runtime role of the pointed-to object remains open."),
        new Entry(0x0802e0dcL,0x0802e010L,0x20008390L,0x0802e0daL,"RAM-address literal; exact runtime role of the pointed-to object remains open."),
        new Entry(0x0802efe8L,0x0802ef30L,0x20400001L,0x0802efe6L,"Literal value 0x20400001 is read from code; peripheral/address semantics are unverified."),
        new Entry(0x0802f0ecL,0x0802f0e4L,0x2000b160L,0x0802f0eaL,"SRAM-address literal; field/variable semantics are unverified."),
        new Entry(0x0802f0f8L,0x0802f0f0L,0x2000b160L,0x0802f0f6L,"SRAM-address literal; field/variable semantics are unverified."),
        new Entry(0x0802f104L,0x0802f0fcL,0x2000b15bL,0x0802f102L,"SRAM-address literal; field/variable semantics are unverified."),
        new Entry(0x0802f110L,0x0802f108L,0x2000b15bL,0x0802f10eL,"SRAM-address literal; field/variable semantics are unverified."),
        new Entry(0x0802f214L,0x0802f194L,0x08033310L,0,"Pointer to initialized global at 0x08033310; its stored SRAM address is 0x20008394."),
        new Entry(0x0802f9d8L,0x0802f9a0L,0x0802f065L,0,"Thumb pointer to the callback-iterator wrapper candidate at 0x0802f064; execution path still needs control-flow validation."),
        new Entry(0x080311d4L,0x080311bcL,0x2000b164L,0,"SRAM-address literal; field/variable semantics are unverified.")
    };

    private long word(long address) throws Exception {
        return Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(address)));
    }
    private boolean readReference(long slot,long source) {
        for (Reference ref : getReferencesTo(toAddr(slot)))
            if (ref.getFromAddress().equals(toAddr(source)) && ref.getReferenceType().isRead()) return true;
        return false;
    }
    private void typeWord(long address,String note) throws Exception {
        Address at=toAddr(address);
        Data existing=getDataAt(at);
        if (existing==null || !existing.isDefined() || existing.getLength()!=4) {
            clearListing(at,at.add(3)); createData(at,DWordDataType.dataType);
        }
        CodeUnit unit=currentProgram.getListing().getCodeUnitAt(at);
        if (unit!=null) unit.setComment(CodeUnit.PRE_COMMENT,note+" Exact DWORD value and source instruction are asserted by ClassifyReferencedLiteralPoolBatch.java.");
    }
    @Override public void run() throws Exception {
        int nops=0;
        for (Entry entry: ENTRIES) {
            if (word(entry.slot)!=entry.value) throw new IllegalStateException(String.format("Literal value mismatch at 0x%08x",entry.slot));
            Instruction load=getInstructionAt(toAddr(entry.load));
            if (load==null || !"LDR".equalsIgnoreCase(load.getMnemonicString()) || !readReference(entry.slot,entry.load))
                throw new IllegalStateException(String.format("Missing exact Thumb literal read 0x%08x -> 0x%08x",entry.load,entry.slot));
            typeWord(entry.slot,entry.note);
            if (entry.pad!=0) {
                Address pad=toAddr(entry.pad); Instruction nop=getInstructionAt(pad);
                if (nop==null) { disassemble(pad); nop=getInstructionAt(pad); }
                if (nop==null || !"NOP".equalsIgnoreCase(nop.getMnemonicString()) || nop.getLength()!=2 || (entry.slot&3)!=0)
                    throw new IllegalStateException(String.format("Invalid literal-pool NOP/alignment at 0x%08x",entry.pad));
                CodeUnit unit=currentProgram.getListing().getCodeUnitAt(pad);
                if (unit!=null) unit.setComment(CodeUnit.PRE_COMMENT,"NOP before a DWORD-aligned, directly LDR-referenced literal pool; exact code encoding and following pool alignment are validated.");
                nops++;
            }
        }
        println(String.format("Validated %d isolated LDR-referenced DWORD pool entries and %d preceding alignment NOPs; unresolved target semantics are retained in comments.",ENTRIES.length,nops));
    }
}
