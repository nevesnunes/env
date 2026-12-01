import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class Funcs16 extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address start = currentSelection.getMinAddress();
        Address end = currentSelection.getMaxAddress();
        if (currentSelection == null || currentSelection.isEmpty()) {
            printerr("Empty selection.");
            return;
        }

        AddressSpace space = start.getAddressSpace();
        if (start.getAddressSpace() != end.getAddressSpace()) {
            printerr("Selection must be within a single address space.");
            return;
        }

        long length = end.subtract(start) + 1;
        if ((length % 2) != 0) {
            printerr("Selection must contain an even number of bytes.");
            return;
        }

        for (long i = 0; i < length; i += 2) {
            Address sourceAddr = start.add(i);
            int low = getByte(sourceAddr) & 0xff;
            int high = getByte(sourceAddr.add(1)) & 0xff;
            long pointer = (((long) high << 8) | low) + 1;
            Address functionAddr;
            try {
                functionAddr = space.getAddress(pointer);
            }
            catch (Exception e) {
                printerr("Invalid address: " + Long.toHexString(pointer));
                continue;
            }

            if (!currentProgram.getMemory().contains(functionAddr)) {
                println("Skipping unmapped address: " + functionAddr);
                continue;
            }

            try {
                Data data = currentProgram.getListing().getDataAt(sourceAddr);
                if (data == null || data.getLength() != 2 || !data.getDataType().getName().equals("word")) {
                    clearListing(sourceAddr, sourceAddr.add(1));

                    data = createWord(sourceAddr);
                    if (data == null) {
                        println("Failed to define WORD at " + sourceAddr);
                        continue;
                    }
                }

                currentProgram.getReferenceManager().addMemoryReference(
                    sourceAddr,
                    functionAddr,
                    RefType.DATA,
                    SourceType.USER_DEFINED,
                    0
                );
            }
            catch (Exception e) {
                println("Failed to create reference from " + sourceAddr + ": " + e.getMessage());
            }

            if (getFunctionAt(functionAddr) != null) {
                println("Function already exists: " + functionAddr);
                continue;
            }

            try {
                Function function = createFunction(functionAddr, null);
                if (function != null) {
                    try {
                        DisassembleCommand cmd = new DisassembleCommand(functionAddr, null, false);
                        boolean success = cmd.applyTo(currentProgram, monitor);
                        if (success) {
                            println("Disassembled function entry: " + functionAddr);
                        }
                        else {
                            println("Could not disassemble function entry: " + functionAddr);
                        }
                    }
                    catch (Exception e) {
                        println("Disassembly failed at " + functionAddr + ": " + e.getMessage());
                    }
                }
            }
            catch (Exception e) {
                println("Failed at " + functionAddr + ": " + e.getMessage());
            }
        }
    }
}
