package goosestack;

import java.io.*;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/** Prepare a large real ELF from its published function symbols, without full Auto Analyze. */
final class SymbolImport {
    static AddressSetView apply(Program program, File file, TaskMonitor monitor) throws Exception {
        var text = program.getMemory().getBlock(".text");
        if (text == null || !text.isExecute()) {
            throw new IOException("Expected a loaded executable .text section");
        }
        var ordered = new TreeMap<Address, Address>();
        try (var lines = Files.newBufferedReader(file.toPath())) {
            String section = lines.readLine();
            if (section == null) {
                throw new IOException("Empty symbol range file");
            }
            long textVA = Long.parseUnsignedLong(section.strip(), 16);
            long max = text.getSize();
            String line;
            while ((line = lines.readLine()) != null) {
                monitor.checkCancelled();
                String[] words = line.split(" ");
                if (words.length != 2) {
                    throw new IOException("Expected hexadecimal address and decimal size");
                }
                long offset = Long.parseUnsignedLong(words[0], 16) - textVA;
                long size = Long.parseLong(words[1]);
                if (offset < 0 || offset >= max || size < 1 || size > max - offset) {
                    continue;
                }
                Address start = text.getStart().add(offset);
                Address end = start.add(size - 1);
                ordered.merge(start, end, (a, b) -> a.compareTo(b) >= 0 ? a : b);
            }
        }
        AddressSet available = new AddressSet();
        AddressSet starts = new AddressSet();
        List<AddressRange> ranges = new ArrayList<>();
        Address last = null;
        for (var entry : ordered.entrySet()) {
            Address start = entry.getKey();
            Address end = entry.getValue();
            if (last != null && start.compareTo(last) <= 0) {
                continue;
            }
            available.add(start, end);
            starts.add(start);
            ranges.add(new AddressRangeImpl(start, end));
            last = end;
        }
        if (ranges.isEmpty()) {
            throw new IOException("No executable ranges found");
        }
        System.out.println("Symbol import: disassembling " + ranges.size() + " non-overlapping ranges");
        var disassembly = new DisassembleCommand(starts, available, true);
        disassembly.enableCodeAnalysis(false);
        if (!disassembly.applyTo(program, monitor)) {
            throw new IOException("Unable to disassemble the executable ranges");
        }
        int count = 0, overlaps = 0;
        AddressSet selection = new AddressSet();
        var functions = program.getFunctionManager();
        var listing = program.getListing();
        for (var range : ranges) {
            monitor.checkCancelled();
            Address start = range.getMinAddress();
            if (listing.getInstructionAt(start) == null) {
                continue;
            }
            var existing = functions.getFunctionAt(start);
            AddressSet body = new AddressSet(range);
            // The ELF importer may already have one-byte bodies for entry aliases.
            // Keep that other function's ownership unchanged and trim the interval.
            var intersecting = functions.getFunctionsOverlapping(body);
            while (intersecting.hasNext()) {
                var neighbor = intersecting.next();
                if (!neighbor.getEntryPoint().equals(start)) {
                    body.delete(neighbor.getBody());
                }
            }
            if (!body.contains(start)) {
                overlaps++;
                continue;
            }
            if (existing != null) {
                existing.setBody(body);
            }
            else if (functions.createFunction(null, start, body, SourceType.IMPORTED) == null) {
                overlaps++;
                continue;
            }
            selection.add(start);
            count++;
        }
        System.out.printf("Symbol import: defined %d functions, overlapping entries omitted=%d%n", count, overlaps);
        return selection;
    }
}
