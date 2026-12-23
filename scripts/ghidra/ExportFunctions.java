// Export one JSON record per function of the current program, for function counting and analysis.
// Run headless: analyzeHeadless <project-dir> <name> -import <exe> -postScript ExportFunctions.java <out.jsonl>
// Records hold addresses, sizes, names and counts only: no instruction bytes.
//@category Decomp

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class ExportFunctions extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: ExportFunctions.java <out.jsonl>");
        }
        int count = 0;
        try (PrintWriter out = new PrintWriter(new FileWriter(args[0]))) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (f.isExternal()) {
                    continue;
                }
                out.println(record(f));
                count++;
            }
        }
        println("ExportFunctions: " + count + " functions written to " + args[0]);
    }

    private String record(Function f) {
        AddressSetView body = f.getBody();
        Address entry = f.getEntryPoint();
        long instructions = 0;
        long x87 = 0;
        InstructionIterator ins = currentProgram.getListing().getInstructions(body, true);
        while (ins.hasNext()) {
            Instruction i = ins.next();
            instructions++;
            String m = i.getMnemonicString().toUpperCase();
            if (m.startsWith("F") && !m.equals("FS")) {
                x87++;
            }
        }
        Symbol sym = f.getSymbol();
        SourceType source = sym.getSource();
        StringBuilder b = new StringBuilder(256);
        b.append("{\"entry\":\"0x").append(entry.toString()).append('"');
        b.append(",\"min\":\"0x").append(body.getMinAddress().toString()).append('"');
        b.append(",\"max\":\"0x").append(body.getMaxAddress().toString()).append('"');
        b.append(",\"size\":").append(body.getNumAddresses());
        b.append(",\"ranges\":").append(body.getNumAddressRanges());
        b.append(",\"name\":").append(quote(f.getName()));
        b.append(",\"name_source\":").append(quote(source.toString()));
        b.append(",\"thunk\":").append(f.isThunk());
        b.append(",\"convention\":").append(quote(f.getCallingConventionName()));
        b.append(",\"params\":").append(f.getParameterCount());
        b.append(",\"callers\":").append(f.getCallingFunctions(monitor).size());
        b.append(",\"callees\":").append(f.getCalledFunctions(monitor).size());
        b.append(",\"instructions\":").append(instructions);
        b.append(",\"x87\":").append(x87);
        b.append('}');
        return b.toString();
    }

    private static String quote(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder(s.length() + 2).append('"');
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }
}
