// Write the decompiler's C for every function, one file per function.
//
// Arguments: the output folder, then optionally shapes=FILE and sym=FILE.
//   shapes=FILE  the file `reddington-x86gate shapes` wrote: every function gets its convention and parameters before
//                anything is decompiled, so calls show their object and arguments.
//   sym=FILE     the .SYM file of a 16-bit program: its functions and globals are named from it.
// A 32-bit program gets <entry address>.c. A program with a .SYM file gets <name>.c whose first line is
// "// segment:offset". The C holds names and addresses only; keep it out of any repository.
//
// Run it in a headless Ghidra:
//   analyzeHeadless PROJECTDIR NAME -import GAME.EXE -scriptPath scripts/ghidra -postScript ExportDecompiled.java OUT
//@category Reddington
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class ExportDecompiled extends GhidraScript {
    /** Where the .SYM file put each function, as "segment:offset", by its entry address. */
    private final Map<Address, String> placed = new HashMap<>();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        boolean named = false;
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("shapes=")) {
                applyShapes(Path.of(args[i].substring("shapes=".length())));
            } else if (args[i].startsWith("sym=")) {
                applySymbols(Path.of(args[i].substring("sym=".length())));
                named = true;
            } else {
                throw new IllegalArgumentException("unknown argument " + args[i]);
            }
        }
        hideStrings();
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        int done = 0, failed = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (f.isThunk() || f.isExternal() || named && !placed.containsKey(f.getEntryPoint())) continue;
            DecompileResults r = d.decompileFunction(f, 60, monitor);
            if (!r.decompileCompleted()) { failed++; continue; }
            String c = r.getDecompiledFunction().getC();
            // the printer leaves __stdcall out of a head, and what reads the C cannot tell it from __cdecl
            if ("__stdcall".equals(f.getCallingConventionName()) && !c.contains("__stdcall " + f.getName() + "("))
                c = c.replaceFirst("\\b" + Pattern.quote(f.getName()) + "\\(", "__stdcall " + f.getName() + "(");
            if (named) {
                Files.writeString(out.resolve(f.getName() + ".c"), "// " + placed.get(f.getEntryPoint()) + "\n" + c);
            } else {
                Files.writeString(out.resolve(String.format("%08x.c", f.getEntryPoint().getOffset())), c);
            }
            done++;
        }
        println("ExportDecompiled: " + done + " written, " + failed + " failed");
        d.dispose();
    }

    private void applyShapes(Path file) throws Exception {
        int set = 0, refused = 0;
        for (String line : Files.readAllLines(file)) {
            String[] c = line.split("\t");
            Function f = currentProgram.getFunctionManager().getFunctionAt(toAddr(Long.parseLong(c[0], 16)));
            if (f == null || f.isThunk() || f.isExternal()) continue;
            int n = Integer.parseInt(c[2]);
            if (c[1].equals("__thiscall")) n--; // Ghidra adds the object itself
            List<Parameter> ps = new ArrayList<>();
            // a fourth column, "result;type,type", is what a matched source proves
            String[] proven = c.length > 3 ? c[3].split(";", -1) : null;
            String[] types = proven != null ? proven[1].split(",", -1) : new String[0];
            for (int i = 1; i <= n; i++) {
                DataType t = i <= types.length && !types[i - 1].isEmpty() ? typeNamed(types[i - 1]) : Undefined4DataType.dataType;
                ps.add(new ParameterImpl("param_" + i, t, currentProgram));
            }
            try {
                if (proven != null && !proven[0].isEmpty()) f.setReturnType(typeNamed(proven[0]), SourceType.USER_DEFINED);
                f.updateFunction(c[1], null, ps, Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true,
                        SourceType.USER_DEFINED);
                set++;
            } catch (Exception e) {
                refused++;
            }
        }
        println("ExportDecompiled: " + set + " prototypes set, " + refused + " refused");
    }

    private static DataType typeNamed(String name) {
        return switch (name) {
            case "bool" -> BooleanDataType.dataType;
            case "char" -> CharDataType.dataType;
            case "unsigned char" -> ByteDataType.dataType;
            case "short" -> ShortDataType.dataType;
            case "unsigned short" -> UnsignedShortDataType.dataType;
            case "float" -> FloatDataType.dataType;
            case "double" -> DoubleDataType.dataType;
            default -> IntegerDataType.dataType;
        };
    }

    /** A string printed as a literal loses its address; without its data type it is printed as a label that has it. */
    private void hideStrings() throws Exception {
        List<Data> strings = new ArrayList<>();
        for (Data x : currentProgram.getListing().getDefinedData(true)) if (x.hasStringValue()) strings.add(x);
        for (Data x : strings) currentProgram.getListing().clearCodeUnits(x.getMinAddress(), x.getMaxAddress(), false);
        println("ExportDecompiled: " + strings.size() + " strings left to their addresses");
    }

    /** A .SYM file chains its segment definitions by paragraph; a segment is a memory block, counted from 1. */
    private void applySymbols(Path file) throws Exception {
        byte[] b = Files.readAllBytes(file);
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        int count = word(b, 10);
        int at = word(b, 12) * 16;
        for (int s = 0; s < count && at != 0; s++) {
            int seg = word(b, at + 6);
            int table = at + word(b, at + 4);
            for (int i = 0; i < word(b, at + 2); i++) {
                int p = at + word(b, table + 2 * i);
                String name = new String(b, p + 3, b[p + 2] & 0xff, StandardCharsets.ISO_8859_1);
                if (seg >= 1 && seg <= blocks.length) place(blocks[seg - 1], seg, word(b, p), name);
            }
            at = word(b, at) * 16;
        }
        println("ExportDecompiled: " + placed.size() + " functions named from the symbol file");
    }

    private void place(MemoryBlock block, int seg, int offset, String raw) throws Exception {
        Address at = block.getStart().add(offset);
        String name = raw.startsWith("_") ? raw.substring(1) : raw;
        // a name becomes a file name, so one that is not an identifier is left out
        if (!name.matches("[A-Za-z_][A-Za-z0-9_@$?]*")) return;
        if (!block.isExecute()) {
            createLabel(at, name, true, SourceType.USER_DEFINED);
            return;
        }
        Function f = getFunctionAt(at);
        if (f == null) {
            disassemble(at);
            f = createFunction(at, name);
        }
        if (f != null) {
            f.setName(name, SourceType.USER_DEFINED);
            placed.put(f.getEntryPoint(), String.format("%x:%04x", seg, offset));
        }
    }

    private static int word(byte[] b, int at) {
        return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8;
    }
}
