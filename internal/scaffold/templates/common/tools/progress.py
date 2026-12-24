"""Count matched functions and bytes from the `// 0xVA STATE` headers in src/. No exe or compiler needed.

usage: python3 -I tools/progress.py [--src src] [--ghidra ghidra_functions.txt] [--library-start 0x47bb50]
                                    [--tables tables] [--status STATUS.md] [--json] [--output site/progress.json]
       python3 -I tools/progress.py --check       the one command for the CI: PASS or FAIL first, then what to do

Above each function stands a header line:  // 0x0043c8a4 MATCH flags=-3 size=11   (or OPEN)
A file may hold several functions, each with its own header line.
`size` is the function's true length in bytes, as measured against the exe.

What is counted is the header lines that say MATCH. No tool runs here: the header says it, the gate or tools/check.py proves it.

The main line, `Matched functions:` in STATUS.md, is the maintainer's figure: the files src/@@PREFIX@@_*.cpp, one function each,
against every function start in `ghidra_functions.txt` below the start of the run-time library, up to that start. That is an
upper bound which still holds MFC and the data between functions.

Beside it, with `tables/functions.csv` (written by reddington-x86gate map), stand the parts of the exe with the exact sizes of
their functions: the program's own code, MFC, run-time library, imports. Here files with several functions count too, and
tables/check_fail.csv (written by tools/check.py --all --write-fails) says how many of the MATCH lines check.py does not pass.
The parts also count the inline functions in tables/inline.csv (written by `reddington-x86gate regress --inline-csv`): an
inline function the compiler wrote for a file whose function the gate found SAME, compared whole with the exe and with no
masked byte. It counts once, when no MATCH line holds it; check.py does not check it, so it is not in that column.

The values the page text needs come from `.reddington/scaffold.toml`: the report holds them as `site`, with `schema`, the
version of the report's layout. A project records the label of its run-time library (`runtime_label`) and who found each
figure (`[basis]`) there; without them the labels are the generic ones.

With `.reddington/modules.toml` (written by reddington-x86gate survey, kinds confirmed by a person), the report also
holds `programs`: each program of the game (exe, its DLLs, a launcher, others' DLLs) with its matched functions and
bytes from the header lines its `sources` names, its parts from its `tables`, a row per code segment of a 16-bit
program, the game's total and the total with the optional programs. A figure nobody has measured is null. The main
line and the parts above then count only the sources of the program whose `tables` they read.

Exit code 0 when every file is sound and, with --status, the numbers in STATUS.md agree; 1 otherwise; 2 when --check
found no function to check.
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
LIBRARY_START = @@CODE_END@@  # not separated yet: the end of @@EXE@@'s code section, so every function counts as program code
LIBRARY_END = @@CODE_END@@  # the same until the C run-time library and the import thunks are identified

_HEADER = re.compile(
    r"^//\s*(0x[0-9a-fA-F]{8})\s+(MATCH|OPEN)\b(?:\s+flags=(.*?))?(?:\s+size=(\d+))?\s*$"
)
_FILE_VA = re.compile(r"@@PREFIX@@_([0-9a-fA-F]{8})\.cpp$")
GATED = "@@PREFIX@@_*.cpp"  # the files of the main line: those that the maintainer's gate compiles today
_STATUS_LINE = re.compile(r"Matched functions:\s*(\d+),\s*([\d,]+)\s+bytes of(?: at most)?\s+([\d,]+)")


class Header(NamedTuple):
    """One parsed header line."""

    va: int
    state: str
    flags: Optional[str]
    size: Optional[int]


class Entry(NamedTuple):
    """A source file and its header, or None when it has none."""

    path: Path
    header: Optional[Header]


class Summary(NamedTuple):
    """The counts and the problems found."""

    matched: int
    matched_bytes: int
    open: int
    program_functions: int
    program_bytes: int
    library_functions: int
    thunk_functions: int
    percent: float
    problems: List[str]
    parts: Optional[Dict[str, "Part"]] = None  # only with tables/functions.csv


class Part(NamedTuple):
    """Totals of one part of the exe's code, for example MFC."""

    functions: int
    bytes: int
    matched: int  # header lines that say MATCH
    matched_bytes: int
    passed: Optional[int] = None  # those of them that tools/check.py passes; None when there is no list of its failures
    passed_bytes: Optional[int] = None


class Function(NamedTuple):
    """One function of the exe, from tables/functions.csv."""

    va: int
    size: int
    part: str
    name: str
    owner: str
    module: str
    made: bool = False  # inline, or written by the compiler: it comes with its file


class Module(NamedTuple):
    """One source file of the original, from tables/modules.csv."""

    name: str
    start: int
    sure: bool


class CodeMap(NamedTuple):
    """The tables, read."""

    functions: List[Function]
    modules: Dict[str, Module]
    fails: Optional[set] = None  # (address, file name) of the MATCH lines that tools/check.py does not pass
    inline: Optional[Dict[int, int]] = None  # address -> size of the inline functions the gate proves, none masked


PARTS = {
    "program": "The program's own code",
    "mfc": "Microsoft's MFC library",
    "runtime": "The compiler's run-time library",
    "imports": "Import thunks",
}
MADE = "of the program's own code: inline functions and those that the compiler writes"
MAIN = "All code below the run-time library (main line)"
# Who found a figure. Write "reproduced" here when the maintainer has repeated it.
BASIS = {"main": "contributor-claimed", "program": "contributor-claimed", "made": "contributor-claimed", "mfc": "contributor-claimed",
         "runtime": "contributor-claimed", "imports": "contributor-claimed"}

# What the project recorded when it was scaffolded, and since. The report's `site`, and the labels above, come from it.
RECORD = ROOT / ".reddington" / "scaffold.toml"
SCHEMA = 1  # the version of the report's layout; a key is added with a new number only when a reader must tell
SITE_KEYS = ("id", "title", "publisher", "build", "rights", "owner", "prefix", "flags", "compiler", "exe")


def load_record(path: Path = RECORD) -> dict:
    """The recorded values of the project, or an empty dict when it has none."""
    if not path.is_file():
        return {}
    try:
        import tomllib  # Python 3.11 and later
    except ImportError:
        sys.exit("tools/progress.py: Python 3.11 or later is needed to read .reddington/scaffold.toml")
    return tomllib.loads(path.read_text(encoding="utf-8"))


def apply_record(record: dict) -> dict:
    """Set the run-time label and the figures' basis from the record; return `site`, the values the page text needs."""
    PARTS["runtime"] = record.get("runtime_label") or PARTS["runtime"]
    BASIS.update({k: v for k, v in record.get("basis", {}).items() if k in BASIS})
    site = {k: record[k] for k in SITE_KEYS if record.get(k)}
    site["runtime_label"] = PARTS["runtime"]
    return site


SITE = apply_record(load_record())


def parse_header(line: str) -> Optional[Header]:
    """Parse one header line, or return None when the line is not a header."""
    match = _HEADER.match(line.strip())
    if not match:
        return None
    flags = match.group(3).strip() if match.group(3) is not None else None
    size = int(match.group(4)) if match.group(4) is not None else None
    return Header(int(match.group(1), 16), match.group(2), flags or None, size)


def drop_superseded(entries: List[Entry]) -> Tuple[List[Entry], List[Entry]]:
    """Split off the `@@PREFIX@@_ADDRESS.cpp` files whose one function also stands in a file that holds several functions.

    Such a function is counted once, in the larger file. Two other files with the same address stay a problem."""
    per_file = collections.Counter(e.path for e in entries)
    grown = {e.header.va for e in entries
             if e.header and per_file[e.path] > 1 and e.header.state == "MATCH"}
    old = [e for e in entries if e.header and per_file[e.path] == 1 and _FILE_VA.search(e.path.name) and e.header.va in grown]
    return [e for e in entries if e not in old], old


def scan(src_dir: Path) -> List[Entry]:
    """Read every header line of every .cpp file under `src_dir`. A file with none gives one entry without a header."""
    entries: List[Entry] = []
    for path in sorted(src_dir.rglob("*.cpp")):
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        headers = [h for h in map(parse_header, lines) if h]
        entries += [Entry(path, h) for h in headers] or [Entry(path, None)]
    return entries


def _rows(path: Path) -> List[Dict[str, str]]:
    """The rows of a CSV table, or an empty list when the file is not there."""
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return [{(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(v, (str, type(None)))}
                for row in csv.DictReader(line for line in handle if not line.startswith("#"))]


def _pick(row: Dict[str, str], *names: str) -> str:
    """The first of these columns that holds something."""
    return next((row[n] for n in names if row.get(n)), "")


def load_tables(tables: Path, library_start: int = LIBRARY_START, library_end: int = LIBRARY_END) -> Optional[CodeMap]:
    """Read functions.csv, modules.csv and mfc_functions.csv. None when there is no functions.csv.

    This is the only place that knows the column names of the tables."""
    rows = _rows(tables / "functions.csv")
    if not rows:
        return None
    mfc = {int(r["address"], 16): r for r in _rows(tables / "mfc_functions.csv") if r.get("address")}
    modules: Dict[str, Module] = {}
    module_part: Dict[str, str] = {}
    for row in _rows(tables / "modules.csv"):
        name = _pick(row, "file", "name", "module")
        start = _pick(row, "code", "code_start", "start")
        if name and start:
            limits = row.get("start_from", " ".join(row.values()))  # that every name is a guess, the page says once
            doubt = re.search(r"probable|guess|weak", limits, re.IGNORECASE)
            modules[name] = Module(name, int(start, 16), doubt is None)
            module_part[name] = _part_of_kind(_pick(row, "kind", "part"))
    functions = []
    for row in rows:
        va = int(_pick(row, "address", "start"), 16)
        size = int(row["size"], 0) if row.get("size") else int(row["end"], 16) - va
        module = _pick(row, "module", "file")
        part = _part_of_kind(_pick(row, "kind", "part"))
        if va in mfc and part in ("", "program"):
            part = "mfc"
        part = part or module_part.get(module, "")
        if not part:
            part = "imports" if va > library_end else "runtime" if va >= library_start else "program"
        name = _pick(row, "name", "proposed_name") or f"fn_{va:08x}"
        if va in mfc and mfc[va].get("name"):
            name = mfc[va]["name"]
        module = module or (mfc[va].get("file", "") if va in mfc else "")
        functions.append(Function(va, size, part, name, _pick(row, "class", "owner", "owner_class"), module,
                                  row.get("detail", "").startswith("static ") or "made by the compiler" in row.get("detail", "")))
    fails = tables / "check_fail.csv"
    failed = {(int(r["address"], 16), Path(r["file"]).name) for r in _rows(fails) if r.get("address")} if fails.is_file() else None
    proved = {int(r["address"], 16): int(r["size"]) for r in _rows(tables / "inline.csv")
              if r.get("address") and r.get("size") and r.get("masked") == "0"}
    return CodeMap(sorted(functions), modules, failed, proved or None)


def _part_of_kind(kind: str) -> str:
    """Which part of the exe a `kind` belongs to; empty for compiler-made code, which belongs to its module."""
    kind = kind.lower()
    for part, words in (("mfc", ("mfc",)), ("runtime", ("rtl", "runtime", "run-time", "library")),
                        ("imports", ("import",)), ("program", ("game", "program"))):
        if any(word in kind for word in words):
            return part
    return "imports" if kind == "thunk" else ""


def open_short(entries: List[Entry], code: Optional[CodeMap]) -> Tuple[List[Entry], List[str]]:
    """A MATCH line with fewer bytes than the function has is not finished: count it as OPEN and say so."""
    sizes = {f.va: f.size for f in code.functions} if code else {}
    out, notes = [], []
    for entry in entries:
        h = entry.header
        if h and h.state == "MATCH" and h.size is not None and h.size < sizes.get(h.va, 0):
            notes.append(f"{entry.path.name} is not counted: 0x{h.va:08x} says size={h.size}, the function has {sizes[h.va]} bytes")
            entry = Entry(entry.path, h._replace(state="OPEN", size=None))
        out.append(entry)
    return out, notes


def load_ghidra(path: Path) -> List[int]:
    """Load the sorted function start addresses from ghidra_functions.txt."""
    return sorted(int(line, 16) for line in path.read_text().splitlines() if line.startswith("0x"))


def summarise(entries: List[Entry], ghidra: List[int], library_start: int = LIBRARY_START,
              library_end: int = LIBRARY_END, code: Optional[CodeMap] = None) -> Summary:
    """Count matches and compare them with the program's own code. Problems are listed, never raised."""
    starts = set(ghidra)
    program = [a for a in ghidra if a < library_start]
    library = [a for a in ghidra if library_start <= a <= library_end]
    thunks = [a for a in ghidra if a > library_end]
    program_bytes = (library_start - program[0]) if program else 0
    known = {f.va: f for f in code.functions} if code else {}
    if code:
        starts = set(known)
        program = [f.va for f in code.functions if f.part == "program"]
        library = [f.va for f in code.functions if f.part == "runtime"]
        thunks = [f.va for f in code.functions if f.part == "imports"]
        program_bytes = sum(f.size for f in code.functions if f.part == "program")
    done: Dict[int, int] = {}
    failed = set()
    per_file: Dict[Path, int] = {}
    for entry in entries:
        per_file[entry.path] = per_file.get(entry.path, 0) + 1

    problems: List[str] = []
    seen: Dict[int, Path] = {}
    matched = matched_bytes = open_count = 0
    for entry in entries:
        name = entry.path.name
        header = entry.header
        if header is None:
            problems.append(f"{name}: no header line (expected `// 0xVA MATCH flags=... size=N`)")
            continue
        if header.va in seen:
            problems.append(f"{name}: duplicate address 0x{header.va:08x} (also in {seen[header.va].name})")
        seen[header.va] = entry.path
        function = known.get(header.va)
        if function.part in ("runtime", "imports") if function else header.va >= library_start:
            problems.append(f"{name}: 0x{header.va:08x} is library code, not the program's own code")
        elif header.va not in starts:
            problems.append(f"{name}: 0x{header.va:08x} is not a function start in "
                            + ("tables/functions.csv" if code else "the Ghidra list"))
        elif function and header.size is not None and header.size != function.size:
            problems.append(f"{name}: 0x{header.va:08x} says size={header.size}, tables/functions.csv says {function.size}")
        file_va = _FILE_VA.search(name)
        if file_va and per_file[entry.path] == 1 and int(file_va.group(1), 16) != header.va:
            problems.append(f"{name}: the file name says 0x{file_va.group(1)} but the header says 0x{header.va:08x}")
        own = function is None or function.part == "program"  # a matched MFC function is counted with MFC
        if header.state == "MATCH":
            matched += own
            if header.size is None:
                problems.append(f"{name}: MATCH with no size (add `size=N`)")
            else:
                matched_bytes += header.size if own else 0
                done[header.va] = header.size
                if code and code.fails and (header.va, name) in code.fails:
                    failed.add(header.va)
        else:
            open_count += own
    unchecked = set()  # inline functions the gate proves: check.py does not check them
    for va, size in sorted((code.inline or {}).items()) if code else ():
        function = known.get(va)
        if va in done or not function or function.part != "program" or size != function.size:
            continue
        done[va] = size
        unchecked.add(va)
        matched += 1
        matched_bytes += size
    percent = 100.0 * matched_bytes / program_bytes if program_bytes else 0.0
    return Summary(matched, matched_bytes, open_count, len(program), program_bytes, len(library), len(thunks),
                   percent, problems, _parts(code, done, failed | unchecked) if code else None)


def _part(members: List[Function], done: Dict[int, int], failed: Optional[set]) -> Part:
    """Totals of these functions. `done`: address -> size of the MATCH lines; `failed`: those that check.py does not pass."""
    hit = [f.va for f in members if f.va in done]
    good = None if failed is None else [va for va in hit if va not in failed]
    return Part(len(members), sum(f.size for f in members), len(hit), sum(done[va] for va in hit),
                None if good is None else len(good), None if good is None else sum(done[va] for va in good))


def _parts(code: CodeMap, done: Dict[int, int], failed: set) -> Dict[str, Part]:
    """Totals per part of the exe, in the order of PARTS; `made` is a share of `program`, not a part beside it."""
    known = None if code.fails is None else failed
    out = {key: _part([f for f in code.functions if f.part == key], done, known) for key in PARTS}
    out["made"] = _part([f for f in code.functions if f.part == "program" and f.made], done, known)
    return out


def main_line(entries: List[Entry], ghidra: List[int], library_start: int = LIBRARY_START,
              code: Optional[CodeMap] = None) -> Tuple[List[Entry], Summary]:
    """The entries and the counts of the main line. Without the tables every file counts. With them, a function the
    tables name as run-time library or import thunk is left out, with its bytes, wherever the linker put it: Microsoft's
    linker places a static library's objects among the program's own, so 'below the run-time library' alone counts
    them."""
    if not code:
        return entries, summarise(entries, ghidra, library_start)
    entries = [e for e in entries if e.path.match(GATED)]
    library = {f.va: f.size for f in code.functions if f.part in ("runtime", "imports") and f.va < library_start}
    summary = summarise(entries, [a for a in ghidra if a not in library], library_start)
    span = library_start - min(a for a in ghidra if a < library_start) if any(a < library_start for a in ghidra) else 0
    program_bytes = span - sum(library.values())  # the span from the first start of all, then the library taken out
    return entries, summary._replace(program_bytes=program_bytes, percent=100.0 * summary.matched_bytes / program_bytes
                                     if program_bytes else 0.0)


def own_code(entries: List[Entry], ghidra: List[int], library_start: int, code: CodeMap) -> Tuple[List[Entry], Summary, List[str]]:
    """The entries and the counts by the tables: each function once, a function that is too short is open. And notes."""
    entries, old = drop_superseded(entries)
    entries, notes = open_short(entries, code)
    notes = [f"{e.path.name} is not counted here, because a file with several functions holds 0x{e.header.va:08x} too" for e in old] + notes
    return entries, summarise(entries, ghidra, library_start, code=code), notes + inline_notes(code)


def inline_notes(code: CodeMap) -> List[str]:
    """Why a function of tables/inline.csv is not counted, for each that is not. The table also holds the type records the
    compiler wrote (@$xt$...), which the gate compares the same way; they are data, not function starts, and need no note."""
    known = {f.va: f for f in code.functions}
    notes = []
    for va, size in sorted((code.inline or {}).items()):
        function = known.get(va)
        if not function:
            continue
        if function.part != "program":
            notes.append(f"tables/inline.csv: 0x{va:08x} is not the program's own code, so it is not counted")
        elif size != function.size:
            notes.append(f"tables/inline.csv: 0x{va:08x} was proved over {size} bytes, the function has {function.size}, "
                         "so it is not counted")
    return notes


def table_rows(top: Summary, top_entries: List[Entry], own: Summary, code: CodeMap) -> List[str]:
    """The table of STATUS.md, one text for each line."""
    lines = [e for e in top_entries if e.header and e.header.state == "MATCH"]
    good = None if code.fails is None else [e for e in lines if (e.header.va, e.path.name) not in code.fails]
    first = Part(top.program_functions, top.program_bytes, top.matched, top.matched_bytes,
                 None if good is None else len(good), None if good is None else sum(e.header.size or 0 for e in good))
    counted = "MATCH in a header line, or inline and proved by the gate" if code.inline else "MATCH in a header line"
    out = [f"| part | functions | bytes | {counted} | of these `check.py` passes | figures |", "|---|---|---|---|---|---|"]
    for key, label, p in [("main", MAIN, first), ("program", PARTS["program"], own.parts["program"]), ("made", MADE, own.parts["made"]),
                          *((k, PARTS[k], own.parts[k]) for k in PARTS if k != "program")]:
        share = f" ({100 * p.matched_bytes / p.bytes:.2f} percent)" if p.bytes and p.matched else ""
        passed = "not recorded" if p.passed is None else f"{p.passed:,}, {p.passed_bytes:,} bytes"
        out.append(f"| {label} | {p.functions:,} | {p.bytes:,} | {p.matched:,}, {p.matched_bytes:,} bytes{share} | {passed} | {BASIS[key]} |")
    return out


BANDS = [(1, 16), (17, 32), (33, 64), (65, 128), (129, 256), (257, 512), (513, 1024), (1025, None)]


def _band_label(low: int, high: Optional[int]) -> str:
    return f"{low}+" if high is None else f"{low}-{high}"


def report(entries: List[Entry], ghidra: List[int], library_start: int = LIBRARY_START,
           library_end: int = LIBRARY_END, commit: str = "", generated: str = "",
           code: Optional[CodeMap] = None, queue: Optional[List[int]] = None, site: Optional[dict] = None) -> dict:
    """Build the public progress report: counts, addresses and sizes, and with the tables also names. Never bytes."""
    everything = entries
    entries, summary = main_line(entries, ghidra, library_start, code)
    program = [a for a in ghidra if a < library_start]
    gaps = {a: (program[i + 1] if i + 1 < len(program) else library_start) - a for i, a in enumerate(program)}
    matched = {}
    flag_counts: Dict[str, int] = {}
    for entry in entries:
        header = entry.header
        if header and header.state == "MATCH" and header.size is not None and header.va in gaps:
            matched[header.va] = header.size
            key = header.flags or "(not recorded)"
            flag_counts[key] = flag_counts.get(key, 0) + 1
    bands = []
    for low, high in BANDS:
        members = [a for a, gap in gaps.items() if gap >= low and (high is None or gap <= high)]
        bands.append({
            "label": _band_label(low, high),
            "total": len(members),
            "matched": sum(1 for a in members if a in matched),
            "bytes_total": sum(gaps[a] for a in members),
            "bytes_matched": sum(matched[a] for a in members if a in matched),
        })
    library = [a for a in ghidra if library_start <= a <= library_end]
    thunks = [a for a in ghidra if a > library_end]
    program_functions = len(program)
    data = {
        "schema": SCHEMA,
        "site": site if site is not None else SITE,
        "generated": generated,
        "commit": commit,
        "overall": {
            "matched": summary.matched,
            "matched_bytes": summary.matched_bytes,
            "open": summary.open,
            "program_functions": program_functions,
            "program_bytes": summary.program_bytes,
            "matched_pct_bytes": summary.percent,
            "matched_pct_functions": 100.0 * summary.matched / program_functions if program_functions else 0.0,
        },
        "bands": bands,
        "flags": [{"flags": k, "count": v} for k, v in sorted(flag_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
        "ranges": [[va, matched[va]] for va in sorted(matched)],
        "regions": {
            "program": {"start": program[0] if program else 0, "end": library_start, "functions": program_functions},
            "library": {"start": library_start, "end": library_end, "functions": len(library)},
            "thunks": {"start": thunks[0] if thunks else 0, "functions": len(thunks)},
        },
    }
    if code:
        entries, own, _ = own_code(everything, ghidra, library_start, code)
        data["overall"]["basis"] = BASIS["main"]
        data["parts"] = [{"key": k, "label": PARTS[k], "basis": BASIS[k], **own.parts[k]._asdict()} for k in PARTS]
        data["made"] = {"label": MADE, "basis": BASIS["made"], **own.parts["made"]._asdict()}
        data["modules"] = _module_report(entries, code)
        data["help"] = _help_order(data["modules"], queue or [])
    return data


STATES = {"OPEN": 1, "MATCH": 2}  # 0 is a function that nobody has started


def _module_report(entries: List[Entry], code: CodeMap) -> List[dict]:
    """Every source file with its functions as [address, size, state, name, class, our file], in address order."""
    ours = {e.header.va: e for e in entries if e.header}
    root = next((p for e in entries for p in e.path.parents if p.name == "src"), None)
    groups: Dict[Tuple[str, str], List[list]] = {}
    for f in code.functions:
        entry = ours.get(f.va)
        source = "src/" + entry.path.relative_to(root).as_posix() if entry and root else ""
        state = STATES[entry.header.state] if entry else 0
        groups.setdefault((f.part, f.module), []).append([f.va, f.size, state, f.name, f.owner, source])
    out = []
    for (part, name), rows in groups.items():
        matched = [r for r in rows if r[2] == 2]
        out.append({
            "name": name, "part": part, "sure": code.modules[name].sure if name in code.modules else False,
            "start": rows[0][0], "bytes": sum(r[1] for r in rows), "count": len(rows), "matched": len(matched),
            "matched_bytes": sum(r[1] for r in matched), "functions": rows,
        })
    return sorted(out, key=lambda m: (list(PARTS).index(m["part"]), m["start"]))


def _help_order(modules: List[dict], queue: List[int]) -> dict:
    """Which source files to work on, as indexes into `modules`: in the order of the work queue, else smallest first."""
    todo = [i for i, m in enumerate(modules) if m["part"] == "program" and m["name"] and m["matched"] < m["count"]]
    place = {va: n for n, va in reversed(list(enumerate(queue)))}
    first = {i: min((place[f[0]] for f in modules[i]["functions"] if f[0] in place), default=len(queue)) for i in todo}
    left = {i: modules[i]["bytes"] - modules[i]["matched_bytes"] for i in todo}
    return {"from_queue": bool(place), "order": sorted(todo, key=lambda i: (first[i], left[i], i))}


def load_queue(path: Path) -> List[int]:
    """The addresses of the work queue that tools/next.py keeps, in its order; empty when there is none."""
    return [int(a, 16) for a in (_pick(row, "address", "function", "va") for row in _rows(path)) if a]


def documents(root: Path) -> List[List[str]]:
    """The documents in docs/ as [path, title], for the links on the page."""
    out = []
    for path in sorted((root / "docs").glob("*.md")):
        title = next((ln.lstrip("# ").strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.startswith("# ")),
                     path.stem)
        out.append([f"docs/{path.name}", title])
    return out


# The programs of the game: .reddington/modules.toml, written by `reddington-x86gate survey` and confirmed by a person.
MODULES = ROOT / ".reddington" / "modules.toml"
COUNTED = ("game", "third-party", "launcher")  # kinds that get progress; a system file is listed, never counted
OPTIONAL = ("third-party", "launcher")  # counted on their own and in the second total, never in the game's
_ANY_HEADER = re.compile(
    r"^//\s*(0x[0-9a-fA-F]{8}|[0-9]{1,4}:[0-9a-fA-F]{1,4})\s+(MATCH|OPEN)\b(?:\s+flags=(.*?))?(?:\s+size=(\d+))?\s*$"
)


def load_modules(path: Path = MODULES) -> Optional[dict]:
    """The module file, or None when the project has none."""
    if not path.is_file():
        return None
    import tomllib  # Python 3.11 and later; only a project with a module file needs it
    return tomllib.loads(path.read_text(encoding="utf-8"))


def table_module(modules: Optional[dict], tables: Path, root: Path = ROOT) -> Optional[dict]:
    """The module whose tables are `tables`: the one the main line and the parts above count."""
    for m in (modules or {}).get("module", []):
        if m.get("tables") and (root / m["tables"]).resolve() == tables.resolve():
            return m
    return None


def module_headers(root: Path, pattern: str) -> List[Tuple[str, str, Optional[int]]]:
    """(address, state, size) of every header line in the files `pattern` names below root; an address is `0x...` or,
    in a 16-bit program, `segment:offset`."""
    out = []
    for path in sorted(root.glob(pattern)):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = _ANY_HEADER.match(line.strip())
            if match:
                out.append((match.group(1), match.group(2), int(match.group(4)) if match.group(4) else None))
    return out


def program_row(root: Path, m: dict) -> dict:
    """One program's line of the report: what the module file says of it and, when it is counted, its progress. A figure
    nobody has measured is None, never 0."""
    row = {k: m.get(k) for k in ("file", "kind", "confirmed", "format", "maker", "product", "description", "version",
                                 "linker", "date", "compiler")}
    row.update(code_bytes=m.get("code_bytes", 0), notices=m.get("notices", []), counted=m.get("kind") in COUNTED,
               matched=None, matched_bytes=None, open=None, own_bytes=None, library_bytes=None, thunk_bytes=None,
               segments=None, own_from=None, library=m.get("library", []), gate=None)
    if not row["counted"]:
        return row
    headers = module_headers(root, m["sources"]) if m.get("sources") else []
    done = [h for h in headers if h[1] == "MATCH"]
    row.update(matched=len(done), matched_bytes=sum(h[2] or 0 for h in done), open=len(headers) - len(done))
    if m.get("gate") and (root / m["gate"]).is_file():
        run, table = gate_table(root / m["gate"])
        same = {a: r for a, r in table.items() if r["verdict"] == "SAME" and r["masked"] == "0"}
        confirmed = [h for h in done if address_key(h[0]) in same]
        row["gate"] = {"run": run, "checked": len(table), "same": len(same), "confirmed": len(confirmed),
                       "confirmed_bytes": sum(h[2] or 0 for h in confirmed)}
    ranges = [library_range(r) for r in m.get("library", [])]
    if m.get("tables"):
        code = load_tables(root / m["tables"])
        if code:
            size = lambda *parts: sum(f.size for f in code.functions if f.part in parts)  # noqa: E731
            row.update(own_bytes=size("program"), library_bytes=size("runtime", "mfc"), thunk_bytes=size("imports"),
                       own_from="tables")
    elif ranges:  # a person named where the libraries lie: the rest of the code is the program's own
        lib = sum(r[2] for r in ranges)
        row.update(own_bytes=row["code_bytes"] - lib, library_bytes=lib, own_from="library ranges")
    if m.get("segments"):
        segs = []
        for s in m["segments"]:
            mine = [h for h in done if h[0].split(":")[0] == str(s["number"])]
            segs.append({"number": s["number"], "name": s.get("name", ""), "bytes": s["bytes"], "matched": len(mine),
                         "matched_bytes": sum(h[2] or 0 for h in mine),
                         "library_bytes": sum(r[2] for r in ranges if r[0] == s["number"])})
        row["segments"] = segs
    return row


def address_key(text: str) -> int:
    """An address of a header line as the gate prints it: `segment:offset` packs into segment << 16 | offset."""
    if ":" in text:
        seg, off = text.split(":")
        return int(seg) << 16 | int(off, 16)
    return int(text, 16)


def gate_table(path: Path) -> Tuple[str, Dict[int, Dict[str, str]]]:
    """A gate table written by `reddington-x86gate regress --csv`: the run's comment line, and each function's row by
    address."""
    lines = path.read_text(encoding="utf-8").splitlines()
    run = next((ln.lstrip("# ").strip() for ln in lines if ln.startswith("#")), "")
    return run, {int(r["address"], 16): r for r in _rows(path) if r.get("address")}


def library_range(r: dict) -> Tuple[Optional[int], int, int]:
    """(segment, start, bytes) of a library range of the module file: `start` and `end` are addresses as in the header
    lines, `segment:offset` in one segment of a 16-bit program or `0x...` in a PE, the end not included."""
    def parse(text: str) -> Tuple[Optional[int], int]:
        if ":" in text:
            seg, off = text.split(":")
            return int(seg), int(off, 16)
        return None, int(text, 16)
    (seg, start), (seg_end, end) = parse(r["start"]), parse(r["end"])
    if seg != seg_end or end < start:
        raise ValueError(f"library range {r['start']} to {r['end']}: the end must follow the start in one segment")
    return seg, start, end - start


def program_total(rows: List[dict], kinds: Tuple[str, ...]) -> dict:
    """The total over the programs of these kinds. Complete when each has its own code separated; until then the
    figure is an upper bound that counts the others whole, and `missing` names them."""
    members = [r for r in rows if r["kind"] in kinds]
    missing = [r["file"] for r in members if r["own_bytes"] is None]
    at_most = sum(r["own_bytes"] if r["own_bytes"] is not None else r["code_bytes"] for r in members)
    matched_bytes = sum(r["matched_bytes"] or 0 for r in members)
    return {"programs": [r["file"] for r in members], "matched": sum(r["matched"] or 0 for r in members),
            "matched_bytes": matched_bytes, "own_bytes": None if missing else at_most, "at_most_bytes": at_most,
            "complete": not missing, "missing": missing,
            "matched_pct_bytes": 100.0 * matched_bytes / at_most if at_most else 0.0}


def programs_report(modules: Optional[dict], root: Path = ROOT, tables_program: str = "") -> Optional[dict]:
    """Every program of the game with its progress, the game's total and the total with the optional programs.
    `tables_program` is the program the report's main line and parts count. The rebuildable figure (the game's code and
    the libraries linked into it) is not computed yet, so it is None."""
    if not modules:
        return None
    rows = [program_row(root, m) for m in modules.get("module", [])]
    return {"target": modules.get("target", ""), "tables_program": tables_program, "rows": rows,
            "game": program_total(rows, ("game",)), "with_optional": program_total(rows, ("game",) + OPTIONAL),
            "rebuildable": None}


HISTORY_POINTS = 200


def history(root: Path, sizes: Dict[int, int]) -> List[list]:
    """[time, matched functions, matched bytes] for each commit on this branch that changed src/, oldest first.

    Counted like the main line: the files src/@@PREFIX@@_*.cpp. A function's size is the one known today, because early header lines had none.
    A function that is too short is not counted, as in the total. Empty outside a git checkout."""
    def git(*args: str) -> str:
        try:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False).stdout
        except OSError:
            return ""

    commits = [line.split() for line in git("log", "--first-parent", "--reverse", "--format=%H %cI", "--", "src").splitlines()]
    step = max(1, -(-len(commits) // HISTORY_POINTS))
    points: List[list] = []
    for commit, when in commits[::-1][::step][::-1]:  # the newest commit is always there
        lines = git("grep", "-hE", "^// *0x[0-9a-fA-F]{8} +MATCH", commit, "--", f"src/{GATED}").splitlines()
        found = {h.va for h in map(parse_header, lines) if h and h.va in sizes and (h.size is None or h.size >= sizes[h.va])}
        point = [when, len(found), sum(sizes[va] for va in found)]
        if not points or points[-1][1:] != point[1:]:
            points.append(point)
    return points


def dump(data: dict) -> str:
    """JSON with one line per list item, so that a report with every function stays small and still readable."""
    def compact(value) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    parts = []
    for key, value in data.items():
        if isinstance(value, list) and value:
            parts.append(f'"{key}": [\n' + ",\n".join(compact(v) for v in value) + "\n]")
        else:
            parts.append(f'"{key}": {compact(value)}')
    return "{\n" + ",\n".join(parts) + "\n}\n"


def check_status(text: str, summary: Summary) -> List[str]:
    """Compare the `Matched functions: N, M bytes of at most D` line in STATUS.md with the computed numbers."""
    found = _STATUS_LINE.search(text)
    if not found:
        return ["STATUS.md has no `Matched functions: N, M bytes of at most D` line"]
    said = (int(found.group(1)), int(found.group(2).replace(",", "")), int(found.group(3).replace(",", "")))
    want = (summary.matched, summary.matched_bytes, summary.program_bytes)
    if said == want:
        return []
    return [f"STATUS.md says {said[0]} functions, {said[1]} bytes of {said[2]}; the headers say "
            f"{want[0]} functions, {want[1]} bytes of {want[2]}. Write in STATUS.md: Matched functions: {want[0]}, "
            f"{want[1]:,} bytes of at most {want[2]:,} ({summary.percent:.2f} percent)"]


def check_table(text: str, rows: List[str]) -> List[str]:
    """The table in STATUS.md must hold these lines."""
    return [f"STATUS.md: the table under Count needs this line: {row}" for row in rows if row not in text.splitlines()]


def _git_head() -> str:
    """The short id of HEAD in this repository, or an empty string outside a git checkout."""
    try:
        done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True,
                              text=True, check=False)
    except OSError:
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def main(argv: Optional[List[str]] = None) -> int:
    """Command line entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--src", type=Path, default=ROOT / "src")
    parser.add_argument("--ghidra", type=Path, default=None, help="default: ghidra_functions.txt")
    parser.add_argument("--library-start", default=hex(LIBRARY_START), help="first run-time library address")
    parser.add_argument("--tables", type=Path, default=None,
                        help="folder with functions.csv and the others (default: tables/; none when --ghidra is given)")
    parser.add_argument("--queue", type=Path, default=None, help="work queue of tools/next.py (default: tables/queue.csv)")
    parser.add_argument("--check", action="store_true", help="verdict first, STATUS.md included; for the CI")
    parser.add_argument("--status", type=Path, default=None, help="STATUS.md to check against the computed numbers")
    parser.add_argument("--json", action="store_true", help="print the summary as JSON")
    parser.add_argument("--output", type=Path, default=None,
                        help="write the public progress report (JSON) here; nothing is written when there are problems")
    parser.add_argument("--commit", default=None, help="commit id for the report (default: git HEAD)")
    parser.add_argument("--generated", default=None, help="timestamp for the report (default: now, UTC)")
    args = parser.parse_args(argv)

    everything = scan(args.src)
    if args.tables is None:  # another list of functions belongs to another exe, so this one's tables do not apply
        args.tables = args.src / "no-tables" if args.ghidra else ROOT / "tables"
    ghidra = load_ghidra(args.ghidra or ROOT / "ghidra_functions.txt")
    library_start = int(args.library_start, 16)
    code = load_tables(args.tables, library_start)
    modules = load_modules()
    counted = table_module(modules, args.tables)
    if counted and counted.get("sources"):  # the tables are one program's: count only its sources against them
        mine = {p.resolve() for p in ROOT.glob(counted["sources"])}
        everything = [e for e in everything if e.path.resolve() in mine]
    entries, summary = main_line(everything, ghidra, library_start, code)
    problems, own, notes, rows = list(summary.problems), None, [], []
    if code:
        _, own, notes = own_code(everything, ghidra, library_start, code)
        problems = list(dict.fromkeys(own.problems + problems))
        rows = table_rows(summary, entries, own, code)
    if args.check and args.status is None:
        args.status = ROOT / "STATUS.md"
    if args.status is not None:
        problems += check_status(args.status.read_text(encoding="utf-8"), summary)
        problems += check_table(args.status.read_text(encoding="utf-8"), rows)
    if args.output is not None and not problems:
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        data = report(everything, ghidra, library_start, commit=args.commit if args.commit is not None else _git_head(),
                      generated=args.generated or now, code=code,
                      queue=load_queue(args.queue or args.tables / "queue.csv"))
        sizes = {e.header.va: e.header.size for e in entries if e.header and e.header.size}
        data["history"] = history(args.src.resolve().parent, sizes)
        data["documents"] = documents(ROOT)
        data["programs"] = programs_report(modules, tables_program=counted["file"] if counted else "")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(dump(data), encoding="utf-8", newline="\n")

    if args.json:
        print(json.dumps({**summary._asdict(), "problems": problems,
                          "parts": {k: p._asdict() for k, p in (own.parts if own else {}).items()}}, indent=2))
    else:
        if args.check:
            print("FAIL: nothing to check, no header line under src/" if not summary.matched + summary.open else
                  f"FAIL: {len(problems)} problem(s), listed below" if problems else "PASS: headers and STATUS.md agree")
        print(f"matched: {summary.matched} functions, {summary.matched_bytes:,} bytes of {summary.program_bytes:,} "
              f"({summary.percent:.2f} percent); open: {summary.open}")
        print(f"program functions: {summary.program_functions}; library: {summary.library_functions}; "
              f"import thunks: {summary.thunk_functions}")
        if own:
            print(f"own code: {own.matched} functions, {own.matched_bytes:,} bytes of {own.program_bytes:,} ({own.percent:.2f} percent); "
                  f"open: {own.open}")
            print("\n".join(rows))
        for text in notes:
            print(f"note: {text}")
        for problem in problems:
            print(f"PROBLEM {problem}")
    if args.check and not summary.matched + summary.open:
        return 2
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
