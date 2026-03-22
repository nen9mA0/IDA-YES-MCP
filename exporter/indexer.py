"""
Generate the AI-facing index files:

  CLAUDE.md  — auto-loaded by Claude Code; complete workflow guide + binary context
  INDEX.md   — master navigation: full function table + quick-reference anchors
  SUMMARY.md — binary overview: architecture, segments, imports by module,
               exports, and a guide on when to use MCP tools instead of
               reading the static dump files.
"""

import os
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Tuple

import ida_ida
import ida_idaapi
import ida_entry
import ida_nalt
import ida_segment

from .decompiler import DecompileResult, FuncInfo


# ---------------------------------------------------------------------------
# Binary metadata
# ---------------------------------------------------------------------------

@dataclass
class BinaryInfo:
    name: str
    processor: str
    bitness: str
    filetype: str
    entry_point: str
    min_ea: str
    max_ea: str
    segment_count: int


def get_binary_info() -> BinaryInfo:
    """Collect basic metadata about the currently loaded IDB."""

    name = os.path.basename(ida_nalt.get_input_file_path() or "unknown")

    try:
        proc = ida_ida.inf_get_procname()
    except Exception:
        proc = "unknown"

    try:
        if ida_ida.inf_is_64bit():
            bitness = "64-bit"
        elif ida_ida.inf_is_32bit_exactly():
            bitness = "32-bit"
        else:
            bitness = "16-bit"
    except Exception:
        bitness = "unknown"

    try:
        ft = ida_ida.inf_get_filetype()
        ft_map = {
            0: "Binary", 1: "MS-DOS EXE", 2: "Old EXE", 3: "COM",
            6: "PE", 7: "ELF", 8: "COFF", 11: "Mach-O", 25: "PE64",
        }
        filetype = ft_map.get(ft, f"filetype_{ft}")
    except Exception:
        filetype = "unknown"

    try:
        start_ea = ida_ida.inf_get_start_ea()
        ep = hex(start_ea) if start_ea != ida_idaapi.BADADDR else "none"
    except Exception:
        ep = "none"

    try:
        min_ea = hex(ida_ida.inf_get_min_ea())
        max_ea = hex(ida_ida.inf_get_max_ea())
    except Exception:
        min_ea = max_ea = "unknown"

    return BinaryInfo(
        name=name,
        processor=proc,
        bitness=bitness,
        filetype=filetype,
        entry_point=ep,
        min_ea=min_ea,
        max_ea=max_ea,
        segment_count=ida_segment.get_segm_qty(),
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _get_exports() -> List[Tuple[int, str]]:
    result = []
    for i in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(i)
        ea = ida_entry.get_entry(ordinal)
        name = ida_entry.get_entry_name(ordinal) or f"ordinal_{ordinal}"
        result.append((ea, name))
    return result


def _get_segments() -> List[Tuple[str, str, str, int, str]]:
    """Return list of (name, start_hex, end_hex, size_kb, perms_str)."""
    segments = []
    for i in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(i)
        if not seg:
            continue
        seg_name = ida_segment.get_segm_name(seg) or f"seg_{i}"
        size_kb = (seg.end_ea - seg.start_ea) // 1024
        perms = (
            ("r" if seg.perm & ida_segment.SEGPERM_READ  else "-") +
            ("w" if seg.perm & ida_segment.SEGPERM_WRITE else "-") +
            ("x" if seg.perm & ida_segment.SEGPERM_EXEC  else "-")
        )
        segments.append((seg_name, hex(seg.start_ea), hex(seg.end_ea), size_kb, perms))
    return segments


def _get_import_modules() -> Dict[str, List[str]]:
    """Return {module_name: [func_name, ...]} for all imports."""
    modules: Dict[str, List[str]] = defaultdict(list)
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i) or f"module_{i}"
        names: List[str] = []

        def _cb(ea, name, ordinal, _buf=names):
            _buf.append(name if name else f"ordinal_{ordinal}")
            return True

        ida_nalt.enum_import_names(i, _cb)
        modules[module_name] = names
    return modules


# ---------------------------------------------------------------------------
# INDEX.md
# ---------------------------------------------------------------------------

def generate_index_md(
    export_dir: str,
    result: DecompileResult,
    addr_map: Dict[int, Tuple[str, int]],
    binary_info: BinaryInfo,
    chunk_count: int,
) -> None:
    """
    Write INDEX.md — the master navigation file for AI analysis.

    Sections:
      1. How-to-use preamble
      2. Entry points (exports)
      3. Hot functions (most callers, good starting points)
      4. Complete function table (address-sorted, markdown)
      5. Failure / skip summary
    """
    exports = _get_exports()
    export_addrs = {ea for ea, _ in exports}

    funcs_by_addr = sorted(result.functions, key=lambda f: f.addr)
    hot = sorted(result.functions, key=lambda f: len(f.callers), reverse=True)[:10]

    path = os.path.join(export_dir, "INDEX.md")
    with open(path, "w", encoding="utf-8") as fh:
        # ----- title / metadata -----
        fh.write(f"# Function Index: {binary_info.name}\n\n")
        fh.write(
            f"> **{binary_info.bitness} {binary_info.processor} {binary_info.filetype}** | "
            f"Base: `{binary_info.min_ea}` | Entry: `{binary_info.entry_point}`\n\n"
        )
        fh.write(
            f"> Functions: **{len(result.functions)}** decompiled into **{chunk_count}** chunks | "
            f"{len(result.failed)} failed | {len(result.skipped)} skipped\n\n"
        )

        # ----- how to use -----
        fh.write("## How to Use\n\n")
        fh.write("1. Scan this file to find functions of interest (by name, address, or call count).\n")
        fh.write("2. Open the listed chunk file and jump to the given line number.\n")
        fh.write("3. Each chunk file starts with its own **MINI-INDEX** — use it to locate "
                 "any function within that file without reading from the top.\n")
        fh.write("4. `strings.txt` lists all string literals with addresses.\n")
        fh.write("5. `imports.txt` lists all imported symbols grouped by module.\n")
        fh.write("6. For memory bytes, disassembly, or live type data, use **MCP tools** "
                 "(see `SUMMARY.md`).\n\n")

        # ----- entry points -----
        if exports:
            fh.write("## Entry Points (Exports)\n\n")
            for ea, name in sorted(exports, key=lambda x: x[0]):
                if ea in addr_map:
                    cf, ln = addr_map[ea]
                    fh.write(f"- `{name}` `{hex(ea)}` → `decompile/{cf}` line {ln}\n")
                else:
                    fh.write(f"- `{name}` `{hex(ea)}` → *not decompiled*\n")
            fh.write("\n")

        # ----- hot functions -----
        if hot and hot[0].callers:  # only show when there is meaningful data
            fh.write("## Hot Functions (most callers — good analysis anchors)\n\n")
            for f in hot:
                if not f.callers:
                    continue
                if f.addr in addr_map:
                    cf, ln = addr_map[f.addr]
                    fh.write(
                        f"- `{f.name}` `{hex(f.addr)}` — "
                        f"**{len(f.callers)}** callers → `decompile/{cf}` line {ln}\n"
                    )
            fh.write("\n")

        # ----- complete function table -----
        fh.write("## Complete Function List\n\n")
        fh.write("Legend: ⚑ = exported symbol\n\n")
        fh.write("| Function | Address | File | Line | Callers | Callees |\n")
        fh.write("|----------|---------|------|-----:|--------:|--------:|\n")

        for f in funcs_by_addr:
            marker = " ⚑" if f.addr in export_addrs else ""
            if f.addr in addr_map:
                cf, ln = addr_map[f.addr]
                file_col, line_col = f"`{cf}`", str(ln)
            else:
                file_col, line_col = "*n/a*", "-"

            fh.write(
                f"| `{f.name}`{marker} | `{hex(f.addr)}` | {file_col} | {line_col} "
                f"| {len(f.callers)} | {len(f.callees)} |\n"
            )
        fh.write("\n")

        # ----- failures / skips -----
        if result.failed:
            fh.write(f"## Decompilation Failures ({len(result.failed)})\n\n")
            fh.write("See `decompile_failed.txt` for the full list with reasons.\n\n")
        if result.skipped:
            fh.write(f"## Skipped Functions ({len(result.skipped)})\n\n")
            fh.write("See `decompile_skipped.txt` (library / invalid functions).\n\n")


# ---------------------------------------------------------------------------
# SUMMARY.md
# ---------------------------------------------------------------------------

def generate_summary_md(
    export_dir: str,
    result: DecompileResult,
    addr_map: Dict[int, Tuple[str, int]],
    binary_info: BinaryInfo,
    string_count: int,
    import_count: int,
) -> None:
    """
    Write SUMMARY.md — high-level binary overview and MCP usage guide.

    Sections:
      1. File information table
      2. Segment map
      3. Exports
      4. Imports by module (condensed)
      5. MCP tools reference table
    """
    exports = _get_exports()
    segments = _get_segments()
    modules = _get_import_modules()

    path = os.path.join(export_dir, "SUMMARY.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# Binary Summary: {binary_info.name}\n\n")

        # ----- file info -----
        fh.write("## File Information\n\n")
        fh.write("| Property | Value |\n|----------|-------|\n")
        fh.write(f"| File | `{binary_info.name}` |\n")
        fh.write(f"| Format | {binary_info.filetype} |\n")
        fh.write(f"| Architecture | {binary_info.processor} {binary_info.bitness} |\n")
        fh.write(f"| Entry Point | `{binary_info.entry_point}` |\n")
        fh.write(f"| Address Range | `{binary_info.min_ea}` – `{binary_info.max_ea}` |\n")
        fh.write(f"| Functions decompiled | {len(result.functions)} |\n")
        fh.write(f"| Strings | {string_count} (see `strings.txt`) |\n")
        fh.write(f"| Imports | {import_count} (see `imports.txt`) |\n\n")

        # ----- segments -----
        if segments:
            fh.write("## Segments\n\n")
            fh.write("| Name | Start | End | Size | Perms |\n")
            fh.write("|------|-------|-----|-----:|-------|\n")
            for seg_name, start, end, size_kb, perms in segments:
                fh.write(f"| `{seg_name}` | `{start}` | `{end}` | {size_kb} KB | `{perms}` |\n")
            fh.write("\n")

        # ----- exports -----
        if exports:
            fh.write("## Exports\n\n")
            for ea, name in sorted(exports, key=lambda x: x[0]):
                if ea in addr_map:
                    cf, ln = addr_map[ea]
                    fh.write(f"- `{hex(ea)}` `{name}` → `decompile/{cf}` line {ln}\n")
                else:
                    fh.write(f"- `{hex(ea)}` `{name}` → *not decompiled*\n")
            fh.write("\n")

        # ----- imports by module -----
        if modules:
            fh.write("## Imports by Module\n\n")
            _MAX_SHOW = 40
            for module_name in sorted(modules.keys()):
                names = modules[module_name]
                shown = names[:_MAX_SHOW]
                tail = f" *(+{len(names) - _MAX_SHOW} more)*" if len(names) > _MAX_SHOW else ""
                inline = ", ".join(f"`{n}`" for n in shown) + tail
                fh.write(f"**{module_name}** ({len(names)})  \n{inline}\n\n")

        # ----- MCP tools guide -----
        fh.write("## When to Use MCP Tools\n\n")
        fh.write(
            "The chunk files (`decompile/`) and symbol tables cover source-level analysis. "
            "Reach for MCP tools when you need lower-level or live data:\n\n"
        )
        fh.write("| Need | MCP Tool |\n|------|----------|\n")
        rows = [
            ("Raw bytes / hexdump at an address",        "`get_bytes(addr, size)`"),
            ("Disassembly of a function or region",      "`disasm(addr)`"),
            ("Read a null-terminated string at addr",    "`get_string(addr)`"),
            ("Read a typed data structure",              "`read_struct(name, addr)`"),
            ("Live cross-references (callers/callees)",  "`xrefs_to(addr)` / `xrefs_from(addr)`"),
            ("Infer or apply C types",                   "`infer_types(addr)` / `set_type(addr, type)`"),
            ("Rename a symbol or add a comment",         "`rename(addr, name)` / `set_comments(addr, text)`"),
            ("Pattern-search for bytes",                 "`find_bytes(pattern)`"),
            ("Re-decompile after modifying types/names", "`decompile(addr)`"),
            ("Inspect the stack frame of a function",    "`stack_frame(addr)`"),
        ]
        for need, tool in rows:
            fh.write(f"| {need} | {tool} |\n")
        fh.write("\n")


# ---------------------------------------------------------------------------
# CLAUDE.md  (auto-loaded by Claude Code when started in the export directory)
# ---------------------------------------------------------------------------

def generate_claude_md(
    export_dir: str,
    result: DecompileResult,
    addr_map: Dict[int, Tuple[str, int]],
    binary_info: BinaryInfo,
    chunk_count: int,
    string_count: int,
    import_count: int,
) -> None:
    """
    Write CLAUDE.md into the export directory.

    This file is automatically read by Claude Code on startup (when the user
    runs `claude` inside the export directory), giving it full context about
    the binary and the two-layer analysis workflow without any manual setup.
    """
    import datetime
    exports = _get_exports()
    export_addrs = {ea for ea, _ in exports}

    # Collect chunk filenames in order
    chunks_seen: list = []
    for f in sorted(result.functions, key=lambda x: x.addr):
        if f.addr in addr_map:
            cf = addr_map[f.addr][0]
            if cf not in chunks_seen:
                chunks_seen.append(cf)

    path = os.path.join(export_dir, "CLAUDE.md")
    with open(path, "w", encoding="utf-8") as fh:

        # ---- header ----
        fh.write(f"# CLAUDE.md — Reverse Engineering: {binary_info.name}\n\n")
        fh.write(
            f"This directory contains an IDA Pro export of **{binary_info.name}** "
            f"({binary_info.bitness} {binary_info.processor} {binary_info.filetype}).  \n"
            f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
        )

        # ---- binary snapshot ----
        fh.write("## Binary Snapshot\n\n")
        fh.write("| Property | Value |\n|----------|-------|\n")
        fh.write(f"| File | `{binary_info.name}` |\n")
        fh.write(f"| Format | {binary_info.filetype} |\n")
        fh.write(f"| Architecture | {binary_info.processor} {binary_info.bitness} |\n")
        fh.write(f"| Entry point | `{binary_info.entry_point}` |\n")
        fh.write(f"| Address range | `{binary_info.min_ea}` – `{binary_info.max_ea}` |\n")
        fh.write(f"| Functions decompiled | {len(result.functions)} |\n")
        fh.write(f"| Decompile chunks | {chunk_count} files in `decompile/` |\n")
        fh.write(f"| Strings | {string_count} |\n")
        fh.write(f"| Imports | {import_count} |\n")
        fh.write(f"| Exports | {len(exports)} |\n\n")

        # ---- file map ----
        fh.write("## Files in This Directory\n\n")
        fh.write("| File | Purpose | Read when |\n")
        fh.write("|------|---------|----------|\n")
        fh.write("| `INDEX.md` | Function name/address → chunk file + line number | Finding any function |\n")
        fh.write("| `SUMMARY.md` | Arch, segments, imports by module, exports | First orientation |\n")
        fh.write("| `strings.txt` | All string literals with addresses | Keyword search |\n")
        fh.write("| `imports.txt` | Imported symbols grouped by module | Understanding dependencies |\n")
        fh.write("| `exports.txt` | Exported entry points | Finding starting functions |\n")
        fh.write("| `decompile/chunk_NNN.c` | Decompiled C source (~400 KB each) | Code analysis |\n")
        fh.write("| `decompile_failed.txt` | Functions that could not be decompiled | Completeness check |\n\n")

        # ---- entry points ----
        if exports:
            fh.write("## Entry Points\n\n")
            for ea, name in sorted(exports, key=lambda x: x[0]):
                if ea in addr_map:
                    cf, ln = addr_map[ea]
                    fh.write(f"- `{name}` `{hex(ea)}` → `decompile/{cf}` line {ln}\n")
                else:
                    fh.write(f"- `{name}` `{hex(ea)}` → *not decompiled*\n")
            fh.write("\n")

        # ---- recommended workflow ----
        fh.write("## Recommended Analysis Workflow\n\n")
        fh.write("### Phase 1 — Orientation (file reads, no MCP needed)\n\n")
        fh.write("1. **Read `SUMMARY.md`** — understand the binary at a glance: "
                 "architecture, which DLLs/libraries are imported, what it exports.\n")
        fh.write("2. **Grep `strings.txt`** for keywords relevant to your hypothesis "
                 "(URLs, error messages, crypto constants, file paths).\n")
        fh.write("3. **Read `imports.txt`** — imports grouped by module reveal intent "
                 "(e.g. heavy `WinCrypt` use → crypto, `WinSock` → networking).\n")
        fh.write("4. **Read `INDEX.md`** — locate the entry points and any function "
                 "names that match your keywords; note their chunk file + line.\n\n")

        fh.write("### Phase 2 — Code Analysis (read chunk files)\n\n")
        fh.write("5. Open the target chunk file. The **MINI-INDEX** at the very top "
                 "maps every function in that file to its exact line number — "
                 "jump directly without scanning.\n")
        fh.write("6. Each function header comment shows callers and callees by name; "
                 "use `INDEX.md` to follow the call chain across chunks.\n")
        fh.write("7. When a callee is an import (e.g. `malloc`, `CreateFile`), "
                 "treat it as a known-behaviour black box.\n\n")

        fh.write("### Phase 3 — Deep Dive (MCP tools)\n\n")
        fh.write("Switch to MCP tools when the static source is insufficient:\n\n")
        fh.write("- Opaque data at a specific address needs inspection\n")
        fh.write("- A decompiled pattern only makes sense with the raw disassembly\n")
        fh.write("- You want to refine types or rename symbols to improve readability\n")
        fh.write("- You need to re-decompile after editing the IDB\n\n")

        # ---- MCP quick reference ----
        fh.write("## MCP Tool Quick Reference\n\n")
        fh.write("These tools talk to IDA Pro in real time via the `ida-pro-mcp` server.  \n")
        fh.write("Make sure `uv run ida-pro-mcp` is running and configured in your MCP client.\n\n")

        fh.write("### Inspection\n\n")
        fh.write("```\n")
        fh.write("disasm(\"0xaddr\")                    # disassembly listing\n")
        fh.write("decompile(\"0xaddr\")                 # fresh decompilation\n")
        fh.write("get_bytes(\"0xaddr\", 64)             # raw hex bytes\n")
        fh.write("get_string(\"0xaddr\")                # null-terminated string\n")
        fh.write("get_int(\"0xaddr\")                   # integer value at address\n")
        fh.write("read_struct(\"TypeName\", \"0xaddr\")   # typed struct layout\n")
        fh.write("stack_frame(\"0xaddr\")               # function stack frame\n")
        fh.write("basic_blocks(\"0xaddr\")              # control-flow blocks\n")
        fh.write("```\n\n")

        fh.write("### Cross-References\n\n")
        fh.write("```\n")
        fh.write("xrefs_to(\"0xaddr\")                  # who references this address\n")
        fh.write("xrefs_from(\"0xaddr\")                # what this address references\n")
        fh.write("callees(\"0xaddr\")                   # functions called by this one\n")
        fh.write("```\n\n")

        fh.write("### Search\n\n")
        fh.write("```\n")
        fh.write("find_bytes(\"DE AD BE EF\")           # byte-pattern search\n")
        fh.write("find_regex(\"pattern\")               # regex over disassembly text\n")
        fh.write("lookup_funcs(\"name\")                # find functions by name\n")
        fh.write("```\n\n")

        fh.write("### Type System\n\n")
        fh.write("```\n")
        fh.write("infer_types(\"0xaddr\")               # let Hex-Rays infer types\n")
        fh.write("set_type(\"0xaddr\", \"int *buf\")      # apply a C type\n")
        fh.write("declare_type(\"struct Foo { ... }\")  # define a new struct\n")
        fh.write("search_structs(\"keyword\")           # find existing struct types\n")
        fh.write("```\n\n")

        fh.write("### Annotation (edits persist in the IDB)\n\n")
        fh.write("```\n")
        fh.write("rename(\"0xaddr\", \"meaningful_name\") # rename symbol\n")
        fh.write("set_comments(\"0xaddr\", \"note\")      # add comment\n")
        fh.write("```\n\n")

        # ---- chunk file list ----
        if chunks_seen:
            fh.write("## Chunk Files\n\n")
            for cf in chunks_seen:
                # Count functions in this chunk
                n = sum(1 for v in addr_map.values() if v[0] == cf)
                fh.write(f"- `decompile/{cf}` — {n} functions\n")
            fh.write("\n")

        # ---- tips ----
        fh.write("## Tips\n\n")
        fh.write("- **Start narrow**: pick one export or one suspicious string and "
                 "trace its call chain rather than reading everything.\n")
        fh.write("- **MINI-INDEX first**: before scrolling a chunk file, read its "
                 "MINI-INDEX (top of file) to jump directly to the right line.\n")
        fh.write("- **Rename early**: use `rename()` as soon as you understand a "
                 "function — subsequent `decompile()` calls will use the new name "
                 "in caller code, making the analysis much clearer.\n")
        fh.write("- **`INDEX.md` is your map**: whenever you see an address or "
                 "function name you want to follow, look it up in `INDEX.md` "
                 "to find its chunk and line without searching every file.\n")
