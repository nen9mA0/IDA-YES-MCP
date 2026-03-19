"""
IDA-YES-MCP for AI Analysis
==================================
Combines the best of the no-MCP and MCP approaches:

  - Exports decompiled C code into a small number of chunked files
    (not one file per function), each with a precise MINI-INDEX at the top.
  - Exports strings, imports (grouped by module), and exports.
  - Does NOT dump raw memory — use the MCP server for on-demand byte/
    disassembly queries instead.
  - Generates INDEX.md (master navigation) and SUMMARY.md (binary overview +
    MCP usage guide) so an AI can orient itself with a single file read.

Hotkey : Ctrl-Shift-H
Menu   : Edit → Plugins → IDA-YES-MCP Export for AI
"""

import os

import ida_auto
import ida_idaapi
import ida_kernwin
import ida_nalt

from exporter.chunker import write_chunks, CHUNK_SIZE_THRESHOLD
from exporter.decompiler import collect_functions
from exporter.indexer import generate_claude_md, generate_index_md, generate_summary_md, get_binary_info
from exporter.symbols import export_exports, export_imports, export_strings

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Adjust chunk size here if needed.
# 400 KB  → ~100-300 functions per file for typical binaries
# 800 KB  → fewer, larger files (saves tool calls; may approach context limits)
# 200 KB  → more, smaller files (better for very large functions)
CHUNK_SIZE = CHUNK_SIZE_THRESHOLD


# ---------------------------------------------------------------------------
# Core export logic
# ---------------------------------------------------------------------------

def _get_idb_dir() -> str:
    idb_path = ida_nalt.get_input_file_path()
    if not idb_path:
        try:
            import ida_loader
            idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        except Exception:
            pass
    return os.path.dirname(idb_path) if idb_path else os.getcwd()


def _write_log(path: str, title: str, entries: list) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# {title} ({len(entries)} functions)\n")
        fh.write("# Format: address | name | reason\n")
        fh.write("# " + "=" * 76 + "\n\n")
        for addr, name, reason in entries:
            fh.write(f"{hex(addr)} | {name} | {reason}\n")


def do_export(
    export_dir: str = None,
    ask_user: bool = True,
    skip_auto_analysis: bool = False,
) -> None:
    """
    Main export entry point.

    Args:
        export_dir:          destination directory; None = ask or use default
        ask_user:            show IDA dialogs for directory choice
        skip_auto_analysis:  skip ida_auto.auto_wait() (use when IDA has
                             already finished analysing the binary)
    """
    print("=" * 60)
    print("IDA-YES-MCP Export for AI Analysis")
    print("=" * 60)

    if not skip_auto_analysis:
        print("[*] Waiting for auto-analysis to complete...")
        ida_auto.auto_wait()
    else:
        print("[*] Skipping auto-analysis wait")

    # ---- resolve export directory ----
    if export_dir is None:
        default_dir = os.path.join(_get_idb_dir(), "export-for-ai")

        if ask_user:
            choice = ida_kernwin.ask_yn(
                ida_kernwin.ASKBTN_YES,
                f"Export to default directory?\n\n{default_dir}\n\n"
                "Yes: Use default\nNo: Choose custom\nCancel: Abort",
            )
            if choice == ida_kernwin.ASKBTN_CANCEL:
                print("[*] Export cancelled")
                return
            elif choice == ida_kernwin.ASKBTN_NO:
                chosen = ida_kernwin.ask_str(default_dir, 0, "Enter export directory:")
                if not chosen:
                    print("[*] Export cancelled")
                    return
                export_dir = chosen
            else:
                export_dir = default_dir
        else:
            export_dir = default_dir

    decompile_dir = os.path.join(export_dir, "decompile")
    os.makedirs(decompile_dir, exist_ok=True)

    binary_info = get_binary_info()
    print(f"[+] Binary : {binary_info.name}")
    print(f"[+] Arch   : {binary_info.bitness} {binary_info.processor} {binary_info.filetype}")
    print(f"[+] Output : {export_dir}\n")

    # ---- step 1: symbol tables ----
    print("[1/4] Exporting symbol tables...")
    string_count = export_strings(export_dir)
    import_count = export_imports(export_dir)
    export_count = export_exports(export_dir)
    print(f"      strings={string_count}  imports={import_count}  exports={export_count}\n")

    # ---- step 2: decompile ----
    print("[2/4] Decompiling functions...")

    _last_pct = [-1]

    def _progress(current: int, total: int, name: str) -> None:
        pct = 100 * current // total
        if pct != _last_pct[0] and (pct % 5 == 0 or current == total):
            _last_pct[0] = pct
            print(f"      [{pct:3d}%] {current}/{total}  {name}")

    try:
        result = collect_functions(progress_cb=_progress)
    except RuntimeError as e:
        print(f"[!] {e}")
        print("[!] Decompilation unavailable — symbol tables have been exported.")
        return

    total_funcs = len(result.functions) + len(result.failed) + len(result.skipped)
    print(
        f"      Total={total_funcs}  "
        f"decompiled={len(result.functions)}  "
        f"failed={len(result.failed)}  "
        f"skipped={len(result.skipped)}\n"
    )

    # ---- step 3: write chunks ----
    print("[3/4] Writing decompile chunks...")
    addr_map = write_chunks(
        result.functions,
        decompile_dir,
        binary_name=binary_info.name,
        chunk_size=CHUNK_SIZE,
        skip_existing=True,
    )
    chunk_count = len({v[0] for v in addr_map.values()}) if addr_map else 0
    print(f"      {chunk_count} chunk file(s) written to decompile/\n")

    # ---- step 4: index files ----
    print("[4/4] Generating CLAUDE.md, INDEX.md and SUMMARY.md...")
    generate_claude_md(export_dir, result, addr_map, binary_info, chunk_count, string_count, import_count)
    generate_index_md(export_dir, result, addr_map, binary_info, chunk_count)
    generate_summary_md(export_dir, result, addr_map, binary_info, string_count, import_count)

    # ---- failure / skip logs ----
    if result.failed:
        _write_log(
            os.path.join(export_dir, "decompile_failed.txt"),
            "Decompilation failures",
            result.failed,
        )
    if result.skipped:
        _write_log(
            os.path.join(export_dir, "decompile_skipped.txt"),
            "Skipped (library / invalid)",
            result.skipped,
        )

    print()
    print("=" * 60)
    print("[+] Export complete!")
    print(f"    {export_dir}")
    print("=" * 60)
    ida_kernwin.info(f"Export complete!\n\n{export_dir}")


# ---------------------------------------------------------------------------
# IDA Plugin class
# ---------------------------------------------------------------------------

class IDAYESMCPExportPlugin(ida_idaapi.plugin_t):
    flags        = ida_idaapi.PLUGIN_KEEP
    comment      = "IDA-YES-MCP export for AI analysis — chunked decompile + index files"
    help         = "Export decompiled functions into chunked files with INDEX.md navigation"
    wanted_name  = "IDA-YES-MCP Export for AI"
    wanted_hotkey = "Ctrl-Shift-H"

    def init(self) -> int:
        print(f"[+] {self.wanted_name} plugin loaded  (hotkey: {self.wanted_hotkey})")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg: int) -> None:
        try:
            choice = ida_kernwin.ask_yn(
                ida_kernwin.ASKBTN_YES,
                "Has auto-analysis already completed?\n\n"
                "Yes  : Skip the wait (faster)\n"
                "No   : Wait for auto-analysis to finish\n"
                "Cancel: Abort",
            )
            if choice == ida_kernwin.ASKBTN_CANCEL:
                return
            do_export(skip_auto_analysis=(choice == ida_kernwin.ASKBTN_YES))
        except Exception as e:
            import traceback
            traceback.print_exc()
            ida_kernwin.warning(f"Export failed!\n\n{e}")

    def term(self) -> None:
        print(f"[-] {self.wanted_name} plugin unloaded")


def PLUGIN_ENTRY() -> IDAYESMCPExportPlugin:
    return IDAYESMCPExportPlugin()


# ---------------------------------------------------------------------------
# Standalone / batch script support
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import idc

    argc = int(idc.eval_idc("ARGV.count"))
    exp_dir   = idc.eval_idc("ARGV[1]") if argc >= 2 else None
    skip_wait = idc.eval_idc("ARGV[2]") == "1" if argc >= 3 else False

    do_export(exp_dir, ask_user=False, skip_auto_analysis=skip_wait)

    if argc >= 2:
        idc.qexit(0)
