"""
Group decompiled functions into fixed-size chunk files.

Each chunk file contains:
  - A 4-line fixed header (separators + metadata)
  - A MINI-INDEX mapping every function name → exact line number within the file
  - The function blocks themselves (comment header + decompiled C code)

Line numbers in the mini-index are computed analytically before writing,
so no second pass over the file is needed.
"""

import os
import re
from typing import Dict, List, Tuple

import idc

from .decompiler import FuncInfo

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Default chunk size: 400 KB of UTF-8 text.
# Raise to 800 KB for large binaries, lower to 200 KB for token-sensitive workflows.
CHUNK_SIZE_THRESHOLD = 400 * 1024

# Maximum caller / callee entries to show in the per-function comment header.
_MAX_REFS = 8

# ---------------------------------------------------------------------------
# Header line-count constants (must stay in sync with _write_chunk_file)
# ---------------------------------------------------------------------------
#  Line 1      : separator "// ==="
#  Line 2      : "// CHUNK NNN/TTT | Functions: N | ~X KB"
#  Line 3      : "// Binary: <name>"
#  Line 4      : separator "// ==="
#  Line 5      : "// MINI-INDEX ..."
#  Lines 6..N+5: one entry per function  (N = len(funcs))
#  Line N+6    : closing separator "// ==="
#  Line N+7    : blank line
#  Line N+8    : first function block starts  ← first_func_line
_FIXED_HEADER   = 4   # lines 1-4
_MINI_LABEL     = 1   # line 5
_MINI_CLOSE     = 1   # closing separator
_POST_BLANK     = 1   # blank line between header and code


def _first_func_line(n_funcs: int) -> int:
    """Return the 1-based line number where the first function block starts."""
    return _FIXED_HEADER + _MINI_LABEL + n_funcs + _MINI_CLOSE + _POST_BLANK + 1


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _resolve_name(addr: int) -> str:
    """Return 'name(0xaddr)' when a name is known, otherwise '0xaddr'."""
    name = idc.get_func_name(addr)
    return f"{name}({hex(addr)})" if name else hex(addr)


def _build_func_block(info: FuncInfo) -> str:
    """
    Build the text block for one function:
      - 4-line comment header with name, address, callers, callees
      - decompiled C code
      - trailing blank line (separator between functions)
    """
    def _fmt(addrs: List[int]) -> str:
        parts = [_resolve_name(a) for a in addrs[:_MAX_REFS]]
        if len(addrs) > _MAX_REFS:
            parts.append(f"... +{len(addrs) - _MAX_REFS} more")
        return ", ".join(parts) if parts else "none"

    comment = (
        f"/* func: {info.name} | addr: {hex(info.addr)}\n"
        f" * callers ({len(info.callers)}): {_fmt(info.callers)}\n"
        f" * callees ({len(info.callees)}): {_fmt(info.callees)}\n"
        f" */\n"
    )
    return comment + info.decompiled.rstrip("\n") + "\n\n"


def _write_chunk_file(
    path: str,
    filename: str,
    funcs: List[FuncInfo],
    binary_name: str,
    chunk_num: int,
    total_chunks: int,
    addr_map: Dict[int, Tuple[str, int]],
) -> None:
    """
    Write one chunk file and populate addr_map with {addr: (filename, line_num)}.

    The mini-index line numbers are calculated analytically:
      first function starts at line  len(funcs) + 8
      each subsequent function starts after the previous block's newline count.
    """
    blocks = [_build_func_block(f) for f in funcs]
    approx_kb = sum(len(b.encode("utf-8")) for b in blocks) // 1024

    # ---- compute line offsets ----
    first_line = _first_func_line(len(funcs))
    offsets: Dict[int, int] = {}
    cur = first_line
    for info, block in zip(funcs, blocks):
        offsets[info.addr] = cur
        cur += block.count("\n")

    # ---- build header lines ----
    sep = "// " + "=" * 73
    max_name = max((len(f.name) for f in funcs), default=10)

    header_lines: List[str] = [
        sep,
        f"// CHUNK {chunk_num:03d}/{total_chunks} | Functions: {len(funcs)} | ~{approx_kb} KB",
        f"// Binary: {binary_name}",
        sep,
        "// MINI-INDEX  (function name -> line number in this file):",
    ]
    for info in funcs:
        header_lines.append(
            f"//   [{hex(info.addr)}] {info.name:<{max_name}}  -> line {offsets[info.addr]}"
        )
    header_lines.append(sep)
    header_lines.append("")  # produces the blank line (N+7) when joined

    # ---- assemble and write ----
    content = "\n".join(header_lines) + "\n" + "".join(blocks)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)

    # ---- update caller's mapping ----
    for addr, line_num in offsets.items():
        addr_map[addr] = (filename, line_num)


def _recover_from_existing(
    path: str,
    filename: str,
    addr_map: Dict[int, Tuple[str, int]],
) -> None:
    """
    When a chunk file already exists (skip_existing=True), parse its
    mini-index to recover the addr -> (filename, line_num) mapping.
    """
    pattern = re.compile(r"//\s+\[0x([0-9a-fA-F]+)\].*->\s+line\s+(\d+)")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                m = pattern.search(line)
                if m:
                    addr_map[int(m.group(1), 16)] = (filename, int(m.group(2)))
                # Mini-index ends at the second separator line; stop early.
                elif line.startswith("// ===") and any(
                    k in addr_map for k in addr_map
                ):
                    break
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def write_chunks(
    functions: List[FuncInfo],
    output_dir: str,
    binary_name: str,
    chunk_size: int = CHUNK_SIZE_THRESHOLD,
    skip_existing: bool = True,
) -> Dict[int, Tuple[str, int]]:
    """
    Group *functions* into chunk files under *output_dir* and write them.

    Functions are sorted by address and packed into chunks by cumulative
    UTF-8 byte size of the decompiled text.  When a chunk would exceed
    *chunk_size*, the current chunk is flushed and a new one is started.

    Args:
        functions:    list of FuncInfo from collect_functions()
        output_dir:   directory to write chunk_NNN.c files into
        binary_name:  used in chunk file headers
        chunk_size:   maximum UTF-8 byte budget per chunk file
        skip_existing: if True, recover line maps from existing chunk files
                       instead of overwriting them (resume support)

    Returns:
        Dict mapping func_addr -> (chunk_filename, line_number_in_file)
    """
    os.makedirs(output_dir, exist_ok=True)

    # Sort by address for deterministic, reproducible output.
    sorted_funcs = sorted(functions, key=lambda f: f.addr)

    # Group into chunks by cumulative decompiled text size.
    chunks: List[List[FuncInfo]] = []
    current: List[FuncInfo] = []
    current_size = 0

    for info in sorted_funcs:
        block_bytes = len(info.decompiled.encode("utf-8"))
        if current and current_size + block_bytes > chunk_size:
            chunks.append(current)
            current = []
            current_size = 0
        current.append(info)
        current_size += block_bytes

    if current:
        chunks.append(current)

    total = len(chunks)
    addr_map: Dict[int, Tuple[str, int]] = {}

    for idx, chunk_funcs in enumerate(chunks):
        chunk_name = f"chunk_{idx + 1:03d}.c"
        chunk_path = os.path.join(output_dir, chunk_name)

        if skip_existing and os.path.exists(chunk_path):
            print(f"    [skip] {chunk_name} already exists — recovering line map")
            _recover_from_existing(chunk_path, chunk_name, addr_map)
            continue

        print(f"    Writing {chunk_name} ({len(chunk_funcs)} functions)...")
        _write_chunk_file(
            chunk_path, chunk_name, chunk_funcs,
            binary_name, idx + 1, total, addr_map,
        )

    return addr_map
