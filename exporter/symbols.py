"""
Export symbol tables from the current IDB:
  - strings.txt   : all strings with address, type and content
  - imports.txt   : import table grouped by module
  - exports.txt   : export table
"""

import os
from collections import defaultdict
from typing import Dict, List, Tuple

import ida_entry
import ida_nalt
import idautils


def export_strings(export_dir: str) -> int:
    """
    Write all strings to <export_dir>/strings.txt.
    Returns the number of strings written.
    """
    path = os.path.join(export_dir, "strings.txt")
    count = 0

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# String Table\n")
        fh.write("# Format: address | length | type | content\n")
        fh.write("# " + "=" * 76 + "\n\n")

        for s in idautils.Strings():
            try:
                content = str(s).replace("\n", "\\n").replace("\r", "\\r")
                str_type = {
                    ida_nalt.STRTYPE_C_16: "UTF-16",
                    ida_nalt.STRTYPE_C_32: "UTF-32",
                }.get(s.strtype, "ASCII")
                fh.write(f"{hex(s.ea)} | {s.length:5d} | {str_type:6s} | {content}\n")
                count += 1
            except Exception:
                continue

    return count


def export_imports(export_dir: str) -> int:
    """
    Write the import table to <export_dir>/imports.txt, grouped by module.
    Returns the total number of imported symbols.
    """
    path = os.path.join(export_dir, "imports.txt")

    # Collect: module_name -> [(ea, label)]
    modules: Dict[str, List[Tuple[int, str]]] = defaultdict(list)

    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i) or f"module_{i}"
        entries: List[Tuple[int, str]] = []

        def _cb(ea, name, ordinal, _buf=entries):
            _buf.append((ea, name if name else f"ordinal_{ordinal}"))
            return True

        ida_nalt.enum_import_names(i, _cb)
        modules[module_name].extend(entries)

    total = sum(len(v) for v in modules.values())

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Import Table (grouped by module)\n")
        fh.write("# Format: address | function_name\n")
        fh.write("# " + "=" * 76 + "\n\n")

        for module_name in sorted(modules.keys()):
            entries = sorted(modules[module_name], key=lambda x: x[0])
            fh.write(f"## {module_name} ({len(entries)} imports)\n")
            for ea, label in entries:
                fh.write(f"  {hex(ea)} | {label}\n")
            fh.write("\n")

    return total


def export_exports(export_dir: str) -> int:
    """
    Write the export table to <export_dir>/exports.txt.
    Returns the number of exports.
    """
    path = os.path.join(export_dir, "exports.txt")
    count = ida_entry.get_entry_qty()

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Export Table\n")
        fh.write("# Format: address | name\n")
        fh.write("# " + "=" * 76 + "\n\n")

        for i in range(count):
            ordinal = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ordinal)
            name = ida_entry.get_entry_name(ordinal) or f"ordinal_{ordinal}"
            fh.write(f"{hex(ea)} | {name}\n")

    return count
