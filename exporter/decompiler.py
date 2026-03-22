"""
Decompilation logic: iterate all functions, skip library functions,
decompile each one, and collect caller/callee relationships.
"""

import gc
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idp
import ida_xref
import idautils
import idc

# ida_undo is only available in IDA Pro 8.3+
try:
    import ida_undo
    _HAS_IDA_UNDO = True
except ImportError:
    _HAS_IDA_UNDO = False

# How often (in functions) to flush IDA caches to prevent memory growth
_MEMORY_CLEAN_INTERVAL = 50


@dataclass
class FuncInfo:
    addr: int
    name: str
    decompiled: str
    callers: List[int] = field(default_factory=list)
    callees: List[int] = field(default_factory=list)


@dataclass
class DecompileResult:
    functions: List[FuncInfo]
    failed: List[Tuple[int, str, str]]   # (addr, name, reason)
    skipped: List[Tuple[int, str, str]]  # (addr, name, reason)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_callers(func_ea: int) -> List[int]:
    callers: set = set()
    for ref in idautils.XrefsTo(func_ea, 0):
        if ida_bytes.is_code(ida_bytes.get_full_flags(ref.frm)):
            caller_func = ida_funcs.get_func(ref.frm)
            if caller_func:
                callers.add(caller_func.start_ea)
    return sorted(callers)


def _get_callees(func_ea: int) -> List[int]:
    callees: set = set()
    func = ida_funcs.get_func(func_ea)
    if not func:
        return []
    for head in idautils.Heads(func.start_ea, func.end_ea):
        if ida_bytes.is_code(ida_bytes.get_full_flags(head)):
            for ref in idautils.XrefsFrom(head, 0):
                if ref.type in (ida_xref.fl_CF, ida_xref.fl_CN):
                    target = ida_funcs.get_func(ref.to)
                    if target:
                        callees.add(target.start_ea)
    return sorted(callees)


def _flush_caches() -> None:
    try:
        ida_hexrays.clear_cached_cfuncs()
    except Exception:
        pass
    if _HAS_IDA_UNDO:
        try:
            ida_undo.clear_undo_buffer()
        except Exception:
            pass
    gc.collect()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def collect_functions(
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> DecompileResult:
    """
    Decompile all non-library functions in the current IDB.

    Args:
        progress_cb: optional callback(current_index, total, func_name)
                     called before processing each function.

    Returns:
        DecompileResult containing successfully decompiled functions plus
        failure and skip logs.

    Raises:
        RuntimeError: if Hex-Rays decompiler is not available.
    """
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is not available")

    try:
        ida_idp.disable_undo(True)
    except Exception:
        pass

    all_funcs = list(idautils.Functions())
    total = len(all_funcs)

    functions: List[FuncInfo] = []
    failed: List[Tuple[int, str, str]] = []
    skipped: List[Tuple[int, str, str]] = []

    for idx, func_ea in enumerate(all_funcs):
        func_name = idc.get_func_name(func_ea)

        if progress_cb:
            progress_cb(idx + 1, total, func_name)

        func = ida_funcs.get_func(func_ea)
        if func is None:
            skipped.append((func_ea, func_name, "not a valid function"))
            continue

        if func.flags & ida_funcs.FUNC_LIB:
            skipped.append((func_ea, func_name, "library function"))
            continue

        dec_obj = None
        try:
            dec_obj = ida_hexrays.decompile(func_ea)
            if dec_obj is None:
                failed.append((func_ea, func_name, "decompile returned None"))
                continue

            dec_str = str(dec_obj)
            dec_obj = None  # release immediately

            if not dec_str or not dec_str.strip():
                failed.append((func_ea, func_name, "empty decompilation result"))
                continue

            functions.append(FuncInfo(
                addr=func_ea,
                name=func_name,
                decompiled=dec_str,
                callers=_get_callers(func_ea),
                callees=_get_callees(func_ea),
            ))

        except ida_hexrays.DecompilationFailure as e:
            failed.append((func_ea, func_name, f"decompilation failure: {e}"))
        except Exception as e:
            failed.append((func_ea, func_name, f"unexpected error: {e}"))
            print(f"[!] Error decompiling {func_name} at {hex(func_ea)}: {e}")
        finally:
            dec_obj = None  # ensure release even on exception

        if (idx + 1) % _MEMORY_CLEAN_INTERVAL == 0:
            _flush_caches()

    _flush_caches()

    try:
        ida_idp.disable_undo(False)
    except Exception:
        pass

    return DecompileResult(functions=functions, failed=failed, skipped=skipped)
