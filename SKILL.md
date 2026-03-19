# Reverse Engineering with IDA Hybrid Export + MCP

A reference guide for AI-assisted binary analysis using the two-layer workflow:
**static dump** (ida-hybrid-export) + **live queries** (ida-pro-mcp).

---

## Setup Checklist

- [ ] IDA Pro has finished auto-analysis on the target binary
- [ ] `Ctrl-Shift-H` export has completed → `export-for-ai/` directory exists
- [ ] `uv run ida-pro-mcp` is running (connects to IDA's HTTP listener on `127.0.0.1:13337`)
- [ ] MCP is configured in your AI client (Claude Code, Cursor, etc.)
- [ ] Start your AI session **inside** the `export-for-ai/` directory so `CLAUDE.md` loads automatically

---

## Files in the Export Directory

| File | What it contains | Token cost |
|------|-----------------|-----------|
| `CLAUDE.md` | Workflow guide + binary snapshot (auto-loaded) | Low |
| `INDEX.md` | All functions: name, address, chunk file, line number | Medium |
| `SUMMARY.md` | Architecture, segments, imports by module, exports | Low |
| `strings.txt` | Every string literal + address | Medium–High |
| `imports.txt` | Imported symbols grouped by DLL/library | Low |
| `exports.txt` | Exported entry points | Low |
| `decompile/chunk_NNN.c` | Decompiled C source, ~400 KB each | High (per file) |

---

## Analysis Workflow

### 1. Orient (always start here)

```
Read SUMMARY.md
```
You learn: architecture, compiler hints from imports, what the binary exports,
memory layout (segments). Takes 1 read, costs few tokens.

```
Read imports.txt  (or grep for a module name)
```
Identify capability groups: crypto, networking, registry, anti-debug, etc.

### 2. Find the entry point

```
Read INDEX.md  →  look at "Entry Points" and "Hot Functions" sections
```
Pick the best starting function (usually: an export, or the function with the
most callers that relates to your hypothesis).

### 3. Follow the code

```
Read decompile/chunk_NNN.c  (chunk shown in INDEX.md for your target)
```
- The **MINI-INDEX** at the top of each chunk maps every function in that file
  to its exact line number. Go there directly.
- Each function header comment lists callers and callees **by name**.
- Chase callees by looking them up in `INDEX.md` to find their chunk + line.

### 4. Use strings as anchors

```
Grep strings.txt for keywords: "password", "http", ".dll", "decrypt", etc.
```
Each match has an address. Look that address up in `INDEX.md` or use MCP:
```
xrefs_to("0xaddr_of_string")   # which functions reference this string
```

### 5. Go deeper with MCP (on demand)

Use MCP tools when the static source isn't enough — not as a first step.

---

## MCP Tool Reference

### Inspection

| Tool | What it does |
|------|-------------|
| `disasm("addr")` | Disassembly listing of a function or address range |
| `decompile("addr")` | Fresh decompilation (picks up any renames/type changes) |
| `get_bytes("addr", N)` | Raw bytes as hex — useful for packed data, shellcode |
| `get_string("addr")` | Null-terminated string at address |
| `get_int("addr")` | Integer value (DWORD/QWORD) at address |
| `read_struct("Type", "addr")` | Lay a named struct over an address |
| `stack_frame("addr")` | Local variables and arguments of a function |
| `basic_blocks("addr")` | Control-flow graph blocks |

### Cross-references

| Tool | What it does |
|------|-------------|
| `xrefs_to("addr")` | Everything that references this address (callers, data refs) |
| `xrefs_from("addr")` | Everything this address references |
| `callees("addr")` | Functions called by this function |
| `lookup_funcs("name")` | Find functions matching a name pattern |

### Search

| Tool | What it does |
|------|-------------|
| `find_bytes("DE AD BE EF")` | Byte-pattern search across all segments |
| `find_regex("pattern")` | Regex over disassembly text |
| `find_insns("mnemonic")` | Find specific instruction patterns |

### Types

| Tool | What it does |
|------|-------------|
| `infer_types("addr")` | Let Hex-Rays infer types for a function |
| `set_type("addr", "int *buf")` | Apply a C type declaration |
| `declare_type("struct Foo {...}")` | Define a new struct / typedef |
| `search_structs("keyword")` | Find existing type definitions |
| `read_struct("Type", "addr")` | Read typed struct at address |

### Annotation (persists in the IDB)

| Tool | What it does |
|------|-------------|
| `rename("addr", "new_name")` | Rename a symbol — improves all future decompilations |
| `set_comments("addr", "text")` | Add a repeatable comment |

---

## Decision Guide: File vs MCP

```
Q: Do I understand the overall structure of the binary?
   → No  → Read SUMMARY.md first

Q: I know a function name / address I want to analyse.
   → Look it up in INDEX.md → open its chunk file → go to its line

Q: I see an address reference in decompiled code I want to follow.
   → Is it a function?  → INDEX.md lookup
   → Is it data?        → get_string() or get_bytes()
   → Is it a struct?    → read_struct() after declare_type()

Q: The decompiled code has "sub_XXXXXX" I can't understand.
   → disasm("0xXXXXXX")          to see the raw instructions
   → infer_types("0xXXXXXX")     to improve the decompilation
   → rename("0xXXXXXX", "name")  once you know what it does
   → decompile("0xXXXXXX")       to see the improved output

Q: I found a suspicious pattern and want to know where else it appears.
   → find_bytes("pattern") or find_regex("pattern")

Q: I've renamed several functions and want to see their callers with new names.
   → decompile() on the callers — renames propagate automatically
```

---

## Common Analysis Scenarios

### "Analyse crypto / obfuscation"
1. `imports.txt` → look for `CryptEncrypt`, `BCryptEncrypt`, `RC4`, `AES` etc.
2. `strings.txt` → search for key material hints, algorithm names
3. Follow the import addresses via `xrefs_to()` to find the wrapping functions
4. Read those functions in the chunk files
5. Use `read_struct()` for context structures, `get_bytes()` for key buffers

### "Find the network communication"
1. `imports.txt` → `WS2_32.dll` / `winhttp.dll` / `curl` section
2. `strings.txt` → URLs, User-Agent strings, hostnames
3. `xrefs_to("addr_of_url_string")` → function that uses it
4. Read that function + its callers in the chunk files

### "Understand an unknown sub_XXXXXX"
1. `INDEX.md` → find it, note callers count and callees
2. Open its chunk file at the given line
3. If decompiled code is unclear: `disasm("addr")` for raw instructions
4. `infer_types("addr")` → `decompile("addr")` for a better view
5. `rename("addr", "meaningful_name")` once you understand it

### "Verify a hypothesis about binary behaviour"
1. Identify key functions from strings / imports
2. Read their decompiled code in chunk files
3. Use `xrefs_to()` / `xrefs_from()` to confirm control-flow assumptions
4. Use `find_bytes()` to locate hardcoded constants
