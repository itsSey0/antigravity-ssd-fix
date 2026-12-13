# antigravity-ssd-fix

Cross-platform diagnostic, `app_storage.json` cleaner, and binary patcher for the **Google Antigravity** (IDE & `agy` CLI) SSD write-amplification bug.

- **Pure Python 3 standard library** - zero external dependencies (`pip install` not required).
- **Two independent fixes:**
  1. **`clean-storage` (zero binary risk, Windows / macOS / Linux):** prunes multi-megabyte inline `imageSelection.croppedMedia` blobs inside `app_storage.json` that force Electron's `StorageManager` to rewrite tens of MB on every UI state change.
  2. **`patch` (Windows PE, Linux ELF, macOS Mach-O - x86_64 & ARM64):** patches `LogProgress` + `waitInBackground.func1` in `language_server` (IDE) and `agy` (CLI) to perform **true `O_APPEND` O(delta)** writes instead of rewriting the entire `task-*.log` every second.

---

## Root Cause (Reverse-Engineered from Official Binaries)

Disassembling `language_server` (IDE `2.40.0`) and `agy` (CLI `1.5.30`) reveals **two interlocking bugs**:

1. **`task.(*taskImpl).LogProgress(ctx, msg, overwrite)`**
   - When `overwrite == true`: calls `fs.Path.WriteFile` → `os.OpenFile(..., O_WRONLY|O_CREATE|O_TRUNC, 0644)` (truncates to 0 and rewrites the entire file).
   - When `overwrite == false` (append mode): calls `fs.Path.ReadFile` (reads the whole log into RAM), concatenates `msg`, and calls `fs.Path.WriteFile` - **still truncating and rewriting the entire file**.
   - Meanwhile, `fs.Path.AppendFile` → `local.(*FS).AppendFile` (`os.OpenFile(..., O_WRONLY|O_CREATE|O_APPEND, 0644)`) **already exists in the same binary with the exact same Go ABI signature**, unused by `LogProgress`.
2. **`(*runningCommand).waitInBackground` + `waitInBackground.func1`** (`oneharness`)
   - Polls `cmd.Output()` on a **1-second ticker** (`time.NewTicker(1s)`) with no size cap.
   - Whenever output changes by even 1 byte, it sanitizes the **entire** accumulated buffer and calls `LogProgress(ctx, sanitized, true)`, causing quadratic **$O(N \cdot T)$** disk writes.
   - *(Note: the older legacy `RunCommandHandler` path caps output at 256 KiB via `truncateTaskLogOutput`, whereas the newer `oneharness` path has neither a cap nor delta appends.)*
3. **Bonus finding - `app_storage.json` `croppedMedia` bloat (Electron IDE)**
   - Reviewing an image can embed a 40+ MB `imageSelection.croppedMedia` payload inside `app_storage.json`'s `comments` key. Every subsequent UI state save rewrites the entire 40+ MB JSON file atomically.

---

## Measured A/B Benchmark (Live Windows Kernel `GetProcessIoCounters`)

Controlled test on official `agy.exe 1.5.30` running a background command that emits **5.00 MB** of output followed by **+10 bytes/sec for 20 seconds** (+220 bytes delta):

| Metric | Stock `agy.exe 1.5.30` | Patched `agy.exe 1.5.30` | Delta |
|---|---:|---:|---:|
| Final `task-2.log` size | 5,243,100 B | 5,243,100 B | **Bit-identical** (`sha256: 1b704baf1128b543`) |
| Process writes during 20s tail (+220 B output) | **113.61 MB** | **9.02 MB*** | **−104.59 MB** (`task-*.log` rewrites eliminated: 100.0 MB → 220 B) |
| Total process writes | **121.48 MB** | **21.45 MB** | **5.7× less total I/O** (scales quadratically on longer runs) |

**Remaining ~9 MB in `WriteTransferCount` is the final 5 MB `steps/2/output.txt` snapshot plus SQLite WAL / IPC writes (separate from `LogProgress`).*

`app_storage.json` cleanup (live IDE): **41.7 MB → 98.9 KB** (**421× smaller** per UI write).

---

## Quick Start

> **Close Antigravity / `agy` before running `clean-storage` or `patch`.**

```bash
# 1. Read-only audit (binaries status, app_storage.json bloat, task-*.log sizes)
python3 antigravity_ssd_fix.py diagnose

# 2. Quick win (zero binary risk - recommended first): clean bloated app_storage.json
python3 antigravity_ssd_fix.py clean-storage

# 3. Preview binary patch without writing anything
python3 antigravity_ssd_fix.py patch --dry-run

# 4. Apply binary patch (auto-saves .orig.bak backups; ad-hoc codesigns on macOS)
python3 antigravity_ssd_fix.py patch

# Revert to original Google binary at any time
python3 antigravity_ssd_fix.py restore
```

You can also target a specific binary explicitly with `--target /path/to/language_server`.

---

## How the Binary Patch Works (and Why It Fails Safe)

- **Dynamic symbol resolution** via Go's embedded `.gopclntab` (no hardcoded RVAs; detects if Google already fixed `LogProgress` upstream via `UPSTREAM_FIXED`).
- **`LogProgress`**: dispatches `overwrite == false` to the binary's existing `fs.Path.AppendFile` (`O_APPEND`) while keeping exact original Go call/return PCs.
- **`waitInBackground.func1`**: checks whether the new `output` extends `*lastLoggedOutput` (using the existing `runtime.memequal` safepoint).
  - If monotonic and the last byte of `last` is ASCII (`< 0x80`, preventing multi-byte UTF-8 rune splits across ticks): sanitizes and appends **only the delta** (`overwrite = false` → `O_APPEND`).
  - On first write, buffer shrink, `\r` in-place rewrite, or non-ASCII trailing byte: falls back cleanly to `overwrite = true` (`WriteFile`).
- **Go GC & Async-Preemption Safety**:
  - Reads `moduledata.gofunc` and decodes `FUNCDATA[1]` (`LocalsPointerMaps`) to **verify** that scratch stack slots are strictly non-pointer across every stackmap before writing a single byte.
  - Updates `PCDATA[1]` (`StackMapIndex`) in-place (zero varint shift) so patched code regions carry exact live pointer maps.
  - Verifies frame size and all referenced stack spill offsets; if an unknown future build differs, it **aborts cleanly without modifying the file**.
- **Platform signing**:
  - **Windows PE**: clears stale Authenticode `SECURITY` directory and recomputes the PE checksum.
  - **macOS Mach-O**: automatically runs `codesign --force --sign -` so Apple Silicon AMFI accepts the patched binary.

---

## Verification Matrix

| Target | Container / Arch | Status |
|---|---|---|
| `clean-storage` & `diagnose` | Windows / macOS / Linux | Pure JSON / filesystem - **verified live on Windows** |
| Antigravity IDE `2.40.0` (`language_server.exe`) | Windows PE `x86_64` | **Verified live** (boot + real `task-*.log` writes) + **10/10 Unicorn checks** |
| Antigravity CLI `1.5.30` (`agy.exe`) | Windows PE `x86_64` | **Verified live A/B benchmark** (bit-identical SHA-256) + **10/10 Unicorn checks** |
| Antigravity CLI `1.5.30` (`antigravity`) | Linux ELF `x86_64` | **10/10 Unicorn + `PCDATA[1]` checks** on official binary *(not yet live-tested on Linux kernel)* |
| Antigravity CLI `1.5.30` (`antigravity`) | macOS Mach-O `arm64` | **10/10 Unicorn ARM64 + `PCDATA[1]` checks** on official binary *(not yet live-tested on macOS hardware)* |

### Running the Verification Suite (Dev)

```bash
pip install unicorn
python3 tests/test_unicorn.py /path/to/language_server /path/to/agy
```

---

## Caveats & Notes

- **Experimental binary patch:** while Go GC stackmaps, spill offsets, and edge cases are strictly checked and verified in Unicorn, test on a throwaway conversation first and keep the `.orig.bak` backup (use `restore` to revert anytime).
- **macOS signing & TCC:** ad-hoc re-signing (`codesign --force --sign -`) works for standalone CLI binaries (`agy`), but modifying `language_server` inside `Antigravity.app` breaks Google's bundle signature and may trigger macOS TCC permission prompts or Gatekeeper warnings.
- **`clean-storage` scope:** does not touch binaries, but strips inline `croppedMedia` image thumbnails (>64 KB) from comment entries (comment text is kept and a fresh `.orig.bak` backup is written before modifying).
- **Auto-updates:** Antigravity updates overwrite `language_server` / `agy`. Re-run `diagnose` after an update; re-running `patch` on a fresh updated binary refreshes `.orig.bak` to the new stock build.
- **Other write paths:** SQLite conversation DBs (`page_size=32768`, WAL) are a separate upstream behavior not modified by this tool.

## License

MIT
