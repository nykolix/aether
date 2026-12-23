# Aether

A from-scratch, external Roblox script runner for Windows x64. It reads the game's
memory from outside the client (no DLL injection, no hooks, no writes) and runs Lua
in its own copy of Luau, the Lua dialect Roblox uses.

```
+-------------------+     NtReadVirtualMemory (read-only)     +------------------+
| aether.exe        | ------------------------------------> | RobloxPlayerBeta |
|  luau VM + API    | <------------------------------------ |  (untouched)     |
|  memory bridge    |   instance tree / names / classes       +------------------+
+-------------------+
```

## What is here

- `src/syscall.cpp` - PEB walk to `ntdll`, export resolution without
  `GetProcAddress`, direct `syscall` stubs (`4C 8B D1 B8 <ssn> 0F 05 C3`) for
  `NtOpenProcess`, `NtReadVirtualMemory`, `NtQueryInformationProcess`,
  `NtQueryVirtualMemory`, `NtQuerySystemInformation`, `NtOpenFile`, `NtReadFile`,
  `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`,
  `NtWaitForSingleObject`, `NtFreeVirtualMemory`, `NtCreateSection`,
  `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtTerminateThread` (by number,
  from inside the payload) and `NtClose`. The stub page is not kept for the whole
  run: after a random 200-2000 system calls a fresh RWX page is allocated at a
  new address, the stubs are written there, and the old page is freed; the
  `--stealth` report's `stub pages` line shows how many were used.
- `src/process.cpp` - finds `RobloxPlayerBeta.exe` with
  `NtQuerySystemInformation(SystemProcessInformation)`, walks the target's PEB
  loader list to find the main module, and reads the client version by opening
  the exe with `NtOpenFile`, walking its PE resource directory to `RT_VERSION`
  and reading `VS_FIXEDFILEINFO` from the version resource itself; converts
  UTF-8 / UTF-16.
- `src/session.cpp` - the stealth read session every read goes through: the handle
  is opened for a burst of reads with `PROCESS_VM_READ |
  PROCESS_QUERY_LIMITED_INFORMATION` (read plus the limited query right; no write
  or thread-creation rights) - one burst in four opens with the alternate query
  right `PROCESS_QUERY_INFORMATION` instead, so the access mask is not a constant -
  closed again when the burst has been idle for 2-12
  ms, and every read is split into randomly sized chunks (4 KiB - 512 KiB) with
  0-2 ms jittered pauses between the read syscalls. When a burst closes, the loader
  trims its own memory: the heap is compacted and its working set emptied, so its
  footprint stays small between bursts. Before a read, the regions it
  touches are queried with `NtQueryVirtualMemory` (`MemoryBasicInformation`): a
  free, reserved, guard or no-access region makes the read fail before any read
  syscall is issued. After each real read the session issues `--decoys` decoy reads
  (default 1) of a random committed page picked from a pool of committed regions
  collected with `NtQueryVirtualMemory` and recollected on a random 1-5 minute
  schedule (entries that are no longer readable are dropped), and every burst is
  capped at 256 KiB - 1 MiB of real
  reads (random per burst): a chunk never crosses the cap, and a burst that
  reaches it ends so the next bytes open a new one. On a random part of the
  bursts (one burst in three) a range is read from its end toward its start
  instead of forward: the chunks of a read are issued from the end of the range
  downward, and a child list is walked from its last entry toward its first.
  `--rate <n>` caps how fast read syscalls go out: at most n per second
  (real and decoy reads together), sleeping briefly until the second rolls
  over when the cap would be crossed, so a script reading in a tight loop does
  not look like a scanner; without the flag (or with 0) the rate is uncapped.
  The read syscall latency is
  tracked too: a read slower than twice its recent norm (at least 0.05 ms) starts a
  2-5 second back-off with longer pauses (5-20 ms) and shorter burst caps
  (64-256 KiB), then eases back as the latency settles. `--stealth-profile <name>`
  picks quiet, balanced (default) or paranoid, which sets the decoy count, the
  jittered pauses, the burst caps, the guard pause cap and the latency back-off
  factor together; `--decoys` overrides the preset's decoy count. `--stealth`
  prints a
  report of
  what the session did. The image path comes from the target's PEB
  (`ProcessParameters.ImagePathName`), not from `QueryFullProcessImageNameW`.
- `src/scan.cpp` - wildcard AOB pattern scan over another process's module
  (`--scan "48 8B 05 ? ? ? ?"`). It walks readable regions: free, reserved, guard
  and no-access regions are skipped by their size, so a guard page is never read
  and never retried; a match has to sit inside one readable region.
- `src/inject.cpp` - the pre-injection check, the injection gate and the
  in-client executor. The check flags an anti-tamper guard (a loaded module or
  kernel driver whose name matches a placeholder guard name, or a thread whose
  start address is outside every module), guarded or no-access pages in and
  around each module, and a guard driver in the kernel driver list
  (`NtQuerySystemInformation(SystemModuleInformation)`); a check that cannot run
  counts as "detectable" too. With `--inject`, injection only happens when the
  check finds nothing (`--inject-force` injects anyway): Aether maps the
  executor image (below) into the client as a pagefile-backed section view
  (`NtCreateSection` + `NtMapViewOfSection`, so its pages report `MEM_MAPPED`
  instead of `MEM_PRIVATE`; when that fails it falls back to
  `NtAllocateVirtualMemory`, logs the fallback, and the pages are then private),
  writes the headers and sections with `NtWriteVirtualMemory`, sets each
  section's permissions with `NtProtectVirtualMemory`, writes a 16-byte jump
  stub (`mov rax, entry; jmp rax`) into a code cave in the client's own module
  picked at random among up to 64 candidates and starts the remote thread with
  `NtCreateThreadEx` at that stub
  (`rcx` = the mailbox), so the thread's start address is inside the client
  module instead of the payload entry outside every module (without a cave it
  starts at the entry). The handle is opened only for the injection, with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD`; as soon as
  the thread is started it is closed again. Every later write (a script, a loop
  start, the stop flag, a mailbox clear or the final wipe, the image's headers)
  goes through the kernel helper driver when it holds the client (`--driver`):
  the driver writes the bytes inside the kernel and no write handle of Aether's
  own is opened for the client; a driver write that fails is logged and that
  write falls back to a write handle opened for it. Without the driver each
  write opens a handle with only `PROCESS_VM_OPERATION | PROCESS_VM_WRITE` for
  that write and closes it right after, so no handle to the client carries the
  thread right after startup and no write handle is held between writes (the
  read session's handle is only open during bursts). A write that also changes
  a page's protection or frees the pages (the restored stub, the integrity
  re-apply and restore, `NtFreeVirtualMemory`) always uses a real write
  handle, even with the driver. After the stub is placed, the anti-tamper's
  integrity check sites are found and patched (below, `src/integrity.cpp`) so
  the checks do not flag the mapped pages, the stub and the patched bytes. It
  polls the mailbox through the read session until the Luau state started and
  the test script ran, reads back the neutral name the executor's thread set
  for itself (a name it could not set is logged and the run goes on), then
  overwrites the mapped image's DOS and NT headers
  (its first page) with zeros through the driver when it holds the client,
  else through a write handle opened for that write and closed right after, so
  a region scan sees executable pages without an
  MZ/PE header (a zeroing that fails is logged and the run goes on), and
  removes it before the loader exits
  (`NtUnmapViewOfSection` and the section handle closed for a section view,
  `NtFreeVirtualMemory` for a private allocation, after the executor's thread
  has ended, and the original
  bytes put back at the stub and at every patched check site; the final wipe
  goes through the driver when it holds the client, else through the removal's
  write handle, and the freed pages use a write handle opened for the removal
  when the driver held the client). After a script's
  answer (its prints and error) is read, or a loop's last prints once the loop
  has ended, the mailbox's script, output and error areas are overwritten with
  zeros and script_length and output_length reset through the driver when it
  holds the client, else through a write handle opened
  for that clear and closed right after, so script text and prints do not stay
  in the client's memory; a clear that fails is logged and the run goes on.
  When the payload is removed, the whole mailbox page (the header's magic and
  counters, the error, output and script areas, the write API block and the
  loop slots) is overwritten with zeros through the driver when it holds the
  client, else through the removal's write handle, right before it is freed, so
  a memory scan during the removal sees no mailbox
  magic; a wipe that fails is logged and the run goes on.
  Otherwise the loader stays external and read-only (no thread, no memory writes)
  and logs why.
- `src/integrity.cpp` - patching the anti-tamper's integrity checks: finds its
  check sites in the client's module - the page checks and the code-patch
  validation routines - by placeholder AOB patterns (like the signatures and
  markers: fill them in from a disassembly of the client version being
  patched), and overwrites each found site's entry with a placeholder bypass
  (`xor rax, rax; ret; nop`), making its page writable for the write and
  putting the old protection back. Sites outside an executable region are
  counted as found but not patched. The original bytes and protections are put
  back when the executor is removed. While the executor runs, every random
  200-1200 ms the patched sites are read back through the read session; at
  any site whose bytes no longer hold the bypass (the original bytes are back,
  so the client or its anti-tamper re-validated them) the bypass is rewritten
  through the injection handle (page made writable, old protection put back),
  the write count is incremented and the re-apply is logged. The `--stealth`
  report's `integrity checks` line says how many sites were found and patched,
  says `no check site found` (not clear) when none matched, and `unknown (...)`
  when the module could not be scanned; its `integrity re-apply` line says how
  many re-applications ran and whether the patched sites still held the bypass
  when the report was printed.
- `src/payload.cpp` - the executor image and its manual mapping: reads
  `aether-exec.dll` next to `aether.exe` (a self-contained PE: the Luau VM plus
  the bootstrap entry), maps `SizeOfImage` as a pagefile-backed section view
  (`NtCreateSection` with `SEC_COMMIT` and `PAGE_EXECUTE_READWRITE`, then
  `NtMapViewOfSection` with `PAGE_READWRITE`), so a region query reports
  `MEM_MAPPED` instead of `MEM_PRIVATE` (when that fails it falls back to
  `NtAllocateVirtualMemory`, logs the fallback and the pages are private), then
  writes the headers and every section at its virtual address, fixes the base
  relocations (`IMAGE_REL_BASED_DIR64`), resolves the imports against the
  client's loaded modules (reading their export tables through the read session,
  by name or ordinal) and writes the import address table, sets each section's
  permissions with `NtProtectVirtualMemory` (code execute-read, data read-write),
  and allocates the mailbox page (`magic`, `loaded`, `failed`, `stop`,
  `output_length`, `request_id`, `request_state`, `script_length`, `writes`,
  `thread_id`, `calls`, `thread_name[32]`, `error[256]`, `output[1024]`,
  `script[12288]` and the write
  API's block `api` (AETHER_EXEC_API: the DataModel and Workspace addresses
  and the name, parent, children, class and property offsets), shared with
  `src/exec_mailbox.h`). Sending a script writes the write API's offsets and
  roots, then the script (and its length), then a new request id; polling
  reads the small mailbox header back through the read session until the answer
  carries that id (and gets the writes made and the executor thread's id from
  it). Nothing is added to the client's module list. On failure everything
  mapped is freed again.
- `src/exec_payload.cpp` - the in-client executor image (`aether-exec.dll`, built
  with the static runtime so it imports only `kernel32`): the injected thread
  starts at its PE entry point (`_DllMainCRTStartup`), whose first argument is
  the mailbox Aether passed; `DllMain` recognises it by its magic and runs the
  bootstrap: starts one Luau state (kept between scripts), registers `print`
  (writes into the mailbox), `task.wait`/`wait` (yields), and the in-client
  instance API (instance proxies that read and write the client's own memory
  directly from this thread: `Name`, `ClassName`, `Parent`, `Position`,
  `Size`, `Color`, `Health`, `MaxHealth`, `WalkSpeed`, `Anchored`, `JumpPower`,
  `Jump`, `GetChildren`,
  `FindFirstChild`, `WaitForChild`, `GetFullName`, `IsA`, `GetService`, `Destroy`
  and `TakeDamage`, and the write side - assigning `Position`, `Size` (three
  numbers), `Color` (three numbers), `WalkSpeed` or `JumpPower` (one number),
  `Anchored` or `Jump` (a boolean), and
  `Instance.new`), writes its thread id, a count of the writes it made and a
  count of the client method calls it made (`Destroy`, `TakeDamage`) into the
  mailbox header, and names itself a neutral Windows-looking name
  (`RuntimeBroker`) with `NtSetInformationThread` (`ThreadNameInformation`, a
  placeholder class number; the function is found in ntdll's export table by
  walking the PEB loader list, no `GetProcAddress`) so a thread listing shows a
  named thread instead of an unnamed one, writing the name it set into the
  mailbox header (empty when it could not set one). It then loops on the
  mailbox's request id: a new id runs its
  script in a coroutine (the proxies' metatable is named "Instance", a neutral
  name, not "Aether.Instance")
  (so `task.wait` yields and resumes after the wait), writes the prints with
  the same id in `request_state` done, or the error with it failed. Background
  loops have their own request slots (`loops[4]`: request id, active, stop,
  request state, output length, writes, error[256], output[1024], so several
  loops run at once): a slot's request id changing starts a loop in that slot
  from the script in the shared script area, its own coroutine is kept and
  resumed whenever its `task.wait` ends while the same thread keeps polling
  every slot and the scripts' request id, its prints, writes, state and error
  go to its slot, and its stop flag (or the global stop flag) ends it. The
  `game` and `workspace`
  globals are set from the write API block Aether sends with each request.
- `src/profile.cpp` - the offsets profile file (`--profile <path>`, default
  `runtime.offsets`; the legacy `aether.offsets` is still loaded when
  `runtime.offsets` does not exist, and the `--stealth` report's `offsets` line
  notes it as legacy): plain text with a `version=<client version>` line beside
  the offsets, which are in the `--offsets` form
  (`name=0x...,parent=0x...,children=0x...,class=0x...,datamodel=0x...`, plus any
  known property keys `position`, `size`, `color`, `health`, `maxhealth`,
  `walkspeed`, `anchored`, `jumppower`, `jump`, and the method RVAs `destroy`,
  `take_damage`). It is
  loaded before the signature scan, and `--discover --save` writes the client
  version and what the signatures found, so a client version found once needs no
  scan on later runs. A profile whose version line does not match the running
  client still loads, with a warning that it was saved for another version.
- `src/disguise.cpp` - the loader's disguise: sets the console and window titles to
  a neutral Windows-looking name and points this process's own PEB image path,
  command line and its module entry in the PEB loader list (the
  LDR_DATA_TABLE_ENTRY's BaseDllName and FullDllName: `RuntimeBroker.exe` and
  `C:\Windows\System32\RuntimeBroker.exe`) at that name (our own static
  buffers), so a process, window or module walk of the loader does not see
  "aether" or "executor" there; a module name that cannot be rewritten is
  logged and the run goes on, and the self-check's telltale module list comes
  back empty. It also reports which file is
  running (the neutral-named copy when the loader re-executed to one) and
  `--stealth` prints what was applied.
- `src/reexec.cpp` - running from a neutral-named copy: at startup, when this
  executable's own file name contains "aether" or "executor" (any case), it is
  copied to a Windows-looking name in the temp folder, started with the
  same arguments in the same console, and the original logs the switch and
  exits; the names (`RuntimeBroker.exe` ... `RuntimeBroker9.exe`) are tried
  from a random start position, wrapping around, and the log says which start
  was picked; a stale copy from an earlier run (a name that already exists) is
  deleted first (`DeleteFileW`) and copied again, a copy that is still running
  refuses the delete and the next name is tried, and the report says whether a
  stale copy was replaced; when the copy or the start fails, it is logged and
  the run goes on from the original file. A loader started from a neutral-named
  copy in the temp folder removes the other `RuntimeBroker<N>.exe` copies left
  there by earlier runs (`DeleteFileW`, skipping the file it is running from and
  a copy that is still running), so old copies do not pile up for a folder scan
  to find; the reexec report says how many were removed and a failed delete is
  logged.
- `src/driver.cpp` - the kernel helper driver (`--driver <path>`): registers the
  `.sys` file as a demand-start service under a neutral name
  (`RuntimeBrokerHelper`, `ImagePath` `\??\<full path>`), loads it on demand with
  `NtLoadDriver`, opens `\\.\RuntimeBrokerHelper` with `NtOpenFile` and asks the driver
  (via `NtDeviceIoControlFile`: `IOCTL_AETHER_OPEN` / `CLOSE` / `QUERY` / `READ`
  / `BASIC` / `WRITE`) to open the client and serve reads, region queries and
  writes, so no
  process handle to the client sits in Aether's own handle table; on exit it
  closes the device, stops the driver with `NtUnloadDriver` and removes the
  service key. When registry access, the load or the open fails, it reports why
  and the session falls back to the user-mode handle. The driver itself is
  `driver/aether_driver.c` (built with the Windows Driver Kit), and the requests
  and IOCTL codes are shared in `src/driver_ioctl.h`. At startup, before
  anything else, `cleanup_leftover_driver` looks for the `RuntimeBrokerHelper`
  service key and the driver's device (`\\.\RuntimeBrokerHelper`) a run that
  exited abnormally left behind: it stops the still-loaded driver with
  `NtUnloadDriver` (its unload routine lets the client go and deletes its
  symbolic link and device) while the key is still there, then deletes the key,
  whether or not `--driver` is given this time, so a service or driver scan
  finds neither; the startup log and the `--stealth` report's `driver cleanup`
  line say what was cleaned up, and a failed cleanup is logged and the run goes
  on.
- `src/scrub.cpp` - the loader's own telltale strings ("aether", "executor" and the
  guard names): the words are kept XORed in a small table, and at startup every
  whole literal of them in the loader's own image is XORed in place with a runtime
  key (the section is made writable for the edit and restored), so a memory string
  scan of the loader does not find them; each use decodes them again (the log tag,
  the guard-name comparisons, the marker list), and `--stealth` prints how many
  narrow and wide literals were scrubbed. The wide (UTF-16LE) literals of the
  words are scrubbed too: a wide literal that contains one of the words is XORed
  in place as a whole (from the wide NUL before it to the wide NUL after it), and
  the uses that hold such a literal (`aether-exec.dll`, the legacy
  `aether.offsets`) decode it with `unscrub_wide`. At startup, after the disguise
  and the startup lines are printed, `scrub_heap` walks the loader's own heaps
  (the process heap and the C runtime's heap, the same `HeapLock` / `HeapWalk`
  walk the self-check uses) and overwrites every occurrence of the words in the
  busy blocks - the narrow word and its wide (UTF-16LE) form, up to 64 MiB of
  busy blocks - with the same runtime XOR, so the old command line, log lines
  and startup buffers kept in the heap do not show them; the `--stealth` report's
  `scrubbed strings` line adds how many heap hits were scrubbed, and a heap that
  cannot be walked is logged and the run goes on.
- `src/self_check.cpp` - the loader's own self-check, the reverse of the
  `--stealth` report: reads its own PEB image path and command line (and the
  console title), walks its own module list and lists names that contain a
  placeholder telltale word, walks its address space with `VirtualQuery` for
  committed `PAGE_EXECUTE_READWRITE` pages, and scans for telltale strings
  (decoded with `unscrub`) in its own image sections, in its executable file on
  disk (read up to 128 MiB from the path `GetModuleFileNameW` gives, in 64 KiB
  chunks) and in its heap (the process heap and the C runtime's own heap, both
  walked with `HeapLock` / `HeapWalk` up to 64 MiB, the hits kept in a fixed
  array so the walk allocates nothing), each hit recorded with where it was
  found (image, file or heap) and whether it is the narrow or the wide
  (UTF-16LE) form of the word; the `--stealth` report's `self-check` line shows
  what a scan of the loader would see, or `unknown (...)` when the check could
  not run, with `file unknown (...)` or `heap unknown (...)` when that part
  could not be scanned. When the
  report is printed it also runs the handle check: it enumerates the system's
  handles with `NtQuerySystemInformation` (`ExtendedHandleInformation`, or
  `SystemHandleInformation` if that is refused), keeps the ones Aether's own pid
  owns, and queries each with `NtQueryInformationProcess`
  (`ProcessBasicInformation`) to find the handles to the client, listing them
  with their granted rights and whether they are open between bursts (the burst
  handle is closed before the scan) in the report's `client handles` line, or
  `unknown (...)` when the enumeration could not run.
- `src/audit.cpp` - the `--audit` checklist (with `--stealth`): at the end, after
  the report, prints one line per known detection point with what was observed -
  open handles to the client (from the handle check), the mapped image's private
  executable pages and whether its PE header is present or zeroed (sampled
  before the payload is removed), the patched check sites and the page
  protection changes (the successful `NtProtectVirtualMemory` calls: the
  image's sections, the stub page and the patched sites), telltale strings in
  the loader's image, file and heap (from the report-time self-check), the
  executor thread's start address and name, the temp copy (the file the loader
  runs from, and whether it is a neutral-named copy in the temp folder), the
  profile file on disk, and the driver's device and service when used. Each
  line says `clear`, `visible` or `unknown (...)`; a check that could not run is
  never reported as clear, and the checklist goes to the console and, with
  `--report`, to the report file.
- `src/markers.cpp` - the anti-tamper marker scan: looks in the client's module for
  placeholder guard strings, check names and byte patterns (the same readable-region
  scan as `--scan`), and lists what was found with its RVA in the `--stealth`
  report before any game read, so a new client version can be compared with the
  previous one. A module that cannot be read is reported as `unknown (...)`, not as
  clear.
- `src/guard_watch.cpp` - watches the client's guard activity: the guard threads
  (threads that start outside the client's loaded modules) with their CPU time and
  state from the process list (`NtQuerySystemInformation`), and the guard driver.
  While a guard thread is running, or its CPU time moved since the last sample
  (taken at most every 50 ms), the session skips reads: it pauses instead of
  issuing them, for at most 500 ms per read, and the `--stealth` report's
  `guard pauses` line shows the pause count and total pause time.
- `src/dashboard.cpp` - the full-screen console dashboard: on the alternate
  screen buffer, redrawn with box-drawing characters while the loader runs -
  title bar (pid, client version, offsets source), READ-ONLY / INJECTED badge
  beside the gate verdict, six fixed-column counters (syscalls, reads, decoys,
  bursts, opens, failed), the output pane showing the newest log lines and
  script prints (the last 256 are kept in `log.hpp`), and a key bar; `Esc` closes
  it back to the prompt. Without a console it is skipped and the loader behaves
  as before.
- `src/roblox.cpp` - reads the DataModel and the instance tree (name, class,
  parent, children, path lookup) and the Part and Humanoid properties
  (`Position`, `Size`, `Color` as three floats each; `Health`, `MaxHealth`,
  `WalkSpeed`, `JumpPower` as one float; `Anchored` and `Jump` as one byte,
  each read lazily, one small read per property,
  through the session).
  Offsets are found by scanning the module with AOB signatures
  (`discover_offsets`, printed by `--discover`): each signature matches an
  instruction that reads a field, and the field offset (or the DataModel global's
  RVA, from a rip-relative displacement) is read out of the match; the
  per-version table is only the fallback. Property offsets are found the same
  way (the one-byte patterns for `anchored` and `jump` read a single byte from
  the displacement). The client's method addresses
  (`destroy` for Instance:Destroy, `take_damage` for Humanoid:TakeDamage) are
  the RVAs whose rip-relative displacement points at a matched `call`
  instruction (placeholder signatures like the others; a zero means no signature
  matched). Child pointers are independent, so a
  child list is read one pointer at a time in a random order instead of one
  linear sweep (on a backward burst the random order is walked from the last
  entry toward the first).
- `src/lua_host.cpp` - Luau state, compiler (`luau_compile` + `luau_load`) and a
  coroutine task scheduler so `task.wait` yields instead of blocking.
- `src/api.cpp` - `game`, `workspace`, instance proxies (`Name`, `ClassName`,
  `Parent`, `Position`, `Size`, `Color`, `Health`, `MaxHealth`, `WalkSpeed`,
  `Anchored`, `JumpPower`, `Jump`, `GetChildren`, `GetDescendants`,
  `FindFirstChild`, `WaitForChild`, `GetFullName`, `IsA`, `IsDescendantOf`,
  `GetService`, `HttpGet`, `Destroy`, `TakeDamage`), `task.wait/spawn/defer/delay`,
  `print`, `warn`, `typeof`, `http_request`, `tick`, `time`, `wait`, `spawn`,
  `delay`. This is the loader's own Lua host:
  it is external and read-only, so the write APIs there
  (`Part.Position =`, `Part.Size =`, `Part.Color =`, `Part.Anchored =`,
  `Humanoid.WalkSpeed =`, `Humanoid.JumpPower =`, `Humanoid.Jump =`,
  `Instance.new`) and the client method calls (`Destroy`, `TakeDamage`) only
  warn that the loader is external - they are done by the in-client
  executor's thread when the executor is running.
- `src/http.cpp` - WinHTTP client (GET/POST, headers, body, timeouts); it opens
  the session with a neutral user agent (`RuntimeBroker/1.0`), so a request does
  not say Aether.
- `src/stealth.cpp` - seeded RNG (clock, cycle counter and a stack address; no
  Win32 randomness call) for the session's chunk sizes and pauses and for the
  loader's polling loop.

## The honest part

1. **Offsets come from `--offsets`, the profile, the signatures, then the table.**
   `--offsets` wins; otherwise Aether reads the profile file (`--profile <path>`,
   default `runtime.offsets`, with the legacy `aether.offsets` still read when
   `runtime.offsets` does not exist, plain text in the `--offsets` form); otherwise it
   scans the module with the AOB signatures in `src/roblox.cpp` (each matches an
   instruction that reads a field - the field offset is the displacement inside
   the match, and the DataModel global is the RVA a rip-relative displacement
   points at); otherwise it falls back to the per-version table. `--discover`
   prints each signature, whether it matched and the offsets it yielded, and
   `--discover --save` writes a complete match to the profile, so a client version
   found once needs no scan again. The signatures and the table are *placeholders*:
   they were not read off a live client. The profile is tied to the client
   version it was saved for (a `version=` line written by `--discover --save`):
   a profile from another version is still loaded, but a normal run logs a
   warning that it was saved for another version and the `--stealth` report's
   `offsets` line says it did not match, so delete it or re-save with
   `--discover --save` when the client updates. A profile with no version line
   is warned about the same way.
   Until one of them is filled in, Aether reports `no offsets are known for client
   <version>` and exits 2 - it fails cleanly instead of poking around. This is the
   main thing to do next.
2. **The API is read-only by design.** You can inspect and read the game, but not
   `Instance.new` or `Part:Destroy()`. Those need writes or a call into the
   client, which is exactly where Hyperion (Byfron) watches. That is the trade: a
   read-only external runner is structurally quieter than an injected one (Krnl)
   and does not live in-process (Solara-style), and it is not a full replacement
   for an internal executor yet. (With the in-client executor running the write
   APIs do work, but they write at the discovered offsets - see item 29.)
3. **"Undetectable" is a moving target, not a claim.** What this approach avoids:
   modules in the PEB module list, `CreateRemoteThread`, `VirtualAllocEx`,
   `WriteProcessMemory`, page-permission changes, hooked functions, symbols in the
   target. What it does not avoid: the kernel still sees a handle opened with
   `NtOpenProcess`, and Hyperion can (and does) watch external readers by timing
   and decryption. None of this has been run against a live client on this
   machine - it was written without a Windows toolchain, so treat the first build
   as a starting point, not a verified release. `--stealth` prints what the
   session did (handle rights, opens and closes, syscall count, chunk size range,
   timing spread) and confirms it wrote nothing and changed no page protections:
   that is the loader's own account of its reads, not proof of what an anti-cheat
   sees.
4. **Luau version drift.** Aether links Luau from upstream (`FetchContent`). Roblox
   customises its own Luau, and Aether does not link against the client's VM at
   all (that is the point of being external), so a newer Luau means newer syntax
   support, not a client ABI break.
5. **The scan works region by region.** `--scan` queries each region and skips
   the unreadable ones by their size; a signature that would straddle a region
   boundary (for example a guard page) is not found, and a pattern only matches
   inside one readable region. A read whose range touches an unreadable region
   returns false without issuing any read syscall.
6. **Decoys and burst caps shape patterns; they are not a guarantee.** Decoy
   reads hit random committed pages from a pool collected once with
   `NtQueryVirtualMemory`; `--decoys 0` turns them off and `--decoys n` issues n
   decoy reads after each real read. Bursts are capped at 256 KiB - 1 MiB of real
   reads, random per burst: when a burst reaches its cap the handle is closed and
   the next read opens a new one. Child lists are read one pointer at a time in
   random order, so a list of n children costs n small reads (and n decoy reads)
   instead of one sweep.
7. **The injection gate is heuristic.** It reports a guard when a loaded module or
   kernel driver name contains a placeholder string ("hyperion", "byfron",
   "guard") - those names, like the signatures, need confirming - when a thread
   starts outside every module, when a module has `PAGE_GUARD` or `PAGE_NOACCESS`
   pages next to its image, or when a check could not run at all (an incomplete
   check skips injection). With `--inject` and a clear check, the executor image
   that is mapped in is `aether-exec.dll` (manual-mapped, see item 28), not the
   Luau VM in the loader; it still writes memory and creates a thread, which is
   why the gate exists, and an image whose thread does not end is left in place
   rather than freed under it.
8. **Properties are raw reads at the offset.** `Position`, `Size`, `Color`,
   `Health` and `MaxHealth` are read lazily, one small read per property, at the
   property offset on any instance - a non-Part or non-Humanoid instance gives
   meaningless numbers. The three-number properties come back as `{X, Y, Z}`
   tables, and the property offsets, like the rest, are placeholders until they
   are filled in from the client.
9. **The disguise is cosmetic, the copy is a copy.** The titles, this
   process's own PEB image path, command line and module entry in the PEB
   loader list (its BaseDllName and FullDllName) are rewritten to a neutral
   name, and the loader runs from a neutral-named copy in the temp folder when
   its own file name said "aether" or "executor" - but the copy is a byte copy
   of the executable, not a re-signed Windows binary: its file name says
   `RuntimeBroker.exe` while its version resource and imports are still the
   loader's, the temp copy is left on disk after exit, the PEB image path says
   `C:\Windows\System32\RuntimeBroker.exe` while the file actually running is
   in the temp folder (the self-check reports both), and a copy that cannot be
   made or started leaves the loader running from the original `aether.exe`.
10. **Guard pauses are heuristic.** The client's guard threads are the threads
    that start outside its loaded modules, and "running its check" means a guard
    thread is in the running state or its CPU time moved since the last sample
    (taken at most every 50 ms); the guard driver is found by the same
    placeholder names as the injection gate. A read that would go out while the
    guard is active is held back instead - for at most 500 ms per read - so heavy
    guard activity shows up as slower scripts, not as reads during the check.
11. **Stub page rotation only changes the fingerprint.** Each stub page is an RWX
    page in the loader's own process, freed when it is replaced (after a random
    200-2000 system calls); it changes the address and lifetime of the page, but a
    scan of the loader's own memory can still see one RWX page there.
12. **The decoy pool recollect is a visible burst of its own.** Recollecting walks
    the target's whole user address space with `NtQueryVirtualMemory` (up to a few
    thousand queries) every 1-5 minutes, so the recollect itself is a burst of
    region queries; it keeps decoys on pages that are committed now, but it does
    not make those queries quiet.
13. **Latency back-off reacts to a noisy signal.** A read slower than twice its
    recent norm (at least 0.05 ms) starts a 2-5 second back-off - pauses of 5-20
    ms and burst caps of 64-256 KiB - and the norm is a moving average, so a busy
    machine can trigger it now and then; the `latency back-off` line shows the
    count and the latency that triggered the last one.
14. **Marker matches are only as good as the list.** The marker list (guard strings,
    check names and byte patterns) is placeholder data like the signatures, so
    `nothing matched` only means those placeholders were not in the module; a
    pattern hit is evidence to compare between client versions, not proof of what
    the anti-tamper does.
15. **The alternate query right asks for more, not less.** One burst in four opens
    the handle with `PROCESS_QUERY_INFORMATION` instead of the limited query right,
    so those bursts hold slightly more access; the mix varies the access mask
    across bursts, it is not a lower profile.
16. **Trimming changes the loader's footprint, not its access pattern.** Emptying
    the working set pages the loader's own memory out; touching it again faults the
    pages back in, and the working set size read back right after a trim is not a
    steady average. It compacts the loader's own heap, not the client's.
17. **String scrubbing only hides literals in the image and the heaps it walks.**
    The image scrubbing XORs
    exact literals ("aether", "executor", the guard names) in the loader's image,
    not the file on disk, and not the same words inside longer narrow strings
    (the usage text and the report lines still contain them, so a substring scan
    can find them there); the table in `scrub.cpp` holds the words XORed with a
    fixed key, and the decoded copies exist only for the moment they are used.
    The wide (UTF-16LE) form is scrubbed too, but only in the lower-case
    spellings of the words: a wide literal that contains one of them
    (`aether-exec.dll`, the legacy `aether.offsets`) is XORed as a whole, while
    a wide literal with another case is not touched (the user agent and the
    window class are neutral names now), and the decoded copy exists on the
    heap for the moment it is used.
    The heap scrubbing runs once at startup, after the disguise and the startup
    self-check: it walks the process heap and the C runtime's heap (the same
    walk, up to 64 MiB of busy blocks) and XORs every occurrence of the words
    in the busy blocks, narrow and wide, including inside longer strings (the
    old command line, argument strings and log lines kept in the heap), so the
    same words there are no longer plain text. It does not touch heap headers
    or free blocks, it scrambles those heap bytes rather than replacing them
    with neutral text (a heap string the loader still uses later reads
    scrambled), it does not touch strings created afterwards (later log lines,
    report strings, or the file on disk), and it runs under the heap lock; a
    heap that cannot be locked or walked is logged and the run goes on. The
    self-check runs before the scrub at startup and after it when the report is
    printed, so the report-time heap hits show what the scrub left.
18. **The self-check is only what it reads.** It reports the loader's window title,
    PEB image path and command line, its module count and any module names
    containing a telltale word, its committed RWX pages, and the telltale strings
    still in its image - as typed text in the `--stealth` report; a PEB or
    process parameters that cannot be read is reported as `unknown (...)`, not as
    clear. It is the loader's own view of itself, so it shows what this code
    looks for, not what an anti-cheat scans; the string hit list stops at 16 and
    the module list at 512.
19. **Backward bursts only change the order of the same reads.** On a random
    part of the bursts the chunks of a range are issued from its end toward its
    start and a child list is walked last-to-first; the same reads are made,
    with the same sizes, pauses and decoys, and a burst that ends at its cap
    mid-range can switch direction on the next burst. A single-chunk read looks
    the same either way, and a scan still finds its matches in region order
    (the reads inside a later chunk go backward, the results are the same).
20. **The rate cap time-slices the same reads.** `--rate <n>` counts read
    syscalls (real and decoy) in one-second windows and sleeps out the rest of
    the window once n have gone out; it does not change the decoy count, the
    burst caps or the jittered pauses (those still apply, so the effective rate
    can be lower), and a read returns later, not wrong. The sleep lands before
    a read syscall, is not counted in the read latency norm, and each window is
    a fixed second from its first read, not a sliding one.
21. **The handle check only sees handles in the system list.** It runs when the
    report is printed, after the burst handle is closed, so a handle the session
    holds during a burst is gone by then and no read is issued through the
    enumeration; it keeps only handles owned by Aether's own pid (other
    processes' handles to the client are not listed), names them by querying
    `ProcessBasicInformation` on each one, reports the granted rights as
    recorded in the handle table (a `SYNCHRONIZE`-only or access-masked handle
    shows as it is, not as the access it would allow), and stops at 4096 own
    handles and 200000 entries of the list; the list itself can change between
    the enumeration and the report, and the scan's own `NtQuerySystemInformation`
    and `NtQueryInformationProcess` calls are not counted in the session's
    counters. It is what the system's handle table shows at that moment, not
    proof of what an anti-cheat's scan does with it.
22. **The string scan only matches what it looks for, where it looks.** The
    image, file and heap scans search for the same placeholder words ("aether",
    "executor", the guard names) as plain bytes and as their wide (UTF-16LE)
    form, case-sensitive, so a different case or an obfuscated copy is not
    matched (a wide hit is marked `wide`); the image scan looks only at readable sections, the file scan
    only at the first 128 MiB of the executable on disk, and the heap scan only
    at busy blocks of the process heap and the C runtime's heap (up to 64 MiB of
    them), so strings in other heaps, in mapped files or in memory the loader
    never allocated are not seen. It stops at 16 hits per place (narrow and wide
    together) and runs once at
    startup, before scripts, so strings created later are not scanned; and the
    report lists that it is a string scan of the loader's own process, not proof
    of what a YARA ruleset on the machine would match.
23. **The neutral-named copy is one copy, made once.** The switch only happens
    when the loader's own file name contains "aether" or "executor"; it copies
    the executable to the temp folder (`RuntimeBroker.exe` ... `RuntimeBroker9.exe`,
    tried from a random start position, wrapping around, so the name is not
    always the first), starts the copy with the
    same arguments, and exits - the copy's name has no telltale word, so it
    does not copy itself again. A name that already exists is a stale copy
    from an earlier run: it is deleted and copied over, and a copy that is
    still running refuses the delete and the next name is tried (the report
    says whether a stale copy was replaced and a failed delete or copy is
    logged). A copy is a byte copy: its version resource, imports and file
    contents still say the loader, it is left in the temp folder after exit,
    and the PEB image path the disguise sets (`C:\Windows\System32\RuntimeBroker.exe`)
    differs from the temp path the file is actually running from, which the
    self-check reports. When the copy cannot be made or started, the reason is
    logged and the run goes on from the original file (still called
    `aether.exe`), and any other program with "aether" or "executor" in its
    name is copied the same way.
24. **The kernel helper driver is load-on-demand and unsigned.** `--driver <path>`
    registers the `.sys` as a service under a neutral name and loads it with
    `NtLoadDriver`, which needs administrator rights and a driver the machine
    trusts (test-signed or signed; an unsigned driver fails to load and Aether
    falls back to the user-mode handle). The driver opens the client inside the
    kernel with its own kernel handle, so the client's handle table shows no
    handle owned by Aether's pid - but the driver itself stays loaded for the
    run (a driver list or a loaded-module scan sees it and its file name), the
    service key stays in the registry while it runs (removed on exit), and the
    same pacing and page checks still run: pauses, decoys, burst caps, backward
    bursts, rate cap and guard pauses are unchanged, and a read, query or write
    still goes through the driver one request at a time. The driver's reads copy
    the whole chunk in one request (`AETHER_DRIVER_MAX_READ` 512 KiB), its
    writes take the header and the bytes in one request
    (`AETHER_DRIVER_MAX_WRITE` 32 KiB, the whole mailbox page), and the
    driver's own page query and basic-info request are the same user-mode
    calls made inside the kernel, not a different check. When the driver cannot
    be loaded the session falls back to the user-mode handle, and a driver
    write that fails is logged and that write falls back to a write handle;
    the report says which path read and wrote the client. Writes that change a
    page's protection or free the pages (the restored stub, the integrity
    re-apply and restore, `NtFreeVirtualMemory`) still use a real write
    handle opened for them, even with the driver.
    A run that exits abnormally (killed, or a crash) leaves the service key in
    the registry, and usually the driver still loaded with the client open in
    it, until it is cleaned up: at startup, before anything else, Aether looks
    for the key and the device, asks the loaded driver to stop with
    `NtUnloadDriver` and deletes the key (whether or not `--driver` is given
    this time); the startup log and the `--stealth` report's `driver cleanup`
    line say what was cleaned up, and a failed cleanup (no administrator
    rights, or a driver that does not stop) is logged and the run goes on with
    the leftover still there. The cleanup itself is a registry read, a device
    open, `NtUnloadDriver` and a registry delete before the loader does
    anything else, so a scan taken earlier still sees the leftovers, and a
    driver that is still loaded when the key was deleted (the stop failed)
    cannot be stopped by the next run either.
25. **The re-check runs when the report is printed, not after it.** The
    self-check is run a second time inside the report, after the burst handle is
    closed and the run's reads and scripts are done, and its result is shown
    next to the startup one; the report lines printed after it (and any script
    prints or log lines that come later) are not in that view, and the check is
    the same one as at startup (whole-literal, case-sensitive strings, 16 hits
    a place, 128 MiB of file, 64 MiB of heap), so what was already out of its
    reach then is still out of it. A re-check that cannot run is reported as
    unknown, not as clear.
26. **The window app is a thin wrapper, built into the same aether.exe.** With
    no arguments `aether.exe` opens the window app: a dark-themed Win32 UI (no
    console window, no command-line flags) with a header (brand mark and live
    state pill, `WORKING` while a button's worker runs), a toolbar (**Inject**,
    **Run script**, **Discover offsets**, **Save offsets**, **Open...**,
    **Save...**, **Clear output**), a tabbed script editor (up to six tabs,
    `+` adds one, `x` closes one, inactive tabs keep their own text), a
    line-number gutter beside the editor, a draggable split between the editor
    and the console output pane (30-72% of the space), a sidebar (when the
    window is wide enough) showing the session, the in-client writes, calls,
    loops and integrity re-applications, and the shortcuts, and a status bar; it
    wraps the same read-only session, offsets, Lua host and API, and its output
    pane shows the same log lines the console version prints. It attaches
    read-only when Inject or Run script is first clicked and keeps that
    attachment until the window closes. **Inject** injects the in-client
    executor image on demand: it logs the gate's verdict and injects even when
    the gate finds something (like `--inject-force`); Run script uses that
    executor as it is, or, when none is running, injects only if the gate is
    clear and otherwise runs in the local Lua host. **Open...** loads a `.lua`
    file into its own tab (reusing the tab of the same path, or the active tab
    when six are open), **Save...** writes the active tab to its file (asking
    for a path the first time), and Clear output also drops the kept output
    history. The shortcuts are F6 (Inject), F5 or Ctrl+Enter (Run script),
    Ctrl+O (Open...), Ctrl+S (Save...) and Ctrl+L (Clear output). It does not
    run the dashboard or the tree browser, or use the other flags. It writes
    no log file unless a previous `runtime.offsets` exists, leaves the temp
    copies alone and only stops and removes a leftover helper driver at
    startup, and the script it runs is bounded to 30 seconds of `task.wait`
    tasks. The 50 MB build size is an embedded random resource
    (`RuntimeBrokerPayload`) that is not read at runtime, not more code. With
    arguments (or with `--cli` alone) the same `aether.exe` is the console
    version: it attaches to the parent's console (or opens a console window
    when it has arguments and no parent console is there), binds its standard
    streams to it in UTF-8, and is the same never-run-against-a-live-client
    code for the flags, the dashboard and scripts from stdin.
27. **A forced injection is detectable by design.** `--inject-force` skips the
    gate, not the detection: the payload is still mapped memory (not in the
    client's module list) started by a thread that jumps from a stub inside the
    client's module to the payload entry (or starts at that entry outside the
    modules when no code cave was found), and its thread start and memory
    protection change are what the guard checks. So a clear check only means
    the check found nothing at that moment, and a forced injection is the one
    most likely to be seen; nothing here hides the payload from a guard that is
    running or looks later.
28. **The in-client executor only runs the script you give it, plain.** The
    mapped image is `aether-exec.dll`, manual-mapped by Aether's own loader code
    (not by the Windows loader): headers, sections, `IMAGE_REL_BASED_DIR64`
    relocations and imports resolved against the client's loaded modules by
    reading their export tables (an import from a module the client does not
    have loaded fails the mapping, and forwarded exports are not followed). The
    image must sit next to `aether.exe` and be built with the static runtime
    (it is built that way, so it should import only `kernel32`). The thread
    starts at a 16-byte jump stub written into a code cave (16-byte aligned
    00 or CC padding) in the client's own module, so the start address is
    inside that module; the cave is found by scanning the module's executable
    regions (every candidate is collected up to 64 and one is picked at
    random, so the patched address is not always the same), and the stub's
    bytes and page protection are put back when the
    executor is removed, but the cave itself stays Aether's write in the
    client's module (it is not patched into any integrity check), and when no
    cave is found the thread starts at the image's own entry point outside
    every module. The image's pages are mapped as a pagefile-backed section
    view (`MEM_MAPPED` to a region query) when the kernel allows it, or as a
    private allocation (`MEM_PRIVATE`, logged) when that fails; either way
    they are memory a region scan can see, not in the client's module list,
    and the guard's integrity checks are patched only at the sites its
    placeholder patterns find: a page check or code-patch check the patterns
    miss (or none found at all) is reported as found-and-patched or as no
    site found, not as clear, and the bypass (`xor rax, rax; ret; nop`) is a
    placeholder like the patterns, so a check that expects another value for
    "clear" or one the bypass itself trips is not covered. A script sent
    through the mailbox is capped at 12287 bytes and its prints at 1024 bytes,
    and it runs with `print`, `task`, `wait` and the in-client instance API
    (below); the Luau state lives inside the client, kept between scripts, and
    `task.wait` sleeps in the executor's own thread (capped at 60 seconds a
    wait, and Aether waits at most 120 seconds for an answer). The window
    app only injects when the gate is clear and falls back to its local Lua
    host when the gate finds something, and neither the mailbox nor any of this
    has been run against a live client.
29. **The in-client write side only writes at Aether's offsets.** The write APIs
    (`Part.Position =`, `Part.Size =`, `Part.Color =`, `Part.Anchored =`,
    `Humanoid.WalkSpeed =`, `Humanoid.JumpPower =`, `Humanoid.Jump =`
    and `Instance.new`) run in the in-client executor's thread, which writes
    the client's own memory directly (not through Aether's external handle)
    and counts each write in the mailbox; `Instance.new` builds a placeholder
    object in the client's memory from the same field offsets (a `std::string`
    name, a class name pointer, the parent pointer, and an entry appended to
    the parent's child list, growing that list with its own buffer when it has
    no room), not through the engine's constructor, so the engine is not told
    about it and may not treat it as a real instance. Property writes are raw
    floats at the property offsets (a non-Part or non-Humanoid instance writes
    where the offset points all the same); `Position`, `Size` and `Color` take a
    table with `X`, `Y`, `Z` (or `1`, `2`, `3`) numbers, and no other property
    is writable (assigning one raises an error). When the loader stayed
    external (no executor, the read-only path), the same APIs only warn that
    the loader is external; the offsets sent to the executor are the ones
    Aether found (`--offsets`, the profile or a signature match).
30. **A loop script stays in the client until it is stopped.** `--loop <path>`
    is one loop at a time (a second loop is refused until the first ends). It
    shares the one mailbox request channel with normal scripts, so while a loop
    runs no other script is sent to the in-client executor (other `--script`
    files run before the loop starts; `--watch` reloads and the stdin prompt
    run in the loader's own Lua host only, and stdin is skipped while a loop
    runs). Stopping writes the same stop flag as `--payload.remove()` does,
    which ends the executor thread (the loop's coroutine does not run its
    cleanup); the loop's prints are kept in the mailbox's output buffer, so only
    the newest 1024 bytes are ever readable, and once the output fills, later
    prints are dropped. A loop that errors reports its error once and ends; a
    loop that returns ends with `DONE`. A loader killed abruptly leaves the
    loop's thread running in the client (it polls the mailbox page as long as
    the client lives). Without a running executor the loop runs in the loader's
    own Lua host (Esc stops it) and is not counted in the report's loops.
31. **Method calls are native calls at placeholder addresses.** `Destroy` and
    `TakeDamage` call the client's function straight from the executor's thread
    (rcx = the instance; `TakeDamage` also passes its number as a double, a
    placeholder calling convention like the method RVAs), not through the
    client's own Lua VM or its script context: no error handling, thread state
    or scheduler the client expects is set up, an exception in the method is
    swallowed and raised as a Luau error (`the client method failed`), and a
    wrong method address or convention corrupts the client rather than being
    caught. The `destroy` and `take_damage` signatures and call sites are
    placeholders that need confirming by disassembly; when neither matched, the
    offsets are 0 and the methods raise `the method offset is not known`. The
    calls are only counted for the `--stealth` report (`in-client calls`:
    count and the executor thread's id), which is Aether's own count, not the
    client's.
32. **A bypass re-apply is the same raw patch, only later.** The re-apply
    reads the sites through the read session and rewrites the bypass through
    the injection handle (temporary PAGE_EXECUTE_READWRITE, old protection put
    back) from the loader's own loops (the dashboard, the stdin prompt, the
    script wait and the loop wait) at most every random 200-1200 ms; it only
    runs while the loader is in one of those loops, so while it sits blocked
    in `std::getline` or the loader is not running, nothing is re-applied. It
    rewrites the bypass at any site whose 5 bytes are not the bypass (not
    only when they are exactly the saved original), so a client that patched
    the site itself gets overwritten too, and it cannot tell a restored site
    from one that was never ours. Each re-apply increments the write count
    (the `in-client writes` count then includes Aether's re-applies, not only
    the executor thread's writes) and is logged. The "still hold the bypass"
    count is sampled when the report is being prepared, just before the
    payload is removed and its originals put back; it is a snapshot of that
    moment, not proof the client's checks accept the bypass.
34. **The write handle is short-lived, not invisible.** With `--driver` the
    kernel helper driver writes the mailbox (scripts, loop starts, the stop
    flag, the clears, the final wipe and the image's headers) inside the kernel
    and no write handle of Aether's own is opened for those writes; a driver
    write that fails is logged and that write falls back to a write handle.
    Without the driver (or on that fallback) each write opens a handle with
    `PROCESS_VM_OPERATION | PROCESS_VM_WRITE` and closes it right after; a
    handle-enumeration scan taken during such a write still sees that handle
    (it is a foreign handle to the client), and one taken between writes sees
    no write handle. Writes that change a page's protection or free the pages
    (the restored stub, the integrity re-apply and restore,
    `NtFreeVirtualMemory`) always open a real write handle, even with the
    driver, so a scan during the removal can still see one. The open does not
    carry write access between writes, so it no longer shows a
    write-and-thread handle for the whole run, but the writes themselves are
    done through Aether's own process (or the driver), not through the client's
    thread. The telltale names are neutral now (the instance metatable is
    "Instance", the driver's device is `\\.\RuntimeBrokerHelper`, and up to
    nine `RuntimeBroker<N>.exe` copies are tried before the original file name
    is used); the "aether" in longer literals (`aether.offsets`, the legacy
    profile name, and `--help` text) is
    still not scrubbed, the neutral copies stay in the temp folder, and the
    handles and `NtProtectVirtualMemory` windows are still observable while a
    write is in progress.
35. **`--report` and `--hold` only add convenience.** `--report` appends to the
    file (it never truncates), so an old report is kept below a new one and
    lines that wrap past 2048 characters are cut; it does not change the
    console report. `--hold` only loops the loader's own polling: it cannot
    keep the client's executor alive if the client exits, it takes the console
    (no stdin prompt), and it stops on Esc (or when Esc is already down, which
    can end it at once); the dashboard stays open in it only when the console
    dashboard was opened. The dashboard's in-client row reads the same counters
    as the report (the loop "not running" state cannot tell a loop that ended
    on its own from one that was stopped).
36. **A mailbox clear is a write, not a wipe of the page.** After reading an
    answer, the mailbox's script, output and error areas are overwritten with
    zeros and script_length and output_length reset through the kernel helper
    driver when it holds the client, else through a write handle
    opened for that clear and closed right after; the header's magic, request id,
    request state, writes, calls, thread id, the API block and the loop flag
    stay as they are, so the page still carries the mailbox's magic and the last
    counters until the final wipe before the payload is removed. The clear is
    five writes, so a scan taken during it can see a
    half-cleared page; a clear that fails (a handle or a write error) is logged,
    is not counted, and leaves the mailbox as it was. A loop's mailbox is only
    cleared once the loop has ended (it returned or failed); a loop that the
    loader stops is not cleared (its page is freed with the payload), and the
    start's readiness answer is not cleared either.
37. **Several loops share one script area and one thread.** Four loop slots are
    in the mailbox, but the loop script (and a normal script) is one shared
    `script[12288]` area: Aether waits for a slot to become active before it
    sends the next loop's script, so a start that never acknowledges (the
    executor not running or busy in a script) fails after 5 seconds and the
    loop is not started, while a script request that Aether sends while the
    executor is still starting a loop could be read against the wrong script
    (normal scripts are sent before the loops start). All loops and normal
    scripts run on the one executor thread: a normal script that waits in
    `task.wait` holds every loop's `task.wait` until it returns, and the loops
    are only resumed between the requests. A failed loop is reported (with its
    error in the slot) but is not restarted or removed from the report's list;
    a slot is reused once its loop ended, and a loop's writes count is its own
    (the header's write count sums them all). The loops' error/output areas
    are 256 and 1024 bytes each (longer text is cut), and the mailbox page
    grew from 16 to 32 KiB for the slots.
33. **Anchored and jump are raw one-byte and float writes too.** `Anchored` and
    `Jump` are read and written as one byte at their offsets (0 for false, 1 for
    true; the read is a boolean, the write takes a boolean), `JumpPower` as one
    float (a number). A write to a property whose offset is unknown (the
    placeholder signature did not match and no profile or `--offsets` key gave
    it) raises a clear Luau error before anything is written, and a wrong type
    (`Anchored` set to a number, `JumpPower` set to a string) raises one too.
    The byte offsets are placeholders like the rest: if the offset does not
    point at a one-byte field the write corrupts the client instead of being
    caught, and the write count reported by `in-client writes` includes these
    byte and float writes together with the other property writes (the
    dashboard does not show them separately). On the read-only path
    `Anchored`, `JumpPower` and `Jump` read like the other properties and
    assigning to them only warns that the loader is external.
38. **Zeroing the header removes the MZ/PE signature, not the image's footprint.**
    Once the executor's thread reported ready, the mapped image's first page
    (its DOS and NT headers) is overwritten with zeros through the kernel
    helper driver when it holds the client, else through a write handle
    opened for that write and closed right after, so a region scan of the
    mapped image sees no MZ/PE header; the pages are still mapped memory
    (a section view, or a private allocation when the section mapping fell
    back; not in the client's module list) and their protections are unchanged,
    and a scan taken before the thread started still saw the header. A zeroing that
    fails (a handle or a write error) is logged, the headers stay, and the
    run goes on; the report's `mapped image` line then says the headers were
    not zeroed. Zeroing the whole first page assumes the image's first section
    starts at 0x1000 (the linker's default section alignment), so an image
    linked with a smaller alignment would lose the start of its first section's
    bytes; the headers are not read after startup.
39. **A thread name is only a label.** The executor's thread sets its own name
    once, as it starts, through `NtSetInformationThread` with
    `ThreadNameInformation` (the class number is a placeholder like the other
    signatures: a wrong one fails the call, which is logged and ignored, and
    the thread stays unnamed); the name `RuntimeBroker` is a neutral label a
    thread listing shows, not a disguise for the thread's existence, its start
    address inside the client's module or its state, and it is not hidden from a
    listing that ignores names. The name is set from inside the client, found
    by walking the PEB loader list and ntdll's export table (no
    `GetProcAddress`), and the name the thread set is written back into the
    mailbox for the report; the name's strings (`RuntimeBroker`,
    `NtSetInformationThread`) sit in the mapped image's private pages, which a
    string scan can still read. A thread name that could not be set is logged
    by the loader when it reads the mailbox and the run goes on.
40. **A neutral profile name is only the file name.** `runtime.offsets` is the
    default profile file the loader and the window app read and write, but the
    legacy `aether.offsets` is still loaded when `runtime.offsets` does not
    exist (and the loader still carries that literal), a legacy file stays on
    disk until something deletes or replaces it, and the profile is still a
    plain text file with the offsets in it. When `--profile <path>` is given
    that file is loaded and no legacy fallback is tried; when both
    `runtime.offsets` and `aether.offsets` exist, only `runtime.offsets` is
    read. A `runtime.offsets` that exists but cannot be read or parsed is not
    replaced by the legacy file (the run falls back to the signature scan, the
    version table or `--offsets`), and a legacy file that was loaded is noted
    as legacy in the report's `offsets` line and logs a warning.
41. **The audit checklist only repeats what was already observed.** `--audit`
    prints its lines from the checks the report already ran (the handle check,
    the self-check at the report, the integrity patch state) and from what was
    sampled just before the payload is removed (the mapped image and its PE
    header, the thread), the `NtProtectVirtualMemory` calls that succeeded, the
    running file and the profile files on disk; it is a summary at the end, not
    a new scan. `visible` means the thing was there to be seen (a handle, the
    private image while it ran, patched check sites or page protection changes,
    a telltale string, the thread, a temp copy, a profile file on disk, the
    driver's device), `clear` means the check found nothing, and `unknown (...)`
    means a check could not run (never `clear`). The image, the thread and the
    patch state are gone after the payload is removed, so the checklist only
    shows the observation taken before it; a `clear` on the handles line only
    covers Aether's own pid, the telltale strings are only the whole literals
    the self-check looks for, the temp copy line only says whether the running
    file is a neutral-named copy in the temp folder (the copy stays on disk), a
    `--driver` that failed to load leaves the device and service state
    `unknown`, and without `--stealth` nothing is printed.
42. **Reusing a stale copy name deletes the old file, not the old process.**
    When a neutral name already exists, the candidate is deleted first
    (`DeleteFileW`) and copied again; a stale copy that is still running refuses
    the delete and the next name is tried; a candidate whose delete succeeded
    but whose copy then fails leaves the name free, and the old file is gone (a
    folder scan taken before the delete still saw it, and the delete itself is
    a visible file operation). The report only says whether a stale copy of the
    name used was replaced; which earlier copies were deleted, and the delete
    errors, are logged, not kept in the report. The names are still the same
    `RuntimeBroker<N>.exe` names, so the copy stays in the temp folder.
43. **A module list name is only a string in the loader list.** The disguise
    points this process's own LDR_DATA_TABLE_ENTRY's BaseDllName and
    FullDllName at our own static buffers (`RuntimeBroker.exe` and
    `C:\Windows\System32\RuntimeBroker.exe`), so a module walk of the loader
    reads those names; the entry's base, size and entry point are unchanged,
    the real file on disk is still `aether.exe` (or the temp copy), its PE
    headers, exports and version resource still say the loader, and a module
    walk that reads names from somewhere else (a fresh handle to the file, a
    copy of the list taken before the disguise) still sees the old name. The
    first entry found by base is rewritten (our own process only); when the
    PEB, the loader list or the entry cannot be read the name is logged and
    left as it was, and the report's `disguise` line then does not list it.
    The neutral name's strings sit in the loader's image, where a string scan
    can still see them.
44. **A wide literal is XORed as a whole, and only where it starts on a wide
    boundary.** The wide scrub looks for the lower-case wide (UTF-16LE) form of
    the words at even offsets in the loader's readable data sections, XORs the
    whole wide literal around each hit (from the wide NUL before it, or the
    section start, to the wide NUL after it) and decodes it at use with
    `unscrub_wide`; a literal that is not NUL-terminated, a misaligned wide
    string, a wide literal with another case or the wide copy in the
    file on disk is not scrubbed, and a wide literal that is used without
    decoding stays scrambled (the uses are the executor image name and the
    legacy profile name). The wide count on the report's `scrubbed strings`
    line is the number of wide literals XORed, next to the narrow literals; the
    self-check's `wide` hits show what a wide string scan still finds (the file
    on disk and any wide copy in the heap).
45. **A random start is one draw per run, not a shuffle of every name.** The
    copy tries the nine `RuntimeBroker<N>.exe` names from one random start
    position and wraps around in order, so the names tried after it are still
    the next ones in the list (a stale or locked name is skipped the same way),
    the start is logged (`starting the neutral copy names at ...`) and not kept
    in the report, and the report only names the file that was used; the draw
    uses the loader's own seeded random so two runs can still pick the same
    start, and the name a copy runs under is still one of the same nine names.
46. **The final wipe zeroes the page in one write, after the thread has ended.**
    The whole mailbox page (32 KiB: the header's magic and counters, the error,
    output and script areas, the write API block and the loop slots) is
    overwritten with zeros through the kernel helper driver when it holds the
    client, else through the removal's write handle, right before the
    page is freed, so the page carries no mailbox magic from that write until
    it is freed. The wipe runs only after the executor's thread has ended: a
    thread that did not end leaves the page as it was, a removal whose write
    handle could not be opened (without the driver) does not wipe either, and
    the wipe is one write request, so a scan taken during the write can still
    see a half-wiped page. A wipe that fails (a write error) is logged and the
    page is freed as it was; the report's `mailbox` line says whether the final
    wipe ran, failed, or did not run (its thread did not end, or no mailbox was
    mapped), and the clears before it are still counted as before.
47. **The stale-copy cleanup only deletes the nine names, from the temp folder.**
    When this process is running from one of the `RuntimeBroker.exe` ...
    `RuntimeBroker9.exe` names inside the temp folder, the other eight names are
    deleted if they exist (`DeleteFileW`): a copy that is still running refuses
    the delete and is skipped (that failed delete is logged), the file this
    process runs from is never touched, and a name that does not exist is not
    logged. Only the nine neutral names are looked at (another file in the temp
    folder, or a copy under another name, stays), a delete is a visible file
    operation, and the reexec report says how many were removed (or that none
    were left) only when the loader is running from a neutral-named copy in the
    temp folder; a loader started from its own name does no cleanup at startup
    (it makes a copy instead, and the copy cleans up when it starts).

## Build

Needs CMake 3.24+, Visual Studio 2022 (MSVC, x64) and network access once, to
clone Luau.

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
build\Release\aether.exe
build\Release\aether.exe --help
```

There is no Windows toolchain in this chat, so the build is done by GitHub
Actions: `.github/workflows/windows.yml` runs the two commands above and uploads
`aether.exe` (the window app with no arguments, the console version with
arguments) and
`aether-exec.dll` (the in-client executor image, which `aether.exe` looks for
next to itself) as the
artifact `aether-windows-x64`. Push the project, open the
workflow run's page and download the artifact. If the build fails, the run's logs
say why (a Luau API change is the most likely cause).

At configure time CMake generates a 50 MB random payload
(`build/aether_payload.bin`) and a resource file (`build/aether_payload.rc`)
that embeds it in `aether.exe` as `RuntimeBrokerPayload`, so the built
executable is about 50 MB on disk (about the size of an average Roblox
executor); the payload is not read at runtime.

## Use

`aether.exe` is one executable with two modes. With no arguments it opens the
window app (no terminal), a dark-themed window titled "Runtime Broker"
(registered under the neutral window class `RuntimeBrokerWindow`, with a script
box that starts with `print("hello")`): a header with the live state pill
(`READY`, `ATTACHED`, `INJECTED` or `WORKING`), a toolbar, a tabbed script
editor with a line-number gutter and a draggable split, a console output pane,
a sidebar (on wide windows) with the session, in-client activity and shortcuts,
and a status bar.

- **Inject** attaches to Roblox (or uses the saved profile, the signatures,
  then the version table), logs the pre-injection check's verdict, injects the
  in-client executor image even when the gate finds something (the explicit
  button forces it), waits until it reports ready, and turns the state pill to
  `INJECTED`.
- **Run script** attaches read-only if it is not attached yet; an executor
  already injected with Inject is used as it is, otherwise the gate decides
  (inject only when it finds nothing, else run in the local Lua host). The
  active tab's script is sent to the in-client executor, or run in the local
  host; `task.wait` tasks run for up to 30 seconds.
- **Discover offsets** probes the client and runs the signature scan; what
  matched is listed in the output pane.
- **Save offsets** writes the offsets found by Discover to `runtime.offsets` next
  to the app (with the client version).
- **Open...** loads a `.lua` file into its own tab (or the tab of that path),
  and **Save...** writes the active tab to a file.
- **Clear output** empties the console output pane and its history.
- Tabs: `+` adds a tab, `x` closes one (six tabs at most, each keeps its own
  text); drag the split between the editor and the console to resize them.
- Shortcuts: F6 inject, F5 or Ctrl+Enter run the script, Ctrl+O open, Ctrl+S
  save, Ctrl+L clear output.

With arguments (or with `--cli` alone) the same `aether.exe` is the console
version: it attaches to the console it was started from (or opens a console
window when it has arguments and no parent console is there), so the flags work
from cmd, PowerShell or a shortcut:

```
aether.exe --cli                    wait for Roblox, then read Lua from stdin
aether.exe --script x.lua            wait for Roblox, run x.lua
aether.exe --script a.lua --script b.lua
aether.exe --dump                    list the services under game and exit
aether.exe --scan "48 8B 05 ? ? ? ?"  find a pattern in the client and exit
aether.exe --discover                 scan for the offset signatures, print them and exit
aether.exe --discover --save          scan for the offsets and write them to the profile
aether.exe --profile C:\x\a.offsets   keep the profile in another file
aether.exe --exe Other.exe --wait 300
aether.exe --stealth                 probe the game and print a stealth session report
aether.exe --stealth --dump           list the services, then print the report
aether.exe --stealth --script x.lua   run x.lua, then print the report
aether.exe --decoys 2 --script x.lua  two decoy reads after each real read
aether.exe --decoys 0 --stealth       print the report with decoys turned off
aether.exe --rate 200 --stealth      cap read syscalls at 200 per second (report shows cap and throttles)
aether.exe --driver C:\x\helper.sys --stealth   read through the kernel helper driver (report shows the read path)
aether.exe --stealth-profile paranoid --stealth   paranoid preset: more decoys, longer pauses, shorter bursts
aether.exe --inject --stealth         inject only if the check finds nothing, print the verdict
aether.exe --inject-force --stealth   inject even if the check finds something (may be seen)
aether.exe --inject --stealth --audit inject, print the report and the audit checklist
aether.exe --log run.txt             also append every log line and script print to run.txt
aether.exe --watch --script x.lua    re-run x.lua whenever its file changes on disk
aether.exe --hub scripts\helpers      run every .lua in that folder at startup, in name order
```

The loader waits up to two minutes (`--wait`) for the game process. Inside a
running script loop, `Esc` or Ctrl+C ends it.

`--discover` runs the offset signature scan and prints, for every signature,
the RVA it matched (or `no match`) and the value it yielded, then the offsets
found; without a complete match it prints what is missing and exits 0. With
`--save` it writes a complete match to the profile file (`--profile <path>`,
default `runtime.offsets`) as plain text in the `--offsets` form, with a
`version=<client version>` line saying which client the offsets were found for.
Without `--profile`, a run loads `runtime.offsets`, and the legacy
`aether.offsets` when `runtime.offsets` does not exist (the report's `offsets`
line notes it as legacy); `--profile` overrides both.
A profile saved for another client version still loads, but a warning is logged
and the report notes it; `--discover --save` on the new client replaces it.
A normal run takes offsets from `--offsets` first, then the profile, then the
signature scan, then the per-version table, and the `--stealth` report's
`offsets` line says which supplied them (`signatures (n/m matched)`,
`the profile (<path>, client <version> matched)`,
`the profile (<path>, saved for <other version>, client is <version>: did not
match)`, `the profile (<path>, no client version: did not match <version>)`,
`the version table`, or `--offsets`); a legacy `aether.offsets` that was loaded
is noted as `legacy aether.offsets` on that line.

`--inject` runs the pre-injection check first: an anti-tamper guard (a guard
module name or a thread starting outside the modules), guard or no-access pages
around a module, a guard driver in the kernel, or a check that could not run all
mean "detectable", so the loader does not inject at all - it stays external,
read-only, with no thread and no memory writes - and logs why. Only a clear check
maps in the Luau host payload, starts it and waits for it to report ready, and
removes it before the loader exits. The `--stealth` report's `injection` line
shows the verdict and whether the payload ran or the loader stayed external;
the `mapped image` line shows the executor image's file, base and size and
whether its PE headers (its first page) were zeroed after the thread started
(or why the zeroing failed), or `none` when no image was mapped;
the `executor start` line shows the address the executor's thread started at
and whether it was inside the client's module (the stub it jumped from and the
payload entry it reached), or `outside the module` when no stub was placed,
and the name the thread set for itself (`thread name "RuntimeBroker"`, or
`thread name not set (...)` when it could not name itself);
the `integrity checks` line shows how many anti-tamper integrity check sites
were found in the client's module and patched for the executor's changes (the
mapped pages, the client-module stub and the patched bytes), or `no check site
found` when none matched, or `unknown (...)` when the module could not be
scanned; the `integrity re-apply` line shows how many times the bypass was
rewritten after the client restored the patched sites while the executor ran,
and whether the sites still held the bypass when the report was printed;
the `injected scripts` line shows how many scripts were sent to the in-client
executor, the bytes written into its mailbox, the bytes read back, and the last
error (or `none`); the `mailbox` line shows how many times the mailbox was
cleared after an answer was read (its script, output and error zeroed and the two
lengths reset), or that it was not cleared (no answer was read), and the final
wipe: the whole mailbox page zeroed before it was freed, not done (with why:
its thread did not end, no write handle was open for it, or the write failed),
or none when no executor mailbox was mapped.

With the executor running, `--script` files are sent to it instead of running in
the loader's own Lua host: each script is written into the mailbox with a new
request id, the executor runs it in its Luau state (kept between scripts, with
`task.wait` working) and its prints or error come back with the same id and are
shown in the output. `--script` files are limited to 12287 bytes, and a script
that is longer (or fails) is logged. Without the executor the scripts run in the
loader's own host as before.

The in-client Lua API has the write side: `game`, `workspace` and instance
proxies, assigning `Part.Position`, `Part.Size` or `Part.Color` (a table with
`X`, `Y`, `Z` numbers), `Part.Anchored` or `Humanoid.Jump` (a boolean),
`Humanoid.WalkSpeed` or `Humanoid.JumpPower` (a number), and
`Instance.new(className, parent)`, so speed hacks and local changes work. The
writes (including the `Anchored` and `Jump` bytes and the `JumpPower` float)
go through the in-client executor's thread inside the client, not through
Aether's external handle, and the `--stealth` report's `in-client writes` line
counts them and names the client thread that made them (or says `none`
when the loader stayed external). When the read-only path is in use (no
executor), the same write APIs only warn that the loader is external.

`--loop <path>` starts that script as a background loop in the in-client
executor instead of holding the request until it returns, and may be given more
than once: each loop gets its own request slot in the mailbox (its own request
id, prints, write count, loop state and error), four loops at most. Aether
writes the loop's script and its slot's request id and waits until the slot is
active (the executor took the script) - a loop that cannot start, or fails,
is reported once and the other loops keep running - then polls every running
loop while the loader runs, showing its new prints and keeping its write count.
All loops are stopped when the loader exits or Esc is pressed (each slot's stop
flag is written, and the global stop flag ends the executor's thread); a loop
that returns or errors ends on its own, and its error is reported once. A
running loop's mailbox slot is only cleared once the loop ends. Without a
running executor the loops run as tasks in the loader's own Lua host instead
(Esc stops it). The `--stealth` report's `in-client loops` line lists each
loop's started/stopped state and writes separately, and the total loops.

In-client method calls work the same way: `part:Destroy()` and
`humanoid:TakeDamage(n)` call the client's own method from the in-client
executor's thread, passing the instance as the first argument (the method
addresses come from the signature scan - the `destroy` and `take_damage` RVAs
in the offsets, profile and `--offsets`; `TakeDamage` gets the number as its
second argument). Each call is counted, the `--stealth` report's `in-client
calls` line shows how many calls were made and which client thread made them,
and a method whose offset is unknown (0) raises a Luau error instead of
guessing. On the read-only path (no executor) the same calls only warn that the
loader is external.

`--inject-force` injects even when the check finds something detectable: it logs
what was found (a guard module, a thread outside the modules, guard pages, a
guard driver, or a check that could not run) and maps in the same payload
anyway. It is not meant to be undetectable - a forced injection is exactly the
case a guard is likely to see - and the report's `injection` line says `forced`
with the verdict.

While the loader runs, a full-screen dashboard is on the console: the title bar
(saying `Runtime Broker`) shows the pid, the client version and where the offsets
came from, the next row
the READ-ONLY or INJECTED badge beside the injection verdict, the third row six
live counters (syscalls, reads, decoys, bursts, opens, failed), a fourth row the
in-client activity (writes by the executor's thread and its thread id, client
method calls, whether a loop is running and the integrity bypass
re-applications), and the rest is
a bordered output pane with the newest log and script lines. `Esc` closes it
back to the prompt. It needs a real console; when output is not a console the
dashboard is skipped and the loader behaves as before.

`Tab` opens the instance tree browser, a second dashboard screen: the left two
thirds list the game's instances one indented row per instance with branch
glyphs, the expand marker, the name and the class; the right third shows the
selected instance's details (Name, ClassName, Address, and Position, Size,
Color, Health and MaxHealth where the property offsets are known). Arrow keys
walk the tree, `Enter` (or Right) expands and `Left` collapses or goes up to
the parent, `Tab` returns to the dashboard and `Esc` closes the dashboard.
Children are only read when a row is expanded, and the properties are read when
the selection changes - one small read each, through the same session.

At startup the loader is disguised: the console and window titles become a
neutral Windows-looking name, this process's own PEB image path and command
line are pointed at the same name, and its module entry in the PEB loader list
(BaseDllName and FullDllName) is pointed at `RuntimeBroker.exe`, so a process,
window or module walk does not see "aether" or "executor" in the title, process
name, command line or module list (a module name that cannot be rewritten is
logged and the run goes on). When it was
started from a file whose name says "aether" or "executor", it first copies
itself to a neutral-named file in the temp folder (`RuntimeBroker.exe`),
starts that copy with the same arguments, logs the switch and exits, so the
process's image name and the file on disk do not say "aether" either; a copy
that fails is logged and the original goes on. The `--stealth` report's
`disguise` line lists what was applied (including the module list name) and
which file is running.

`--driver <path>` reads and writes through a small kernel helper driver: Aether
registers the `.sys` as a demand-start service under a neutral name, loads it
with `NtLoadDriver` (administrator rights and a signed or test-signed driver
are needed), opens `\\.\RuntimeBrokerHelper` and asks the driver to open the
client inside the kernel - so no process handle to the client sits in Aether's
own handle table - then reads chunks, queries regions, asks for the PEB and
writes the mailbox (scripts, loop starts, the stop flag, clears, the final wipe
and the image's headers) through the driver, with the same pacing (pauses,
decoys, burst caps, backward bursts, rate cap, guard pauses) and the same page
checks. A driver write that fails is logged and that write falls back to a
write handle. On exit the driver is asked to let the client go, the device is
closed, the driver is stopped with `NtUnloadDriver` and the service key is
removed. When the driver cannot be loaded, the reason is logged and reads and
writes fall back to the user-mode handles; the `--stealth` report's `read path`
line says which path read and wrote the client. At startup, before anything
else, Aether also looks for a helper driver a run that exited abnormally left
behind (the `RuntimeBrokerHelper` service key and the driver's device
`\\.\RuntimeBrokerHelper`): it stops the still-loaded driver with
`NtUnloadDriver` and deletes the key, whether or not `--driver` is given this
time; the startup log and the `--stealth` report's `driver cleanup` line say
what was cleaned up, and a failed cleanup is logged and the run goes on. The
driver source is
`driver/aether_driver.c`; build it with the Windows Driver Kit.

`--log <path>` appends every log line and script print to that text file as well
as the console: each line is timestamped (`2026-01-31 12:34:56.789 [runtime] ...`)
and flushed as it is written, so the file can be read back afterwards or while
the run is still going. Without `--log` nothing is written to disk, and a file
that cannot be opened is logged and skipped (the run goes on console-only). The
`--stealth` report is printed straight to the console and is not copied into the
log file unless `--report` is given.

The log tag of an info line is `[runtime]` (a neutral word, not "aether"), and
the startup banner line says `RuntimeBroker 0.1 - external, read-only Roblox
script runner`, so the console and any `--log` file do not show "aether" there;
warning and error lines keep their `[warning]` and `[error]` tags. `--help` still
prints the option text as it is.

`--report <path>` appends the `--stealth` report itself (session, injection,
executor start, integrity checks and re-apply, in-client writes, calls and loops,
self-check) to that text file as well as the console: each line is prefixed with
the same timestamp and flushed per line. Without `--report` the report goes to
the console only; a file that cannot be opened is logged and skipped, and the
report still goes to the console.

`--audit` (with `--stealth`) adds a checklist after the report: one line per
known detection point - `open handles`, `mapped image`, `check sites`,
`telltale strings`, `executor thread`, `temp copy`, `profile file` and `driver` -
each starting with `clear`, `visible` or `unknown (...)` and saying what was
observed (the handle rights and whether it is open between bursts; the image's
address, size, executable pages and whether its PE header is present or
zeroed; the check sites found, patched, holding the bypass and re-applied, and
the page protection changes; the telltale string hits in the image, file and
heap; the thread's start address inside or outside the client's module and its
name; whether the running file is a neutral-named copy in the temp folder;
whether a profile file is on disk and was loaded; the driver's device and
service). A check that could not run is reported as `unknown (...)` and never
as clear. The checklist prints to the console and, with `--report`, to the
report file.

`--hold` keeps the loader running after the `--script` files, the `--hub` folder
and any `--loop` have finished: it pumps the dashboard, the read session's
bursts and the integrity re-apply polling until Esc is pressed (or the terminal
closes), then prints the `--stealth` report and exits as before. Without `--hold`
the loader leaves when there is nothing left to do. With `--hold` and no
`--script`, Lua is not read from stdin (the hold loop takes the console).

`--watch` watches the files given with `--script`: when one changes on disk (its
modification time or size changes, checked at most every 200 ms), the loader
re-runs it in the same Lua host and logs `watch: <file> changed; running it
again`, without restarting the process. The check runs while the loader is
pumping scripts and from the prompt loop; the reload shares the Lua state, so
globals the earlier run set stay set.

`--hub <dir>` runs every `.lua` file in that folder at startup, in name order,
each as its own chunk, before the `--script` files - so a set of helper scripts
can be loaded without listing each one. A folder that is missing or cannot be
read is logged and skipped, and a file that cannot be read is logged and the rest
still run.

`--stealth` prints the report when the run ends; on its own (no `--script`,
`--dump` or `--scan`) it probes the game, prints the report and exits. The report
shows the handle rights, opens/closes, the syscall count, the chunk size range
and the timing spread, and confirms that no write or page-protection call was
made. The `read path` line says which path read and wrote the client: `kernel
helper driver "<path>" (N reads, M region queries, W writes through the
driver; the driver opened the client in the kernel, no handle to the client in
the loader's pid)` when `--driver` loaded (with `F writes through the
user-mode handle after a driver write failed` added when a driver write fell
back), the user-mode handle with the reason when `--driver` was given but
could not be loaded, or `user-mode handle (no --driver; ...)`.
The `driver cleanup` line says what a leftover helper driver from a run that
exited abnormally left behind and the startup cleanup stopped and removed
(`stopped the leftover helper driver that was still loaded; removed its
RuntimeBrokerHelper service key`, or that a leftover `RuntimeBrokerHelper`
service key was removed with the driver not loaded, or why the cleanup
failed), or `none (no leftover RuntimeBrokerHelper service key or loaded
helper driver was found at startup)`.
The `mask mix` line shows how many bursts opened with each access mask. It also shows 0 user-mode API calls on the loader path: process discovery,
the module list, the image path and the version are read with direct syscalls
(`NtQuerySystemInformation`, PEB reads, `NtOpenFile` / `NtReadFile`), with no
`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW` or
`GetFileVersionInfoW`. The report also shows the page checks (how many regions
were queried with `NtQueryVirtualMemory` and how many were unreadable) and zero
failed reads, since a read syscall is only issued after its regions have checked
out as committed and accessible. The `anti-tamper markers` line lists the markers
found in the client's module (with their RVAs) and how many were looked for, or
`unknown (...)` when the module could not be scanned. The `scrubbed strings` line
shows how many narrow literals and how many wide (UTF-16LE) literals of the
loader's own were XORed in its image, and how many heap hits were XORed in the
loader's own heaps at startup. The
`self-check` line is the reverse view, twice: `at startup: ...; at the report:
...`, what a scan of the loader's own process would see when the loader starts
and what it would see when the report is printed (after the run's reads are
done, with the log lines, script prints and report strings that have been added
to the heap and to files since). Each view gives the window title, PEB image path
and command line, the file it is
actually running from (the neutral-named copy when the loader re-executed to
one), module count (and
any module names containing a telltale word), RWX pages, and the telltale strings
found with where each one was found (image with its RVA, file with its file
offset, heap with its address) and `wide` when it was the wide (UTF-16LE) form
of the word - or `unknown (...)` when the check could not
run, plus `file unknown (...)` or `heap unknown (...)` when the executable or
the heap could not be scanned (the re-check that cannot run says `unknown
(...)`, never clear). The `client handles` line is what a handle-enumeration scan of the system
would see: how many handles the loader's own pid holds, then every handle to the
client with its granted rights and whether it is open between bursts (`none to
the client (no handle open between bursts): a handle scan finds nothing` when
the burst handle is closed), or `unknown (...)` when the enumeration could not
run. The `stealth profile` line shows which preset is
in use and the values it set (decoys, pauses, burst caps, guard pause cap,
back-off factor): quiet slows and reads less (no decoys, 2-6 ms pauses, 64-256 KiB
bursts), balanced is the default (1 decoy, 0-2 ms pauses, 256 KiB - 1 MiB bursts),
and paranoid stretches the pauses and the caps further (2 decoys, 5-15 ms pauses,
32-128 KiB bursts, a 1000 ms guard pause cap). An unknown preset name logs a
warning and uses balanced. The `guard pauses` line shows how many reads
were held back while the client's guard was running its check, and the total
time they were paused. The `stub pages` line shows how many syscall stub pages
were used (the stub page moves to a fresh address after a random 200-2000 system
calls). The `working set` line shows how many trims ran and the working set size
before and after the last one. The `latency back-off` line shows how many back-offs ran and the read
latency that triggered the last one, with the recent norm it was compared to. The report's decoy line shows how many decoy
reads were issued (with the per-read setting and the bytes they read on random
committed pages), the `decoy pool` line shows how many times the pool was
recollected and how many regions it holds now, and the burst profile line shows
the bursts that read
something, how many ended at their cap, and the minimum, maximum and mean real
bytes per burst against the cap range. The `backward bursts` line shows how
many bursts read a range from its end toward its start (out of the bursts that
read something). The `read rate` line shows the cap set with `--rate`, how
many read syscalls were held back by it, and the total time slept waiting for
the second to roll over (or `no cap` when none is set). The read handle is only open while a burst of
reads is active: it is opened with `PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION`
and closed as soon as the burst has been idle for its random gap.

## Layout

```
src/
  entry.cpp      single entry point: window app with no arguments, console version with arguments/--cli
  entry.hpp      the two entry points (cli_main, window_main)
  main.cpp       console version: argument parsing, wait-for-game, orchestration, REPL
  app_main.cpp   window app: dark-themed executor UI (Inject, Run script, Discover/Save offsets, Open/Save script, Clear output, tabs, line-number gutter, split view, activity sidebar, shortcuts, status bar)
  syscall.*      PEB / ntdll walk, export lookup, direct syscalls
  process.*      PEB loader list, module, version
  session.*      stealth read session: burst handles, jittered chunked reads, page checks
  scan.*         wildcard AOB scan over the readable regions of a remote module
  inject.*       pre-injection check (guard, guard pages, guard driver) + gate
  payload.*      executor image manual mapping: PE map, relocs, imports, mailbox
  exec_payload.* in-client executor image (aether-exec.dll): Luau VM + bootstrap
  exec_mailbox.h shared mailbox layout (Aether + executor image)
  profile.*      offsets profile file: client version line + offsets, load before scanning, save on --discover --save
  dashboard.*    full-screen console dashboard: counters and output pane
  tree.*         instance tree browser state: rows, selection, details
  disguise.*     loader disguise: titles + own PEB image path and command line
  reexec.*       neutral-named copy: copy self, start it with the same args, exit
  driver.*       kernel helper driver: service, NtLoadDriver, device IOCTLs, reads, writes, startup cleanup
  driver_ioctl.h shared requests and IOCTL codes (user mode + driver)
  guard_watch.*  guard activity watch: guard threads' CPU time/state + guard driver
  markers.*      anti-tamper marker scan: guard strings, names and byte patterns
  integrity.*    anti-tamper integrity checks: check sites found and patched
  self_check.*   loader's own process check: title, PEB, modules, RWX, strings
  audit.*        --audit checklist: one line per detection point, clear/visible/unknown
  scrub.*        loader's own strings, XORed in its image and decoded at use
  roblox.*       DataModel, instance tree, offsets + --offsets parser
  lua_host.*     Luau state, compile+load, coroutine task scheduler
  api.*          Lua API: instances, task library, globals
  http.*         WinHTTP client
  stealth.*      RNG
scripts/
  example.lua    sample script (read-only inspection)
driver/
  aether_driver.c  kernel helper driver source (built with the Windows Driver Kit)
```

## Notes on the task scheduler

`task.spawn` and `task.defer` run the function right away in a new Luau thread;
if it yields, it joins the host's task list. `task.wait(t)` sets a wake time on
the current task and yields; the host's pump resumes it. `task.delay(t, fn)` adds
a task that starts at `now + t`. `WaitForChild(name, timeout)` polls with a
short sleep (a blocking wait, so give it a timeout).

## Why not inject?

Injection gets you writes and calls into the client (`Instance.new`, `Kill`), but
it is what Hyperion protects against: module enumeration, thread creation, memory
protection changes, hooks. Aether starts outside and stays outside: the price is a
read-only API and offsets that move with each client update.
