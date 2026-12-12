# archimedes

This repository demonstrates how accessible malware creation has become in the AI era, with a fully functional stealer developed in under an hour.

## What it does
1. Reads RAM
2. Searches for `patterns` in RAM
3. If a match is found, encodes it to base64 and sends it to a discord webhook.

Simple and effective.

## Detection
So far, it has remained undetected in my tests.
> (12.12.26)

---

## `lab/` — local-only detection harness

`lab/` is a rebuild of this idea as a **network-free test target** for AV/EDR
products, so you can measure whether a product actually catches the behaviours
above without shipping anything off the machine.

Changes from the original `archimedes.asm`:

* the Discord webhook, the WinHTTP stack, and every socket API are **gone**. The
  binary imports only `bcrypt, advapi32, comctl32, user32, gdi32, msvcrt,
  kernel32` — `check_imports.py` asserts this on every test run.
* captured data is encrypted per-record with AES-256-GCM into
  `%LOCALAPPDATA%\ArchLab\vault_<ts>\rec.enc`; the key exists only in memory.
* one button destroys everything: 3× random overwrite → truncate → delete →
  remove dir → zero key → destroy handle → sweep leftover vault dirs.
* seven modes so you can exercise one behaviour at a time (enumeration, handle
  fan-out, privilege request, memory sweep, file walk, synthetic content-only,
  and an AV/EDR presence probe).
* hard bounds (`--budget`, `--files`, `--timeout`) so the harness can never
  thrash a machine.

See [`lab/README.md`](lab/README.md) for the mode table, the CLI, the pattern
mini-language, and the detection surfaces each mode exercises.

```
cd lab
build.bat          # archlab.exe (GUI) + archlab_cli.exe
tests.bat          # unit tests + network-import audit
```
