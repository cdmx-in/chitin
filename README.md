<div align="center">

# 🛡️ chitin

**On-access malware scanning for Linux. A bad binary never gets to run.**

[![CI](https://img.shields.io/github/actions/workflow/status/cdmx-in/chitin/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/cdmx-in/chitin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cdmx-in/chitin?logo=github&color=blue)](https://github.com/cdmx-in/chitin/releases)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-orange?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white)](#-requirements)
[![Engine](https://img.shields.io/badge/engine-YARA--X-8A2BE2)](https://github.com/VirusTotal/yara-x)

</div>

## ✨ What it is

`chitin` hooks program execution through the kernel's **fanotify** permission API, scans
the file with **[YARA-X](https://github.com/VirusTotal/yara-x)**, and answers allow or
deny **before the process starts**. A denied binary's `execve` fails with `EPERM`.

## 💡 Why

ClamAV is heavy and signature-only. Falco, Tetragon and Tracee watch behaviour but do not
block a file on its content. `chitin` is the small file-content half: run it next to an
eBPF behaviour tool, not instead of one.

## 🚀 Quick start

Download a build from the [releases page](https://github.com/cdmx-in/chitin/releases):

| Build | For |
|---|---|
| `chitin-<version>-x86_64-unknown-linux-musl` / `aarch64-...-musl` | any distro (static, no libc needed) |
| `chitin-<version>-x86_64-unknown-linux-gnu` / `aarch64-...-gnu` | glibc 2.35+ (Ubuntu 22.04, 24.04) |

```sh
tar xzf chitin-<version>-x86_64-unknown-linux-musl.tar.gz
sudo ./chitin /etc/chitin/rules /
```

Each archive has a `.sha256` file next to it: `sha256sum -c <archive>.sha256`.

## 🧰 Usage

```sh
sudo chitin <rules-dir> [mount-point...]
```

| Argument | Meaning |
|---|---|
| `<rules-dir>` | Directory of `.yar` / `.yara` files (this directory only, not subfolders). All files are compiled together. |
| `[mount-point...]` | Mounts to watch. Default: `/`. Each one is a separate mount, see Limits below. |

`chitin` runs in the foreground (use systemd, `nohup`, etc. to keep it running). It prints a line for every denial:

```
chitin: DENY pid=19387 /srv/upload/mal.sh [chitin_selftest_marker]
```

The rule names come from the first scan of a file. Later execs of the same file are denied from the cache and log `[cached]`.

### 🧪 Try it safely

```sh
mkdir -p rules /tmp/ct && sudo mount -t tmpfs tmpfs /tmp/ct      # a scratch mount
echo 'rule chitin_selftest_marker { strings: $a = "CHITIN-SELFTEST-MARKER" condition: $a }' > rules/test.yar
sudo ./chitin rules /tmp/ct &

printf '#!/bin/sh\n# CHITIN-SELFTEST-MARKER\n' > /tmp/ct/t.sh && chmod +x /tmp/ct/t.sh
/tmp/ct/t.sh      # -> Operation not permitted
```

### 📜 Rules

Any YARA ruleset works. [YARA Forge](https://yarahq.github.io/) packages curated public rules; its Core set is tuned for few false positives. Keep the rules directory writable by root only.

## ⚙️ How it works

1. `chitin` marks each mount with `FAN_OPEN_EXEC_PERM`. The kernel pauses every `exec` there and asks `chitin`.
2. It reads the file (from the descriptor the kernel hands over), runs the YARA-X rules, and replies allow or deny.
3. Verdicts are cached by device, inode, mtime, ctime and size, so `/bin/sh` is scanned once, not on every exec.

## 📋 Requirements

- 🐧 Linux **5.0+** (`FAN_OPEN_EXEC_PERM`), x86_64 or aarch64
- 🔑 root (`CAP_SYS_ADMIN`)

## ⚠️ Limits

> [!WARNING]
> **Fails open.** A scan error, read error, or scan timeout allows the file. A rules bug should not make a machine unbootable.

- **Only watched mounts.** `/` covers the root filesystem only. A separate `/home`, `/tmp` or `/var` is a different mount, so pass it too: `chitin rules / /home /tmp`.
- **Only exec.** Programs started directly (including `#!` scripts) are checked. Libraries loaded by the dynamic loader and scripts passed to an interpreter (`python x.py`) are not.
- **Files over 32 MiB are skipped**, not scanned.
- **One scan at a time.** Execs on the watched mounts wait while a file is scanned. A scan is abandoned (and allowed) after 10 s.
- **Not a sandbox.** The verdict is for the file as it was when opened, and the cache is stat-based, not content-based.
- **No self-protection.** Root can stop `chitin`. There is no telemetry, quarantine or console; this is not a managed EDR.

## 🔨 Build from source

Needs Rust 1.95+.

```sh
cargo build --release     # binary: target/release/chitin
cargo test
```

The tests cover the verdict decision (a matching rule denies, clean content allows) and the read cap. The end-to-end deny needs root and a live kernel; see [Try it safely](#-try-it-safely).

## 📄 License

Copyright © [Codemax IT Solutions Pvt. Ltd.](https://cdmx.in) No open-source license has been chosen yet, so all rights are reserved.
