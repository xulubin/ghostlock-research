# Security Research Notes

Personal notes from hands-on research on devices and software I own. Everything here is
educational documentation of methods and results — no exploit payloads or firmware binaries are
distributed.

> All work was performed on hardware I purchased and own. Nothing here is intended for use
> against devices you are not authorized to test.

---

## Contents

### 1. GhostLock — CVE-2026-43499 (futex / rtmutex stack UAF)

`retrospective-archive/` — full retrospective archive (in English): from vulnerability root cause to real-device adaptation.

| Document | Content |
| --- | --- |
| [00-index-and-guide](retrospective-archive/00-索引与导读.md) | Overview, document map, timeline |
| [01-vulnerability-principle](retrospective-archive/01-漏洞原理.md) | Root cause, trigger construction, UAF → root path |
| [02-target-profile](retrospective-archive/02-目标环境画像.md) | Xiaomi 14 measurements, kernel config |
| [03-offset-system-and-adaptation](retrospective-archive/03-偏移体系与适配方法论.md) | Offset model and three-way cross-check |
| [04-toolchain-manual](retrospective-archive/04-工具链手册.md) | Custom script usage and outputs |
| [05-real-device-exploitation](retrospective-archive/05-真机利用全流程.md) | Full execution chain and timeline |
| [06-operations-and-reversibility](retrospective-archive/06-操作手册与可逆性.md) | Command-level manual + reversibility |
| [07-pitfalls-and-lessons](retrospective-archive/07-踩坑与经验教训.md) | Every pitfall encountered |
| [08-extension-and-porting](retrospective-archive/08-拓展开发指南.md) | Porting to new devices |
| [09-evidence-and-artifacts](retrospective-archive/09-证据与产物清单.md) | File inventory and hashes |
| [10-known-issues](retrospective-archive/10-已知问题与开放议题.md) | Open problems and TODO |

Summary: confirmed that my Xiaomi 14 (a 6.1.118 GKI kernel; build identifiers withheld) is
vulnerable to the unpatched GhostLock issue, verified it offline, and built a root-shell workflow
that triggers once, reverts in place, and never touches any partition.

### 2. Project Moonlight — Huawei Kirin 990 early boot chain study

`project-moonlight/` — write-up of an ongoing study on the early boot stage of a Huawei
Kirin 990 (LIO) Android device (Honor V30, OXF-AN00): reverse-engineering the vendor USB download
protocol, reproducing the documented BootROM state-machine issues on Kirin 990, and documenting an
attempt to re-implement a third-party "guide" procedure offline.

- [README](project-moonlight/README.md) — overview, findings, status
- [notes/bootrom-kirin990.md](project-moonlight/notes/bootrom-kirin990.md) — BootROM work
- [notes/tool-behavior.md](project-moonlight/notes/tool-behavior.md) — guide tool behavior
- [notes/unlock-flow.md](project-moonlight/notes/unlock-flow.md) — procedure that worked
