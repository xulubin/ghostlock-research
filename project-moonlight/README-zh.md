# 安全研究笔记 / Security Research Notes

Personal notes from hands-on research on devices and software I own. Everything here is
educational documentation of methods and results — no exploit payloads or firmware binaries are
distributed.

> All work was performed on hardware I purchased and own. Nothing here is intended for use
> against devices you are not authorized to test.

---

## Contents

### 1. GhostLock — CVE-2026-43499 (futex / rtmutex stack UAF)

`复盘归档/` — 中文复盘归档，全流程从漏洞原理到真机适配：

| 文档 | 内容 |
| --- | --- |
| [00-索引与导读](复盘归档/00-索引与导读.md) | 总览、文档地图、时间线 |
| [01-漏洞原理](复盘归档/01-漏洞原理.md) | 根因、触发构造、UAF→root 路径 |
| [02-目标环境画像](复盘归档/02-目标环境画像.md) | Xiaomi 14 实测画像、内核配置 |
| [03-偏移体系与适配方法论](复盘归档/03-偏移体系与适配方法论.md) | 偏移模型与三方对账 |
| [04-工具链手册](复盘归档/04-工具链手册.md) | 自研脚本用途与用法 |
| [05-真机利用全流程](复盘归档/05-真机利用全流程.md) | 完整执行链路与时间线 |
| [06-操作手册与可逆性](复盘归档/06-操作手册与可逆性.md) | 命令级手册 + 可逆性 |
| [07-踩坑与经验教训](复盘归档/07-踩坑与经验教训.md) | 全部踩坑记录 |
| [08-拓展开发指南](复盘归档/08-拓展开发指南.md) | 适配新机型路线 |
| [09-证据与产物清单](复盘归档/09-证据与产物清单.md) | 文件清单与哈希 |
| [10-已知问题与开放议题](复盘归档/10-已知问题与开放议题.md) | 未解决问题与待办 |

要点：确认手持 Xiaomi 14（`houji`，内核 `6.1.118-android14-11-gca0ef6d17716-ab13624819`）存在未修复
的 GhostLock 漏洞，完成离线验证并构建出「一次触发、可原地还原、不触碰分区」的 root shell 工作流。

### 2. Project Moonlight — Huawei Kirin 990 early boot chain study

`project-moonlight/` — English write-up of an ongoing study on the early boot stage of a Huawei
Kirin 990 (LIO) Android device (Honor V30, OXF-AN00): reverse-engineering the vendor USB download
protocol, reproducing the documented BootROM state-machine issues on Kirin 990, and documenting an
attempt to re-implement a third-party "guide" procedure offline.

- [README](project-moonlight/README.md) — overview, findings, status
- [notes/bootrom-kirin990.md](project-moonlight/notes/bootrom-kirin990.md) — BootROM work
- [notes/tool-behavior.md](project-moonlight/notes/tool-behavior.md) — guide tool behavior
- [notes/unlock-flow.md](project-moonlight/notes/unlock-flow.md) — procedure that worked

---

## Layout

```
ghostlock-research/
├── README.md
├── 复盘归档/            # CVE-2026-43499 study notes (Chinese)
└── project-moonlight/   # Kirin 990 boot-chain study (English)
```
