# assets 清单

> 归档**资产副本**（可独立带走的文件）。
> 大文件（镜像/巨型 kallsyms/BTF/上游源码/样本）**不重复复制**，原位另见 §4。

---

## 1. 目录结构

```
assets/
├── 00-sources/    外部资料原文（E1–E4）
├── 01-tools/      自研脚本 + conda 环境定义
├── 02-root-slot/  root 槽脚本（含一键还原）
├── 03-profile/    GLK1 二进制 + 本机相关 HOCON
├── 04-offsets/    偏移数据（本项目产出 + 官方提取器产出）
├── 05-logs/       关键日志（官方判定 / root 取证 / 运行日志）
└── 06-recon/      只读侦察快照
```

---

## 2. 逐目录内容

### 2.1 `00-sources/` — 外部资料（E1–E4）

| 文件 | 大小 |
|---|---|
| `CVE-2026-43499 — IonStack part II GhostLock, a 15-year rtmutex/futex-PI stack use-after-free, from unprivileged syscalls to root.md` | 7,112 B |
| `CVE-2026-43499（GhostLock）深度分析——你的手机还安全吗？ - 大侠阿木博客.md` | 10,880 B |
| `GhostLock（CVE-2026-43499）Linux内核futex子系统15年潜伏的栈UAF提权漏洞深度拆解 - 0xfisher - 博客园.md` | 33,004 B |
| `原创一加ACE5至尊版 kernel 6.6.89尝试利用GhostLock IonStack 进行root提权-…看雪…md` | 22,788 B |

> 官方 NebuSec Part II（E5）为在线拉取，未落盘。

### 2.2 `01-tools/` — 自研工具（10 个脚本 + 环境）

| 文件 | 大小 | 用途 |
|---|---|---|
| `common.py` | 4.5 KB | 共用工具（路径 / adb 封装 / 输出） |
| `recon_pull.py` | 5.9 KB | 真机侦察采集 |
| `btf_dump.py` | 12.6 KB | 纯 Python BTF 解析（**B 类偏移**） |
| `kallsyms_offsets.py` | 6.5 KB | kallsyms → **A 类偏移** |
| `kallsyms_extract.py` | 8.7 KB | 从裸 arm64 Image 恢复内嵌 kallsyms |
| `ota_extract.py` | 13.9 KB | OTA zip **按需**提取分区镜像 |
| `glk1_make.py` | 19.8 KB | HOCON → **GLK1 二进制** |
| `glsh.py` | 8.2 KB | **root shell 客户端 + 一键还原** |
| `dl_resume.py` | 5.1 KB | 可续传多镜像下载 |
| `run_all.py` | 2.4 KB | 流水线编排 |
| `ghostlock.yml` | — | conda 环境定义（清华 TUNA 镜像） |

### 2.3 `02-root-slot/` — root 槽

| 文件 | 大小 | 说明 |
|---|---|---|
| `ksud-resident` | 4,614 B | **定稿**：常驻 root shell + 内置一键还原（推荐） |
| `ksud` | 2,660 B | 旧版：只读取证（抓真实 kallsyms/BTF/iomem） |
| `revert.sh` | — | 从 `ksud-resident` 抽出的还原脚本（独立副本） |
| `glcmd.sh` | 461 B | 示范命令脚本 |

> **部署**：`adb push ksud-resident /data/local/tmp/ksud` + `chmod 755` + `sh -n` 语法检查。

### 2.4 `03-profile/` — GLK1 与 HOCON

| 文件 | 大小 | 说明 |
|---|---|---|
| `houji-tcp.bin` | 1,903 B | **本项目生成**（主路由 `tcp_zerocopy`） |
| `houji-select.bin` | 1,914 B | 本项目生成（备用路由 `select_stack`） |
| `corrupt.bin` | 1,903 B | 零风险空跑用的坏 profile |
| `official/6.1.118-android14-11-gca0ef6d17716-ab13624819.bin` | 1,903 B | **官方** GLK1 |
| `houji-hocon/6.1.118-….conf` | — | 本机 kernel profile |
| `houji-hocon/credential-6x.conf` | — | cred 模板 |
| `houji-hocon/kernelsnitch-6x.conf` | — | KernelSnitch 调参 |
| `houji-hocon/execution-tuning.conf` | — | 公共执行调参 |
| `houji-hocon/execution-tcp-zerocopy.conf` | — | tcp 路由调参 |
| `houji-hocon/execution-select-stack.conf` | — | select 路由调参 |
| `houji-hocon/6.1-template.conf` | — | 6.1 模板 |

**★ 校验（本项目 vs 官方，字节级一致）**：
```
houji-tcp.bin                                             5df3702842cb0e73c9f25f677563f373…
official/6.1.118-android14-11-gca0ef6d17716-….bin         5df3702842cb0e73c9f25f677563f373…
```

### 2.5 `04-offsets/` — 偏移数据

| 文件 | 说明 |
|---|---|
| `offsets_A_ours.json` | **本项目**自研 A 类偏移输出 |
| `houji.conf` | 官方提取器产出 profile |
| `houji.json` | 官方提取器 JSON（用于三方对账） |
| `houji-analysis.conf` | 分析用 profile |
| `btf_ours.json` | 本项目 BTF dump |

### 2.6 `05-logs/` — 关键日志

| 文件 | 说明 |
|---|---|
| `extract.log` | **官方提取器原始输出**（含"未修复"判定 + `loggers=` 值） |
| `ksu.log` | exploit root 脚本日志 |
| `ksud-run.txt` | uid 0 执行的全部取证输出（含 `/dev/block/by-name`） |
| `cmdline.txt` | `/proc/cmdline`（提权前读不到） |
| `iomem.txt` | 真实 `/proc/iomem` |

### 2.7 `06-recon/` — 只读侦察快照

| 文件 | 大小 | 说明 |
|---|---|---|
| `props.txt` | — | 设备指纹 |
| `kernel.config` | 208 KB | **7549 行运行内核配置** |
| `config.gz` | 43 KB | `/proc/config.gz` 原件 |
| `hardening.txt` | — | 加固快照 |
| `boot_id.txt` / `selinux_enforce.txt` / `version.txt` | — | 读数 |

---

## 3. 完整性自查

```cmd
:: 目录与文件数
dir /s /b 复盘归档\assets | find /c /v ""

:: GLK1 三方一致
certutil -hashfile 复盘归档\assets\03-profile\houji-tcp.bin SHA256
certutil -hashfile 复盘归档\assets\03-profile\official\6.1.118-android14-11-gca0ef6d17716-ab13624819.bin SHA256

:: 工具可用
conda activate ghostlock
python 复盘归档\assets\01-tools\btf_dump.py --selftest
python 复盘归档\assets\01-tools\kallsyms_offsets.py --selftest
python 复盘归档\assets\01-tools\glk1_make.py --dump 复盘归档\assets\03-profile\houji-tcp.bin
```

---

## 4. **未复制**的大文件（原位索引 + 原因）

| 文件 | 大小 | 原位 | 未复制原因 |
|---|---|---|---|
| `boot.img` | 100,663,296 B | `03-artifacts/rom/` | 体积大；且可从 OTA 按需重取 |
| `Image` | 35,363,328 B | `03-artifacts/rom/` | 同上（可由 `boot.img` 拆出） |
| `dtbo.img` | 20,971,520 B | `03-artifacts/rom/` | — |
| `init_boot.img` | 8,388,608 B | `03-artifacts/rom/` | — |
| `xbl_config.img` | 225,280 B | `03-artifacts/rom/` | 体积小，可另拷 |
| `vmlinux.btf`（镜像提取） | 5,629,620 B | `03-artifacts/rom/` | 体积大；可由 `Image` 重提 |
| `kallsyms.txt`（镜像自解） | 4,438,799 B | `03-artifacts/rom/` | 体积大；可由 `Image` 重解 |
| `btf_all.json` | 69,106 B | `03-artifacts/rom/` | 可由 BTF 重生成 |
| **`kallsyms.txt`（真机真实地址）** | 20,968,216 B | `03-artifacts/root-2026-10-11/` | **体积大且不可复现**（需 Permissive 窗口）；**建议单独备份** |
| **`vmlinux.btf`（真机）** | 5,629,620 B | `03-artifacts/root-2026-10-11/` | 同上 |
| `GhostLock-release-1.2(562).apk` | 2,497,437 B | `APK/` | 样本原件 |
| `GhostLock-kernel-profiles.zip` | 71,856 B | `DL/` | 已在 `03-profile/official/` 提取出本机那份 |
| `ghostlock-extract-windows-x86_64.exe` | 3,782,144 B | 根目录 | 可重新下载（哈希已记录） |
| `ghostlock-app/`（上游源码） | — | 根目录 | 可从 GitHub 重新克隆（567 提交） |
| `DL/ondk-r30.1/`（NDK） | — | `DL/` | 体积大，可重新下载 |
| `04-reports/`（一手报告 8 份） | ~74 KB | 根目录 | **未重复复制**；`复盘归档/` 文档已充分引用 |

> ⚠️ **唯一"不可复现"的两项**是 `root-2026-10-11/` 里的
> 真机 `kallsyms.txt` 与 `vmlinux.btf` —— 它们的可读性来自 exploit 造成的 SELinux Permissive 窗口，
> **重启即不可再取**。强烈建议把这两份单独备份到别处。

---

## 5. 关键哈希汇总

| 对象 | sha256 |
|---|---|
| exploit 二进制（APK 内 `libghostlock.so` = 官方发行 `ghostlock`） | `4197e2618dbfe12f1614fdf6f933b5adec59a2e82dd3add5ec2306ddf494a95e` |
| GLK1 profile（本项目 = 官方） | `5df3702842cb0e73c9f25f677563f373588e1b70c2cef4de4fe6208c7261d631` |
| 官方提取器 | `acd5576caae1fc66a1b2d64e7e0008dc452f54c40f205a9f353a239a68ceb4ab` |
| 官方 profiles zip | `a081853764c8568fbb568790a161418d…` |
