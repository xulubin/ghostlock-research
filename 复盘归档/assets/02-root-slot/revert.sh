#!/system/bin/sh
# ⚠ 顺序至关重要！
#   提权后本进程的 SELinux 上下文变成 u:r:kernel:s0。一旦把 enforcing 恢复为 1，
#   该域在真实策略下几乎无法执行任何**外部命令**（grep/awk/cat 全部被拒），
#   只剩 shell 内建（echo/kill/case/...）可用。
#   ⇒ 必须先做完所有需要外部命令的事，**最后**再恢复 enforcing。
echo "[*] revert start  enforcing=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# ① 仍在 Permissive 下：清掉 exploit 的驻留进程
#    纯 shell 内建实现，不依赖 ps/grep/awk（避免受域限制）
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  n=$(cat "$d/comm" 2>/dev/null)
  case "$n" in
    ghostleaf*|ghostlock*) kill -9 "$p" 2>/dev/null && echo "[*] killed $p ($n)" ;;
  esac
done

# ② 恢复 SELinux Enforcing（撤销 W1）。此后只用内建命令。
echo 1 >/sys/fs/selinux/enforce 2>/dev/null
echo "[*] revert: enforcing restored to 1"

# ③ 终止常驻 root shell 自身（撤销 W2）
echo "[*] revert: terminating resident root shell (ppid=$PPID)"
kill -9 $PPID 2>/dev/null
echo "[*] revert done"
