#!/system/bin/sh
# WARNING: order is critical!
#   After the escalation this process's SELinux context is u:r:kernel:s0. Once enforcing is restored to 1,
#   that domain can barely execute any **external command** under the real policy (grep/awk/cat are all denied),
#   leaving only shell builtins (echo/kill/case/...).
#   => finish everything that needs external commands FIRST, and restore enforcing **last**.
echo "[*] revert start  enforcing=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# (1) Still under Permissive: clear the exploit's resident processes
#     Implemented with pure shell builtins, no dependency on ps/grep/awk (to avoid domain restrictions)
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  n=$(cat "$d/comm" 2>/dev/null)
  case "$n" in
    ghostleaf*|ghostlock*) kill -9 "$p" 2>/dev/null && echo "[*] killed $p ($n)" ;;
  esac
done

# (2) Restore SELinux Enforcing (undoes W1). Only builtins after this point.
echo 1 >/sys/fs/selinux/enforce 2>/dev/null
echo "[*] revert: enforcing restored to 1"

# (3) Terminate the resident root shell itself (undoes W2)
echo "[*] revert: terminating resident root shell (ppid=$PPID)"
kill -9 $PPID 2>/dev/null
echo "[*] revert done"
