# 无 ptrace 兼容层选型：能不能完全不使用 ptrace？

版本 v1 ｜ 2026-12 ｜ 依据：`docs/BACKENDS.md`（路线 A–D）、`spike/` 探针实测、
本次会话的静态 ELF 兼容层实现与验证、外部方案综述（proroot / svc-hook /
chroot-ng / tawcroot / systrap-elf / kbox / elf_loader / Appine 等）。

## 结论先行

**可行，且不需要推倒现有架构。** nproot 的主路径（proto，LD_PRELOAD 路线 D）
本来就不碰 ptrace；今天引入 ptrace 的只有两处：

1. proto 整体不可用时的最后兜底（配置不支持，如非零 `--change-id`、
   `-q` 模拟器）；
2. **静态 ELF 兼容层**（`exec_ptrace_reroute`）：LD_PRELOAD 拦不到无
   PT_INTERP 的程序，现在靠重入 nproot 自身、由 ptrace 后端监管。

要"完全无 ptrace"，只需把 (2) 换成进程内拦截；(1) 保留为显式逃生门
（`NPROOT_BACKEND=ptrace`），因为它覆盖的是"配置不支持"而非"机制缺失"。

## 现有事实基础（本仓库已验证）

- `spike/trap-probe`：`SECCOMP_RET_TRAP` + SIGSYS 处理器内伪造
  `getuid()=4242`，**2/2 通过**，全程零 ptrace。
  关键语义：信号帧 RIP 已指向 syscall 之后（x86_64 把 RCX 存入
  pt_regs->ip），模拟时**只写返回寄存器、不要推进 RIP**。
- `spike/unotify-probe`：`SECCOMP_RET_USER_NOTIF` 安装 + 伪造返回值
  **2/2 通过**；但通知结构**没有参数字段**，改不了指针参数 →
  做不了路径翻译，只适合 fake_id0/审计/沙箱类。
- 本次会话（v5.1.107.109 工作树）：
  - 静态 musl 二进制经 ptrace 兼容层读到容器 `/etc/hostname`、
    `getpwuid(0)=root`（初始程序与会话中 exec 两种形态）；
  - `posix_spawn/posix_spawnp` fork 版重写 + `execl` 族钩子后，
    spawn 四场景（静态/动态 × 绝对/PATH）全过；
  - 已知绕过：busybox ash 以**相对路径** exec 静态目标仍走原生
    （ash 内部路径，PLT 外），是路线 B 落地时要一并消灭的盲区。

## 选型：静态 ELF 的进程内拦截

对外部综述逐条对照后，适配 nproot 的只有一条主路线：

### 主路线：memfd + PT_INTERP 注入 ptloader（systrap-elf 模式）

对静态 ELF，LD_PRELOAD 无法把处理器带进进程；但内核有一个现成的
"在 `_start` 之前插入代码"的口子——**PT_INTERP**：

1. shim 的 exec 钩子检测到静态 ELF（现有 `elf_interp` 已做）；
2. 把目标 ELF 复制进 **memfd**，追加一个 `PT_INTERP` 条目指向
   `libnproot-ptloader.so`（freestanding PIE，随 `preload/` 一起发布）；
3. `execve(memfd)`：内核进入目标 `_start` **之前**先加载 ptloader；
4. ptloader（运行在目标进程内，零 ptrace）依次：
   - 安装 `SECCOMP_RET_TRAP` 过滤器（只对路径类/exec 类 syscall）+ 
     SIGSYS 处理器，并钩住 `rt_sigaction` 防 guest 覆盖处理器
     （seccomp 触发时内核会强制解除阻塞，`sigprocmask` 家族按需补）；
   - 用户态映射真正的静态 ELF（自研加载：PT_LOAD 映射、auxv、
     TLS）——proot 的 `src/loader/` 是现成起点；
   - SIGSYS 处理器里调用**翻译引擎**做路径改写 + 模拟返回
     （引擎就是 shim 的翻译核心，同源编译进 ptloader，避免两套语义）；
   - 跳转静态程序 `_start`。
5. exec 边界（路线 B 的实测结论：**SIGSYS 处理器不能跨 execve 存活**，
   放行 exec 后新映像首次触发即被 SIGSYS 杀死）：ptloader 自持
   execve——静态→静态继续 memfd+PT_INTERP；静态→动态回退
   LD_PRELOAD 传播（shim 已实现）；脚本解析同 shim。

为什么是它而不是别的：

| 外部方案 | 借鉴点 | 不直接采用的原因 |
| --- | --- | --- |
| proroot 五组件（stub-loader/bridge） | 同样的"ptloader + 进程内兜底"分层 | 专有许可，只能读思路 |
| svc-hook（svc→b 重写） | ±128 MiB veneer 页、`0xD4000001` 扫描 | 只给机制不给翻译；JIT/自修改漏报，仍需 SIGSYS 兜底；可作为 ptloader 的**加速器**（把热路径 svc 改成直跳，SIGSYS 只兜漏网），性能优化阶段再上 |
| chroot-ng / tawcroot | RET_TRAP + 用户态 loader 全套同路 | Apache-2.0 可读可借，是自研时的逐文件对照参照 |
| seccomp user_notif（路线 A） | supervisor 隔离、ADDFD 注入 fd | 5.0+ 门槛；通知无参数字段改不了路径；TOCTOU 要 openat2+dirfd；定位为**可选隔离层/审计层**，不是翻译主路径 |
| kbox（LKL） | 真实内核 VFS 语义 | LKL 交叉编译体积/启动开销，长期方向，第一版不上 |
| elf_loader | 替换加载器解决"能启动" | 不拦截 syscall，静态二进制不进 scope，与本题正交 |
| Appine（用户态内核+指令翻译） | 覆盖任意静态/JIT | 翻译层开销 + AGPL，独立分支方向，不混入第一版 |

### 硬约束清单（落地前逐条核对）

来自 Android 实测/内核语义，均不可绕：

1. **TRAP > ERRNO**：seccomp 动作取最高优先级，自装 `RET_ERRNO`
   无法覆盖 Android 已有的 `RET_TRAP` 决定——修正必须在进程内
   （SIGSYS 处理器）或 ptrace 改寄存器，没有第三条路。
2. **封禁 io_uring \*\***（I/O 走 SQE 环，绕过 seccomp 逐调用拦截）；
   **拒绝 clone3**（指针参数无法安全过滤）→ 回落 clone。nproot 的
   seccomp 兼容补丁体系已在做这两件事（libc 副本补丁），ptloader
   沿用同一清单。
3. `PR_SET_NO_NEW_PRIVS` 先行，否则装过滤器直接 EACCES。
4. 过滤器跨 execve 继承：装一次即覆盖后续 exec 链（优点），装错
   无法撤销（测试要谨慎）。
5. `memfd_create` 可用性探测（个别 seccomp 策略拦）；失败回退
   落盘 `/data/local/tmp` 或直接 ptrace 兜底。
6. `nativeLibraryDir` 是 app 域唯一可 exec 目录：pd 的安装位置
   `~/.local/bin` 属 app data——现有发行已绕开（pd 从 Release 装
   的路径可 exec），保持 zip 内 `preload/` 与主程序同目录即可。
7. 只匹配 `svc #0`（掩码 `0xFFE0001F` 值 `0xD4000001`）且只扫
   4 字节对齐可执行段 → JIT/自修改代码漏报，SIGSYS 兜底必须保留。

## 分阶段路线

- **阶段 0（已完成，v5.1.107.109）**：静态 ELF → ptrace 重入兼容层。
  已验证可用；本节方案落地前的过渡形态。
- **阶段 1（建议下一步）**：`exec_ptrace_reroute` 单点替换为
  `exec_ptloader_route`（memfd+PT_INTERP）。改动面小（一个函数 + 
  新增 ptloader 构建目标），proto 主路径不动，ptrace 只剩配置兜底。
  验收：现有 spawn-test/静态三场景 + Alpine/Ubuntu 套件全绿，外加
  "ptrace 全程不出现于 ps 输出"。
- **阶段 2（可选）**：svc 重写加速器（veneer 页）压 SIGSYS 频率；
  路线 A 作为隔离层选项（`--isolate`）。
- **长期**：路线 B 全量（所有 guest 走 ptloader，见 BACKENDS.md
  的代价清单）或 kbox 式 LKL 语义层。

## 遗留与风险

- apk 的 busybox trigger 在干净 rootfs 上仍 exit 127（遗留问题，
  与本选型无关）：静态链三场景（echo/ash -c/真实 trigger 脚本）
  已逐一验证通过，下一步需抓取 libapk 实际 spawn 的 argv 与
  file_actions 复现；busybox ash 相对路径 exec 绕过是头号嫌疑。
- ptloader 的 clone/vfork/posix_spawn 语义、AT_EXECFN、
  `/proc/self/exe` 需按 BACKENDS.md 路线 B 清单补齐——这是
  工程量大头，也是 gVisor systrap 已趟平的路。
