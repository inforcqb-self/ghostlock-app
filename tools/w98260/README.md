# tools/w98260 -- the chain's CVE-2026-98260 SELinux engine

`pd2304plant.c` is the SELinux-only port of the iQOO PD2304 exploit
(`RMDycz/IQOO11S-PD2304-CVE-2026-98260`, Apache-2.0) to the OnePlus PJA110
`5.15.197-android13-8-o-01215-gebb3f44fc108` kernel. It replaces the chain's
CVE-2026-43499 write core.

What it does (and only this):

1. plants a dangling `k_itimer` node (4096 `CLOCK_THREAD_CPUTIME_ID` timers,
   one armed, the child blocked before `execve`, `exec_mmap`'s `mmput` widened
   with `LOCKERS=4` = 50000 VMAs);
2. leaks the `k_itimer` through `trace_pipe_raw` (`kmem_cache_alloc`,
   call-site low21 `0x121c8`, `bytes_req=0x108`) and therefore the KASLR slide;
3. sprays 2048 AF_UNIX socket buffers until the freed order-1 slab page is ours;
4. reaps the child, so `rb_erase()` performs `*(target) = 0` with
   `target = selinux_state.enforcing` (kernel-image VA, slide-relative);
5. verifies `/sys/fs/selinux/enforce == 0` and prints `PROVEN`.

No cred forging, no rootd, no ksud staging: `main()` only accepts `sel`.

Constants are bound to the PJA110 / `5.15.197` build:

| constant | value |
|---|---|
| `STATIC_TIMER_SITE` (`do_timer_create+0xa4`) | `0xffffffc008a121c8` |
| `TIMER_SITE_LOW21` | `0x121c8` |
| `SELINUX_STATE_STATIC` | `0xffffffc00b3159e0` |
| `LOCKERS` | 4 |

The engine calibrates the `mm_page_alloc`/`mm_page_free` event ids at runtime
(measured 263/261 on device), so no profile/offset file is needed. It runs as
the shell user (uid 2000, `readtracefs`) through the app's wireless-debugging
channel, which is what the chain's W1 step already used.

Verified on the device: first plant, `burst hit=1 after 392ms`,
`target=0xffffffddff3159d9`, `enforce=0`, `getenforce` -> `Permissive`.
