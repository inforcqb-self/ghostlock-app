# jniLibs/ — 内置的 adb 命令行

`arm64-v8a/libadbcli.so` **不是**共享库，而是 **Android platform-tools 的 `adb` 可执行文件**
（重命名成 `lib*.so` 才会被 AGP 打进 APK 并解压到 App 的 `nativeLibraryDir` —— 那里是唯一
允许 App 执行自己文件的位置；`/data/data` 下的文件被 SELinux 禁止执行）。

* 来源：`lzhiyong/android-sdk-tools` release **34.0.3** 的 `android-sdk-tools-static-aarch64.zip`
  里的 `platform-tools/adb`（静态链接 aarch64，`e_machine=0xB7`，无 `PT_INTERP`），
  许可证 **Apache-2.0**（platform-tools 的 `NOTICE`）。把 `NOTICE` 的归属信息保留在这里。
* **为什么用 34.0.3 而不是更新的 35.0.2**：35.0.2 的这份静态构建在 Android 上跑
  **adb server 会崩** —— 真机实测（PJA110）无论 `start-server` 还是
  `-L tcp:5037 fork-server server --reply-fd` 都在加载密钥后 `Aborted`
  （`fdsan: failed to exchange ownership of file descriptor`，`adb.2000.log` 里可见）；
  34.0.3 的 server 正常启动，且 `pair` / `connect` / `shell` / **退出码透传** 全部实测通过。
  换版本前请先在设备上验证 `start-server` 能起来。
* `app/build.gradle.kts` 里对 `**/libadbcli.so` 设了 `keepDebugSymbols`，避免 AGP 用 NDK 的
  `llvm-strip` 动这个可执行文件。

## `arm64-v8a/libksud.so` —— `ksud`（构建时从 `prebuilt/` 的钉住版本复制，**不committed**）

同样是**可执行文件而不是共享库**（ELF 64-bit LSB pie executable, ARM aarch64），
由 App 在跑链之前推送到设备 `/data/local/tmp/gl-w1/ksud`（0755），链里用绝对路径调用；
`app/build.gradle.kts` 对 `**/libksud.so` 设了 `keepDebugSymbols`。

* **来源（钉住一个官方 release）**：CI 的 `Stage the pinned ksud + manager` 步骤把
  `prebuilt/sukisu-nova-3.0.0/ksud` 复制到这里并校验 sha256
  （`61e81ce1d1508e2edbf9bcd2ec7bb5535bd4856f009509194f808631ae2e908f`，8704240 B）。
  它是 **SukiSU Nova v3.0.0**（`https://github.com/SukiSU-Nova/SukiSU-Nova`，旧名
  SukiSU-Ultra 的仓库会重定向到这里）release 里的 `ksud-aarch64-linux-android`。
  **内核模块打包在 ksud 里面**；release 里另附的
  `lkm-aarch64-android13-5.15_kernelsu.ko` 只用于手动 insmod 实验。
  链依赖的行为都在：`resetprop --delete`、`late-load` 的
  `--magica/--allow-shell/--post-magica/--package-name` 都是可选，裸 `ksud late-load`
  仍走内嵌 LKM。
* 管理端同步换成 Nova 的 `SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`
  （包名 `com.sukisu.nova`，versionCode 35000），细节见
  `prebuilt/sukisu-nova-3.0.0/README.md`。
* 该文件**不提交进仓库**（`.gitignore` 已忽略，提交的是 `prebuilt/` 里的两份原件）。

## `assets/device/sukisu-manager.apk` —— 管理端（上游 `main` CI 构建，35000）

CI 的同一步把 `prebuilt/sukisu-nova-3.0.0/sukisu-manager.apk` 复制到
`app/src/main/assets/device/sukisu-manager.apk`（也不提交进仓库，sha256
`1202adb835a64d8b3df703da7884a2966f8728c131cffb29fb5f48d31d81ac85`，12016450 B）；
文件名保持 `sukisu-manager.apk` 是为了不动链里的 `ChainSpec.KSU_MANAGER_APK`。
它就是上面同一次 run（`42467362341`）的 `Manager` 产物 `SukiSU_v4.3.0-r2_35000-release.apk`：
`package com.sukisu.nova`、`versionCode 35000`、`versionName v4.3.0-r2`，签名证书
SHA-256 `947ae944…`（`apksigner` 实测），正是该 run 的 LKM 里钉的那一张 —— 两者同源。
与之前每一版**同一个签名者**，所以设备侧 `pm install -r` 始终是原地升级
（40965 → 40994 → 41068 → 41097 → 41100 → 41150 → 35000 都不需要卸载、不丢授权）。
`versionName` 还写 `v4.3.0-r2` 而 code 是 35000（release 那次是 41150）：CI 每次构建把 code 往上推，
release tag 不推，两者在同一条 `v4.3.0-r2` 线上 —— 取 `main` 的代价只是这个计数器。
链的第 7b 步把它推到 `/data/local/tmp/gl-w1/sukisu-manager.apk` 并用 root `pm install -r` 装上，
这样设备侧不需要访问 GitHub 就能拿到管理端（`su` 授权、模块管理）。
装上的包名因此是 **`com.sukisu.nova`**，与 `ChainSpec.KSU_MANAGER_PACKAGE` 一致
（更早一版钉的是 KernelSU 的管理端，包名是 `me.weishu.kernelsu`）。


