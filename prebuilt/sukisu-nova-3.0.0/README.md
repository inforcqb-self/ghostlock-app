# SukiSU Nova v3.0.0 pin (ksud + manager)

Upstream: **https://github.com/SukiSU-Nova/SukiSU-Nova** (the project formerly released as
SukiSU-Ultra; the GitHub repo redirects). Both files are the aarch64 assets of release
**v3.0.0**: https://github.com/SukiSU-Nova/SukiSU-Nova/releases/tag/v3.0.0

| file here | release asset | size | sha256 |
|---|---|---|---|
| `ksud` | `ksud-aarch64-linux-android` | 8,704,240 | `61e81ce1d1508e2edbf9bcd2ec7bb5535bd4856f009509194f808631ae2e908f` |
| `sukisu-manager.apk` | `SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk` | 12,016,450 | `1202adb835a64d8b3df703da7884a2966f8728c131cffb29fb5f48d31d81ac85` |

* `ksud` reports `v3.0.0`; the kernel module is packed **inside** ksud (the release also ships
  the same module as `lkm-aarch64-android13-5.15_kernelsu.ko`, kept separately only for manual
  `insmod` experiments). `late-load`, `resetprop`, `--allow-shell`, `--package-name` are all
  present; the chain runs the plain `ksud late-load` form.
* the manager is **`com.sukisu.nova`**, versionCode **35000**. It is a different package from
  the old `com.sukisu.nova` pin, so it installs alongside an old manager; the chain's
  `KSU_MANAGER_PACKAGE` was updated to match.
* this pin replaces `prebuilt/sukisu-nova-3.0.0` (SukiSU-Ultra main CI run 42467362341,
  `v3.0.0`, manager 35000). That build panicked this handset inside
  `kernelsu_init -> apply_kernelsu_rules -> avc_ss_reset -> sel_netport_flush`
  (list_del corruption on the SELinux netport cache), which is why the swap happened.

## Replacing it later

1. download the new `ksud-aarch64-linux-android` and the manager APK from the new release;
2. drop them in a new `prebuilt/<tag>/` directory (`ksud`, `sukisu-manager.apk`);
3. update `SRC` and the two sha256 values in `.github/workflows/build.yml`
   (`Stage the pinned ksud + manager`), and `ChainSpec.KSU_MANAGER_PACKAGE` if the package
   name changed;
4. `git rm -r` the old directory (only the current pin is kept in-tree).
