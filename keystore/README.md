# keystore/ — 构建签名 key

`ghostlock-dev.jks` 是**当前这一代**开发签名 key（随仓库提交，CI 与本地构建共用）：

| 项 | 值 |
|---|---|
| 文件 | `keystore/ghostlock-dev.jks`（PKCS12） |
| alias | `ghostlock` |
| store / key 口令 | `ghostlock-dev` |
| 算法 | RSA 4096，SHA256withRSA，有效期 10000 天 |
| 证书 SHA-256 | `14:A5:C6:E4:5E:7A:05:DE:64:07:3E:BA:91:8D:4F:3D:76:DD:B6:B7:AC:77:B4:11:D1:24:80:D8:9B:BA:8C:30` |

## 为什么换 key

上一代 key（原本放在私有仓库 `inforcqb/ghostlock-keys`，CI 用 `KEYSTORE_DEPLOY_KEY`
临时拉取）**被检测/标记了**，所以：

* 私有仓库 + deploy key 的那套 CI 步骤已经**删除**（`.github/workflows/build.yml` 里不再有
  `Decode Android signing key` / `Fetch the signing keystore` / `Require the fetched keystore`）；
* 公开树重新带上一把**只用于本项目**的开发 key，所有构建（PR / push / 手动）都用它签名，
  同一签名链上 `adb install -r` 可以覆盖安装；
* 应用包名同时从 `com.ghostlock.app` 换成 **`com.nova.gl`**（安装身份变化：旧包不会覆盖新包，
  可以共存；`namespace` 仍是 Kotlin 包 `com.ghostlock.app`）。

## 安全边界

这把 key 现在**公开在仓库里**：任何拿到仓库的人都能签出能覆盖安装的“更新包”。
对本项目（个人研究用、自签名分发）这是可接受的取舍；如果要重新收回到私有仓库，
把本文件与 `keystore/ghostlock-dev.jks` 移走，并在 CI 里恢复 `KEYSTORE_PATH` 的注入即可
（`app/build.gradle.kts` 的解析顺序：`KEYSTORE_PATH` → 本目录的 `ghostlock-dev.jks`）。

## 轮换方法

```sh
keytool -genkeypair -keystore keystore/ghostlock-dev.jks -storetype PKCS12 \
  -keyalg RSA -keysize 4096 -validity 10000 -alias ghostlock \
  -storepass ghostlock-dev -keypass ghostlock-dev \
  -dname "CN=GhostLock Dev, O=GhostLock, C=CN"
```

1. 同步更新本文件的证书 SHA-256 与 workflow 里的注释；
2. 新旧 key 签名不同，设备上必须卸载旧包再装新包（app 数据与无线调试配对会清空）。
