# MinisGroupRedirect

企业签名场景下的运行时 App Group 重定向。签名 profile 只 provision 了
`group.fumeijun.top`，而 Minis 代码硬编码 `group.com.openminis.app`——
`containerURL(forSecurityApplicationGroupIdentifier:)` 返回 nil，
`minisAppGroupRoot!` 等强解包崩溃，挂载/MiniConfig/FileProvider 全挂。

本 dylib 注入到 Minis.app 及全部 appex，对两个消费 group ID 的 API 做
swizzle：

- `-[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]`
  先调原 group，返回 nil 时按配置回退到备选 group（**原生优先**，
  官方签名包即使被注入也不受影响）
- `-[NSUserDefaults initWithSuiteName:]`
  先做一次性探测：原 group 容器可用则不改写；否则把 app group suite
  名重写为第一个备选 group

## 文件

| 文件 | 作用 |
|---|---|
| `MinisGroupRedirect.m` | dylib 源码（ObjC，约 120 行） |
| `MinisRedirect.plist` | 可选配置，打进 .app bundle 根目录；缺省用内置映射 |
| `build.sh` | macOS 下一条命令编译 |
| `patch_ipa.py` | 修补 appex Info.plist 的 FP document group |

## 使用流程

### 1. 编译 dylib（需要 macOS + Xcode CLT）

```sh
cd tools/minis-group-redirect
./build.sh            # → MinisGroupRedirect.dylib
```

无 Mac 的话用仓库里的 GitHub Actions workflow
（`.github/workflows/build-group-redirect.yml`，workflow_dispatch 触发，
产物为 artifact）。注意 private repo 的 macOS 分钟数按 10 倍计费。

### 2. 修补 IPA（任意平台，Python 即可）

```sh
python tools/minis-group-redirect/patch_ipa.py \
    Minis-1.17-15-unsigned.ipa Minis-1.17-15-patched.ipa
```

把 `MinisFileProvider.appex/Info.plist` 里的
`NSExtensionFileProviderDocumentGroup` 从 `group.com.openminis.app`
改成 `group.fumeijun.top`。这一步必须做：fileproviderd 在**独立进程**里
读这个值，dylib hook 不到它。

### 3. LCSign 注入 + 签名

LCSign 里：导入 patched IPA + `MinisGroupRedirect.dylib` 作为插件，
**对全部 4 个二进制注入**（主程序 + 3 个 appex 都要，否则各自进程里
group 解析仍失败），用证书签名安装。

可选：若 LCSign 的 ZIP 插件包支持把 `MinisRedirect.plist` 放进 bundle
根目录，可换用别的签名服务时只改 plist 不用重编 dylib；不放也能跑
（内置默认映射就是当前证书的 group）。

## 覆盖范围与边界

- ✅ App Group 容器、`MinisFileProvider/`、`MinisConfig/`（含
  mounted-folders.json → **挂载文件夹恢复**）、ShareExtension 传输、
  Widget 数据、FileProvider 扩展（若 appex 签名有效）
- ❌ appex 签名有效性——dylib 救不了签名，LCSign 必须能给 appex 签
- ❌ iCloud 容器（profile 无 entitlement）、旧 team 数据（物理隔离）、
  keychain 内旧凭据（需重新登录 provider）
- 换签名服务/换 profile 时：更新 `MinisRedirect.plist` 的
  `GroupFallbacks`（或重新编译改默认值）+ 重跑 `patch_ipa.py` 的
  group 参数
