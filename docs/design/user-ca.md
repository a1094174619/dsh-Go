# 私有 CA：让本机引擎信任自签名的网关

> 2026-12-05。设置 › 主机 › CA 证书（`dshgo://open/user-ca`）。本文记录**为什么只有引擎侧**、证书在磁盘上的形状、四处挂钩，以及以后对齐上游时的合并点。

**结论**：模型 API（以及网页抓取等 Node 侧请求）由引擎发出，不由 App 的 Dart 网络发出，所以证书必须进**引擎进程**的信任库：启动时把 `filesDir/ca/*.pem` 合成一份 bundle 写进 rootfs，再给 `dsh web` 一个 `NODE_EXTRA_CA_CERTS`。Node 把它**追加**在默认根证书之后，公网证书照常可用。App 自己的 Dart 请求不接（见 §6），系统信任库不动。

## 1. 数据流

```
设置 › 主机 › CA 证书 （ui/settings/user_ca_page.dart）
   │  导入 .pem/.crt（file_picker）→ UserCaStore.import()
   ↓
filesDir/ca/*.pem                       ← 唯一持久化形态，一张证书一个文件
   ↓
UserCaGuest.writeBundle(app, rootfs)    ← 每次引擎启动前跑一次（Kotlin）
   ↓
<rootfs>/etc/dsh-app/user-ca.pem        ← 合成后的 bundle（只含用户证书）
   ↓
env["NODE_EXTRA_CA_CERTS"]=/etc/dsh-app/user-ca.pem
   ↓
PRoot/直启里的 Node（dsh web）→ 模型网关、web_fetch、MCP
```

删除证书后下一次启动会把 bundle 删掉（`writeBundle` 在没有证书时 `delete()`），不会留下「删了还在信」的残留。

## 2. 为什么在引擎侧（方案 A），而不是 App 侧

| 请求 | 由谁发出 | 导入了证书有用吗 |
|---|---|---|
| 模型 provider / 网关、`web_fetch`、MCP | 引擎（Node，PRoot 里） | ✅ 就是本文做的 |
| App 的页面与 RPC（127.0.0.1）、WebSocket `/api/remote.mux` | App（Dart） | ❌ 回环，不走 TLS |
| 更新、插件市场、论坛、分享 | App（Dart，官方域名） | ❌ 不需要 |
| WebView（远程网页版/预览） | Chromium / 系统 WebView | ❌ 不在本文范围 |

实测依据（本地自签证书 + 真实 TLS 握手，2026-12-05）：`dart:io` 的信任库接受**自签叶子证书**（`CA:FALSE`，SakuraFrp 那种）而不需要放开主机名校验；要对齐的却是 Node 侧，Node 只认 `NODE_EXTRA_CA_CERTS` 这类环境变量。所以 App 侧那套 `HttpOverrides` 没有引入——少一处全局补丁，也少一处性能代价（`DshConnection._usesDefaultHttp` 一旦看到 `HttpOverrides.current != null` 就放弃后台隔离读取会话）。

## 3. 信任语义

- **追加，不替换**：`NODE_EXTRA_CA_CERTS` 把证书加在默认 bundle 之后，公网 HTTPS 不受影响。
- **叶子也认**：自签网关证书通常 `CA:FALSE` 且 `subject == issuer`；作为锚点直接可信（BoringSSL/OpenSSL 对信任锚不查 CA 位）。
- **失败可容忍**：Node 对缺失/损坏的 bundle 只警告，不阻止启动；`writeBundle` 任何异常都返回 null，引擎照常起。
- **只认 PEM**：私钥、CSR、PKCS#12 都不收。`UserCaGuest` 只截 `BEGIN CERTIFICATE` 块，证书文件上限 1 MB。

## 4. 改动锚点（对齐上游时只看这几处）

| 文件 | 改动 | 说明 |
|---|---|---|
| `app/lib/security/user_ca.dart` | 新增 | PEM 解析 + 手写 DER（CN、subject/issuer、有效期、CA 位、SAN）+ 目录读写、去重、删除 |
| `app/lib/ui/settings/user_ca_page.dart` | 新增 | 导入/列表/删除；非 Android 只解释不写文件 |
| `app/android/.../runtime/UserCaGuest.kt` | 新增 | 合成 bundle、`NODE_EXTRA_CA_CERTS` 常量 |
| `RuntimeController.kt` | +6 行 | 启动前 `writeBundle`，env 里加一项，日志一行 |
| `app/lib/l10n/parts/user_ca_{zh,en}.arb` | 新增 | 13 条文案 |
| `app/lib/l10n/parts/search_{zh,en}.arb` | +1 行 | `searchKwUserCa`（设置搜索要求每条入口有中英同义词） |
| `app/lib/ui/settings/index/spots.dart` | +9 行 | `SettingsPageId.userCa` + 页面元数据（主机分组、`androidOnly`） |
| `app/lib/ui/settings/index/settings_pages.dart` | +2 行 | 路由到 `UserCaPage` |
| `app/lib/ui/settings/settings_screen.dart` | +7 行 | 主机分组加一行入口 |
| `app/test/security/user_ca_test.dart` | 新增 | 8 个用例（见 §7） |

没有改 `main.dart`、没有改网络栈、没有动 `network_security_config.xml`（那张表只管明文回环）。

## 5. 生效时机

`NODE_EXTRA_CA_CERTS` 只在进程启动时读一次，所以**重启引擎**才生效；页面的 footer 已经写明。App 侧不需要重启。反过来：证书过期后引擎在重启前仍用它——这是 Node 的行为，不是这一层的选择。

## 6. 平台范围

- **Android**：Kotlin 宿主写 bundle，页面可导入。
- **iOS / 鸿蒙**：这两端没有 Kotlin，`androidOnly: true` 把它从搜索里藏起来；页面里导入会提示装系统信任库，不写文件。
- **桌面版**：不在本仓库的移动壳里。

## 7. 验证记录（2026-12-05）

- `flutter test test/security/user_ca_test.dart` → 8/8：三类证书（自签叶子 / CA 根 / CA 签的叶子）的命名与 CA 判定、PEM 混块只取证书、导入去重、bundle 多张、拒收 CSR、单删与全删、坏文件上报。
- `flutter test test/settings/index/{spots,index_sync,guide_nav}_test.dart test/arch` → 通过（设置索引要求每个入口有中英同义词；新增页面必须能被 `settingsPage()` 打开）。
- `dart analyze`（全仓）→ 没有新增 error/warning，只剩仓库原有的 `exists` deprecated 提示。
- 未做：APK 编译（本机缺 Android SDK / `runtime/out` 运行时产物），Kotlin 只做了人工审查。上机后第一个要确认的是引擎日志里的 `private CA trusted by the engine: /etc/dsh-app/user-ca.pem`。

## 8. 不做

- **PKCS#12/`.pfx`**：Android 侧没有现成解析器，先收 PEM（`.pem`/`.crt`/`.cer`）。
- **App 自身 Dart 网络的信任**：回环和官方域名都不需要；真需要时再加 `HttpOverrides`，代价见 §2。
- **WebView**：Chromium 自己验证证书，`webview_flutter` 不暴露 `onReceivedSslError`，要做是另一个量级的改动。
- **改系统信任库**：Android 11+ 只能由系统设置写，也不是这个功能的承诺。

## 9. 对齐上游时怎么合

分支 `feat/user-ca`，改动全部是**新增文件 + 四处 add-only 挂钩**，所以：

```bash
git fetch --unshallow origin master    # 浅克隆要先补历史
git checkout feat/user-ca
git rebase origin/master               # 预计冲突只在 4 个挂钩文件
```

容易冲突的点只有 `RuntimeController.kt`（启动流程中间）、`spots.dart`（页面表）、`settings_screen.dart`（主机分组）；`settings_pages.dart` 是 switch 一行，`l10n` 是新增 part。`gen/` 和 `app_*.arb` 不要手改：`python tool/l10n_merge.py` 重新生成即可。
