---
name: apk-static
description: Android APK 静态取证与逆向（固证+逆向两用）。拿到 apk/apks/xapk/dex/jar 或可疑安卓样本时使用：识别加固壳、提取包名/权限/组件/签名、定位登录/加密/风控/证书校验/root 检测、提取 URL/IP/域名/密钥/C2 等 IOC、追业务逻辑与调用链。走 jadx MCP + tools/apkpack.py + 本技能脚本；本机无 apktool/aapt/frida/adb/IDA/radare2，动态分析与重打包做不了，只做静态。
---

# APK 静态取证与逆向

全程只读样本、不执行、不重打包。先 `python tools/wp.py find <关键词>` 查旧报告。

## 能力边界（先记住缺什么）

- **有**：jadx MCP（静态反编译/搜索/交叉引用）、`tools/apkpack.py`（打包平台、加固、产品名、服务器地址一次看全）、`tools/strs.py`（二进制字符串/IOC）、本技能 `scripts/dex_strings.py`（DEX 字符串兜底）、`ocr` MCP（截图文字）。
- **没有**：apktool / aapt / jadx CLI（改用 jadx MCP）、frida / adb（无动态 Hook、无脱壳、无 emulator）、IDA / radare2（.so 只能看字符串）。所以**动态验证、重打包、smali patch、Frida 绕过一律做不了**，需要时在报告里写明"需动态环境"，不要臆造命令。

## 工作流

### 1. 分流与加固识别
```bash
python tools/apkpack.py <包名|app.apk|目录> [--list]
# 约 3 秒：打包平台、加固（按 .so 名匹配 360/腾讯/梆梆/爱加密等）、uni-app manifest、
# 包里写死的产品名/页面标题、gitee/github 链接、服务器地址/端口/baseUrl；--list 另列全部 .so
# 给包名时自动在火眼挂载里找 app/<包名>-*/base.apk 和 data/<包名>/
```
只有一个很小的 `classes.dex` + 命中加固特征 = 壳 dex，真实逻辑在加固运行时，静态能看的有限，报告注明。APKS/XAPK 先 `unzip` 取出基座 `base.apk` 再分析。

### 2. 加载 jadx MCP
```
mcp__jadx__load_apk(path="D:/.../app.apk")   # 路径用正斜杠
mcp__jadx__current_apk / index_status        # 确认样本；搜索类工具要等后台索引就绪，先 poll index_status
```

### 3. 固证（身份/权限/组件）
- `mcp__jadx__get_android_manifest`：包名、versionName、权限、`exported` 组件、intent-filter、deeplink scheme、provider 路径、`debuggable`/`allowBackup`。
- `mcp__jadx__get_main_activity`、`get_package_tree`：入口与包结构。
- 签名证书/指纹：jadx 看 `META-INF/`；或 `unzip -p app.apk META-INF/*.RSA | openssl pkcs7 -inform DER -print_certs -noout`（bash 有 openssl/unzip）。

### 4. IOC 与密钥提取
- 索引就绪后：`mcp__jadx__search_string_constants`、`search_in_code`、`find_string_usages`、`get_strings` 搜 `http`、`https`、IP、域名、`api`、`token`、`secret`、`AES`、`key`、`iv`。
- 索引没就绪或加固壳解不出：`python .pi/skills/apk-static/scripts/dex_strings.py <app.apk> --filter "http|key|secret|token|aes"` 直接扫 `classes*.dex` 字符串池。
- 资源里的密文/配置：`mcp__jadx__list_resource_files` → `get_resource_file`（看 `res/values/strings.xml`、`assets/`、`BuildConfig`）。

### 5. 逆向（逻辑/调用链）
- 关键词：`login`、`sign`、`encrypt`、`decrypt`、`cipher`、`token`、`root`、`su`、`certificate`、`trust`、`pinning`、`okhttp`、`retrofit`、`webview`、`SecretKeySpec`、`IvParameterSpec`、`MessageDigest`、`DexClassLoader`、`System.loadLibrary`、`RegisterNatives`。
- `mcp__jadx__search_classes_by_keyword` / `search_method_by_name` → `get_class_source` / `get_smali_of_class` 读实现。
- 调用关系：`get_xrefs_to_method`、`get_xrefs_from_method`、`get_call_graph`、`get_subclasses` 还原启动链与加解密调用链。
- 加密算法记全：算法/模式/填充/密钥来源/IV 来源/输入输出编码，别只写"发现加密"。密钥脱敏（只留长度/来源/掩码）。

### 6. Native .so（能力受限）
`lib/**/*.so` 核心逻辑：本机无 IDA/radare2。先用 `unzip -o <app.apk> 'lib/*' -d tmp/apk_so/` 把 .so 解出来（`get_resource_file` 只能读文本资源，导不出二进制），再 `python tools/strs.py tmp/apk_so/lib/<abi>/<x>.so --kind url`（或 `--grep "JNI_|Java_|AES|socket|connect"`）看导出符号与字符串，判断 JNI 入口与回连特征。深度反编译需专用环境，报告注明。

### 7. 打包平台、二开项目（比赛常考）
- 第一步 `python tools/apkpack.py <包名>`：打包平台、"产品名候选"（`××IM`、`您已成为××的用户`、`××商业版`）、"页面标题"（uni-app 的 `titleText`/`appname`）一次列出。改名换皮的 App，显示名是新名字（`appname`），原项目名常留在标题、注册提示、付费说明里。
- 打包平台看特征文件：`assets/apps/__UNI__xxxxxxx/`、`assets/data/dcloud_control.xml`、`io.dcloud.*`、数据库 `DCStorage` → 打包平台 DCloud（打包工具 HBuilderX，开发框架 uni-app；问「打包平台」答 DCloud，不要答 uni-app）；`assets/flutter_assets/` + `libflutter.so` → Flutter；`assets/index.android.bundle` → React Native；`assets/www/cordova.js` → Cordova；`assets/widget/` + `com.uzmap.*` → APICloud；`com.e4a.runtime` → 易安卓。火眼的"SDK 详情"表也会列出 SDK 提供方。
- "基于哪个开源项目二开"：客户端特征只能缩小范围，项目名要在**所有检材**里找，尤其服务器的部署目录（`/root/`、`/opt/`、`/www/`）、README、`package.json` 的 name、`pom.xml` 的 artifactId。`cs 关键词` 一次搜遍。
- 见过的指纹：uni-app 客户端 + 后端 HTTP 8888、WebSocket 8878 路径 `/im` + 本地存储键 `chats-app-…` + 字段 `privateMsgMaxId` / `groupMsgMaxId` → **盒子IM（box-im）**，服务器上部署目录就叫 `box-im`（里面有 `im-uniapp`）。
- 【答案格式】的例子只是格式。答案和例子一模一样时，换一条证据再核对。

## 误判规避（照抄进结论的禁忌）
- 第三方 SDK 出现 ≠ 恶意，要证明应用代码主动调用/配置/触发其敏感能力。
- 仅凭 Manifest 权限会误判，要继续追 API 调用与运行态触发。
- 字符串扫到的 URL/IP 可能是公共依赖/CDN/文档示例，结合调用上下文与角色判断。
- 加固/混淆 ≠ 恶意，综合权限、行为、载荷、网络判断。

## 交接
- Python 打包的 exe → `pyinstaller-reverse`；通用二进制/算法还原/压缩包弱加密 → `reverse-general`；APK 里掏出的加密 zip/office/pdf → `office-password`；手机镜像里浏览器/数据库取证 → `forensics-exam` 调 MYOS。
- 每答一题交 WP：`python tools/wp.py add ...`（答案/依据/口径）。
