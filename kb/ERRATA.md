# 知识库纠错（DigiForensics-Wiki 抽查发现的错误，kb.py 命中这些页面时会自动附上）

每条格式：`页面路径` — 错在哪 → 正确说法。答题时以这里为准；不确定时用检材里的实际数据核对。

- `docs/fundamentals/fundamentals-concepts/fundamentals-concepts-timestamps-and-timezones.md` — 把 Firefox、Safari 也归到 WebKit 时间（1601 年起、微秒）。
  → **Firefox 用 PRTime（1970 年起的微秒，Unix µs）**；**Safari 用 Cocoa / Mac 绝对时间（2001-01-01 起的秒，可带小数）**；只有 Chrome / Edge 等 Chromium 系是 WebKit 时间（1601 年起的微秒）。页里各格式的换算示例值本身是对的。
- `docs/mobile/mobile-android/mobile-android-instant-messaging-forensics.md` — “安全”的 SQL 时间换算在每个分支都加 978307200。
  → 978307200 只用于 Cocoa / Mac 绝对时间（iOS 库，2001 起算）。**Unix 毫秒字段（如微信 message.createTime）直接 /1000 当 Unix 秒**，不加 978307200，否则差 31 年。先看数值位数判断单位：10 位≈Unix 秒，13 位≈Unix 毫秒，9 位左右的小数≈Cocoa 秒。
- `docs/computer/computer-registry-log/computer-registry-log-windows-event-log-analysis.md` — 说 104 是 XP/2003 的清日志事件；把 4648 和 LogonType 9 混为一谈。
  → **104 是 Vista 及以后 System 日志的“日志被清除”**，Security 日志被清除是 **1102**；XP/2003 的清日志事件是 Security **517**。**4648 是“使用显式凭据登录”（runas、映射驱动器带账号等）**，LogonType 9（NewCredentials，runas /netonly）是 4624 里的登录类型字段，两者不是一回事。
- `docs/computer/computer-registry-log/computer-registry-log-windows-artifact-map.md` — 把 Prefetch 1024 条上限说成只有 Win10/11。
  → **Win8 起** Prefetch 上限就是 1024 条（Win7 及以前 128 条）。
- `docs/server/server-web/server-web-webshell-traffic-patterns.md` — 冰蝎“密钥放在 URL `?q=` 里”的特征描述存疑。
  → 冰蝎的密钥写在 WebShell 源码里，不随 URL 传。判断冰蝎 / 哥斯拉以流量里实际的加密体、请求头和服务器上的 WebShell 源码为准，别凭 `?q=` 定性。

页面刻意不写攻击实现细节（微信密钥推导、SQLCipher 参数、冰蝎/哥斯拉密钥算法等），这些以 .pi/skills/ 里已有的技能为准。
