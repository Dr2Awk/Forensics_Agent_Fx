# myos-forensics 工具手册（49 个工具，服务器 evidence-mcp 1.1.4.71）
工具在 pi 里的名字是 `mcp__myos_forensics__myos_forensics_<工具名>`（超过 64 字符的会被截短加哈希，如 `…_query_computer_fore_54e7d218`，以工具列表里的为准）。标 🔒 的会改动数据或很耗时，调用前先问用户。
pi 里默认只直接声明 10 个常用工具（health_check_dbus、query_open_cases、query_materials、load_case、query_device_info、两个结果概览、quick_search_files/content、sqlite_query）；其余只读查询要先 `tool_search` 加载（例如 `tool_search({query:"myos device mount path"})`），会改数据的 🔒 工具在 pi 里被隐藏：建案、加检材、提交计算机取证、导出结果由 `tools/myos.py`（prep.cmd / map.cmd 自动跑）完成，其他的请用户在超级取证大师界面里操作。本机美亚的手机取证模块没有授权。

## 连接与系统

### health_check_dbus
即时检查 MYOS 进程（ForensicDesktop + dbus-daemon）、D-Bus 与服务连通性。调用前须已启动 MYOS；失败时 MCP 进程将自动退出，请启动 MYOS 后重新连接 MCP 再试。其他 myos-forensics.* 工具在每次执行前会自动检查 MYOS 进程与 Session D-Bus。

参数：
- `skipProbeCall` boolean：为 true 时仅检查 D-Bus 服务是否注册，不发起 QueryCases 探测调用。

### query_case_settings
查询 MYOS 系统配置：案件路径（SystemSetting.GetCasePath 等）与程序安装目录（license.QueryInstalledProducts.installLocation，如 D:/MYOS）。casePath/caseDir 为案件保存根目录（如 D:/MYOS/Case）。

### query_local_disks
查询本机物理磁盘与卷信息。配合 add_disk_material 或 submit_computer_forensic_task（materialKind=disk）使用。

参数：
- `includeVolumes` boolean：是否同时查询卷信息（QueryVolumes）；默认 true
- `redactSensitive` boolean：是否对序列号、设备实例等敏感字段脱敏；默认 true
- `refresh` boolean：是否先刷新磁盘缓存（disk.Refresh）；默认 false

### open_mftool 🔒
打开手机解锁大师（MFTools）。检测 MFMobileV6.exe 后，以 License.txt / License.lic 与 home 参数直接启动；未安装时返回提示：未检测到手机解锁大师，请先安装后使用该功能。

## 案件

### query_cases
查询案件列表，返回 caseId、caseName、displayName、casePath、caseState 等字段。keyword 仅做包含过滤。若用户通过案件名称指定目标，Agent 必须对 caseName/displayName 做去除首尾空格、大小写不敏感的精确匹配；仅唯一匹配时可使用其 caseId，零匹配或多匹配时不得自动选择或创建案件。

参数：
- `keyword` string：可选：按关键字包含过滤（匹配 caseID/caseName/displayName/casePath，大小写不敏感）。按名称执行操作时，过滤后仍须对 caseName/displayName 做精确匹配并确认结果唯一。

### query_open_cases
查询当前已打开的案件列表（caseState 第 0 位为 1）。返回 primaryCaseId：最近打开的案件，供未传 caseId 时自动选用。

参数：
- `keyword` string：可选：按关键字过滤（匹配 caseID/caseName/casePath，大小写不敏感）

### open_case
打开已有案件（具备 OpenCase 能力）。用户要求打开某案件时调用本工具，不要声称没有打开能力。用法：先 myos-forensics.query_cases 取得唯一 caseId，再传 caseId 调用本工具；添加检材或提交取证任务前须先打开对应案件。若 caseFormat 含 M01（如 MFC:M01），会先 MountCase（必要时用 password），等待 casemanager.taskStatusChanged 成功后再 OpenCase。

参数：
- `caseId`（必填） string：案件 ID（caseId）
- `password` string：M01 加密案件挂载密码；非加密 M01 可省略。仅 open_case 使用。
- `timeoutMs` integer：M01 MountCase 等待挂载完成的超时（毫秒），默认 120000。

### close_case 🔒
关闭已打开的案件（具备 CloseCase 能力）。export_bcp 等导出操作可能要求案件处于关闭状态。若 caseFormat 含 M01 且已挂载，会先 UnmountCase，等待 taskStatusChanged 成功后再 CloseCase。

参数：
- `caseId`（必填） string：案件 ID（caseId）
- `timeoutMs` integer：M01 UnmountCase 等待卸载完成的超时（毫秒），默认 120000。

### create_case_and_open 🔒
创建并打开新案件（具备 CreateCase+OpenCase 能力）。返回 caseId、MYOS 回读后的 caseName 与 caseRootPath（后续拼路径请用这两项或仅传 caseId）。仅打开已有案件请用 myos-forensics.open_case，不要声称没有打开/创建案件能力。

参数：
- `caseDir` string：案件目录（CreateCase.casePath）；默认 D:/MYOS/Case，可用 query_case_settings 读取 MYOS 配置
- `caseName` string：案件名称（CreateCase 请求名）。MYOS 可能在磁盘目录名后追加时间戳等；返回的 caseName/caseRootPath 以 GetCaseDetail 回读为准。
- `caseNo` string：案件编号（CreateCase.caseNO），默认空
- `caseType` string：案件类型（CreateCase.caseType），默认 其他违反治安管理行为
- `caseTypeCode` string：案件类型编码（CreateCase.caseTypeCode），默认 390099
- `createOn` string：创建时间（CreateCase.createOn），默认当前时间 yyyy-MM-dd HH:mm:ss
- `remark` string：案件备注（CreateCase.caseRemark）

### query_case_types
查询案件类型列表。可选 keyword 按名称或代码过滤。

参数：
- `keyword` string：可选：按关键字匹配案件类型名称/代码（CaseType.name/code）

## 检材

### query_materials
查询指定案件下的检材列表。返回 frscStatus 及 frscStatusName/frscStatusText 中文状态名称；轮询时传 statusOnly=true。

参数：
- `caseId`（必填） string：案件 ID（QueryMaterials.caseid）
- `compactResponse` boolean：statusOnly 的兼容别名；任一为 true 即启用精简返回
- `includeDetail` boolean：为 true 时在每条检材中包含 detail/resultInfo/extraInfo/passwords/medium/certUserPhoto 等大字段；默认 false
- `statusOnly` boolean：为 true 时仅返回 materialId/caseId/name/displayName/frscStatus/frscStatusName/frscStatusText/isTerminal/isSuccess/firstFrscTime/lastFrscTime/typeCode/fileSize，不含 owner 与 detail；轮询取证进度时推荐 true

### add_image_material 🔒
添加镜像检材（不启动取证）。单镜像也用 imagePaths 字符串传路径；返回 materialId（即 submit 时用的检材 ID）。计算机磁盘镜像与 U 盘镜像（E01/DD/IMG 等）均走相同流程：本工具登记后调用 submit_computer_forensic_task（materialKind=image），再轮询任务、load_case、query_device_info；勿用手机取证或 add_disk_material。

[Workflow] image -> 计算机取证：
  1) add_image_material(caseId, imagePaths, materialName?)       <-- 当前工具
  2) submit_computer_forensic_task(caseId, materialId, caseName, materialName,
                                       materialKind='image', paths=...)
  3) query_task_status(taskId=子任务 id) 或 wait_task_completion(taskId)
  4) load_case(caseId, materialId) 挂载取证结果
  5) query_device_info / global_search_content / query_filesystem

参数：
- `caseId`（必填） string：案件 ID（material.caseID）
- `imagePath` string：imagePaths 的别名，仅单镜像时可传；推荐始终使用 imagePaths。
- `imagePaths`（必填） string：镜像路径（必填）。即使只有一个镜像也必须用本字段 imagePaths（不要用 imagePath）；多分段镜像用 ';' 分隔。兼容别名 imagePath（单镜像时可传）。
- `materialName` string：检材名称（MaterialInfo.name）；默认取 imagePaths 第一个文件的主文件名。
- `materialNo` string：检材编号；默认空
- `materialTypeCode` string：检材类型代码（MaterialInfo.typeCode）；默认 06（镜像，适用于计算机磁盘镜像与 U 盘镜像文件）。桌面端需单独归类 U 盘检材时可显式传入对应代码。

### add_disk_material 🔒
添加物理磁盘或卷类检材（不启动取证）。下一步调用 submit_computer_forensic_task，materialKind=disk。U 盘镜像文件（E01/DD 等）请用 add_image_material，勿用本工具。

参数：
- `bytesPerSector` integer：可选：扇区大小（写入 material.detail；建议来自 disks[].bytesPerSector）
- `caseId`（必填） string：案件 ID（material.caseID）
- `devPath`（必填） string：必填；物理磁盘设备路径（例如 \\.\PHYSICALDRIVE0）。建议来自 myos-forensics.query_local_disks.disks[].devPath
- `diskIndex` string：可选；所属物理磁盘号（如 2，用于显示“磁盘2”）。为空时默认从 devPath 推断
- `fileSystem` string：可选；文件系统（如 NTFS）。为空时会尝试根据 volumePath 自动补全
- `materialNo` string：检材编号；默认空
- `modelNumber` string：可选：磁盘型号（写入 material.detail）
- `serialNumber` string：可选：磁盘序列号（写入 material.detail）
- `totalBytes` string：可选：容量（字节，写入 material.detail 并用于检材名中的 GB 展示）。整盘建议 disks[].totalBytes；卷检材未传时由 QueryVolumes 匹配卷的 totalSize 自动补全
- `volumeName` string：可选；卷名称（如 分区E）。为空时会尝试根据 volumePath 自动补全
- `volumePath` string：可选；卷路径（如 E: 或 E:/，也可为卷设备路径）。传入后表示添加该物理磁盘下的指定卷

### add_file_collection_material 🔒
添加文件/文件夹集合检材（不启动取证）。下一步调用 submit_computer_forensic_task，materialKind=files。

参数：
- `caseId`（必填） string：案件 ID（material.caseID）
- `materialName` string：文件集合名称（MaterialInfo.name，桌面端检材显示名）；默认取 paths 第一项的主文件名或文件夹名。
- `materialNo` string：检材编号；默认空
- `materialTypeCode` string：检材类型代码（MaterialInfo.typeCode）；文件集合默认 07（与桌面「文件」检材一致），不一致时请显式传入。
- `paths`（必填） string：包含路径：多个文件或文件夹路径用 ';' 分隔（写入 material.detail.FILE_PATH 数组）；每项须为已存在的文件或目录，可混用。

## 文件系统（计算机/U 盘镜像）

### load_case
加载已取证案例到内存并挂载文件系统，便于 query_device_info、quick_search_* 等后续查询。计算机与 U 盘镜像取证完成后均须先 load_case，再查设备/节点或按 dokan_path 读取文件。MYOS 桌面 open_case 后检材常已 load，此时再调本工具通常秒级返回、多次调用无影响，行为接近查询 devices[]。可传 dbDir，或传 caseId（+ materialId/materialName）自动推导 dbDir。

参数：
- `caseId` string：案件 ID。未传 dbDir 时可用 caseId + materialId（或 materialName）自动定位 .../dev/<检材>/data。
- `dbDir` string：含 FSData.mfs 的数据库目录，例如 .../dev/<检材名>/data。与 caseId 二选一；传 caseId 时可配合 materialId/materialName 自动推导。
- `materialId` string：可选：检材 ID；与 caseId 配合使用。仅一个检材时可省略。
- `materialName` string：可选：检材目录名；与 caseId 配合使用，优先级低于 materialId。

### query_device_info
查询已加载案例中的设备、挂载根目录与节点列表（须先 load_case）。适用于计算机磁盘镜像与 U 盘镜像检材（均经 add_image_material 取证并 load_case 后）。返回 devices[].mount_path（Windows 挂载根）与 nodes[].dokan_path（镜像内文件对应的 Windows 可读路径）、nodes[].node_path（镜像内逻辑路径）。节点 ID 字段（devices[].root_node_id、nodes[].id、parent_id、subnode_list[]）均为 uint64 字符串。AI 若需读取镜像里文件的实际内容，应优先使用 dokan_path 在本机直接访问，而非仅解析节点元数据。

参数：
- `dbPath`（必填） string：数据库文件路径（推荐传 .../FSData.mfs）；若传目录会自动按目录处理。
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时若提供 dbPath/dbDir 将尝试按路径反查。

### query_device_mount_path
查询检材 Windows 挂载路径（mount_path）。推荐仅传 materialId；MYOS 桌面已 load 时无需 MCP load_case。也可传 caseId+materialId、dbPath 或 deviceGuid。

参数：
- `caseId` string：可选：案件 ID；多检材时与 materialId 一起传
- `dbPath` string：可选：.../FSData.mfs 或其 data 目录（materialId 的替代定位方式）
- `deviceGuid` string：可选：设备 GUID；省略时由 materialId/dbPath 自动解析
- `materialId` string：检材 GUID（推荐：仅传此项即可；MYOS 已 load 时无需再调 load_case）
- `materialName` string：可选：检材目录名；未传 materialId 时与 caseId 配合
- `rootNodeId` string：可选：根节点 ID（uint64 字符串，十进制或 0x 十六进制）；通常无需传，内部自动解析

### query_current_node_data
查询指定节点的完整信息（须先 query_device_info 取得 deviceGuid 与 nodeId）。计算机与 U 盘镜像检材节点结构相同；返回 node.dokan_path 为 Windows 下可直接读取的路径，node.node_path 为镜像内逻辑路径；读取文件内容时请使用 dokan_path。

参数：
- `deviceGuid`（必填） string：设备 GUID（device_guid）
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时若提供 dbPath/dbDir 将尝试按路径反查。
- `nodeId`（必填） string：节点 ID（uint64 字符串，输入与输出均为字符串）。支持十进制（如 1488195746028220416）或 0x 前缀十六进制；请直接使用 query_device_info 返回的 nodes[].id，勿转为 JSON 数字。

### quick_search_files
在已加载案例中按关键字搜索文件名或全文，返回匹配文件列表（计算机/U 盘镜像检材须先 load_case）。命中结果若含 dokan_path 可直接在本机读取文件。支持 offset/limit 分页。

参数：
- `deviceGuid`（必填） string：设备 GUID（device_guid）
- `keyword`（必填） string：搜索关键字（用于文件名/全文匹配）。
- `limit` integer：可选：返回条数（NodeSetting.recv_size）。不传时优先使用 sigTargetNodeNum 的匹配总数；-1 表示尽可能全部。
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时若提供 dbPath/dbDir 将尝试按路径反查。
- `nodeId`（必填） string：节点 ID（uint64 字符串，输入与输出均为字符串）。支持十进制（如 1488195746028220416）或 0x 前缀十六进制；请直接使用 query_device_info 返回的 nodes[].id，勿转为 JSON 数字。
- `offset` integer：可选：结果偏移（NodeSetting.node_offset），默认 0。
- `searchMode` string：搜索模式：fulltext=文件名+取证记录全文；filename=仅文件名模糊匹配。

### quick_search_content
对已建立文件索引的检材做内容关键字搜索。若尚未索引，请先 create_file_index_task 并用 query_task_status 等待完成。

参数：
- `keyword`（必填） string：内容关键字（与日志一致，CreateSearch.condition.keyword）。
- `limit` integer：可选：命中条数（page_size），默认 50。
- `materialPath`（必填） string：内容索引的数据源路径（IndexSearcher.CreateSearch.materialPath）。例如：.../dev/Monkey1.E01 或 FSData.mfs。
- `offset` integer：可选：命中偏移（按页换算 page_index），默认 0。

### create_file_index_task 🔒
创建检材文件内容索引任务，返回 taskId。索引完成后可用 quick_search_content 做内容搜索。

参数：
- `caseId`（必填） string：案件ID（taskmanager.addTask.caseId）
- `dbsrc`（必填） string：FSData.mfs 路径（taskUserData.dbsrc）
- `deviceId`（必填） string：检材ID（taskmanager.addTask.deviceId）
- `fileAccessModel` integer：fileAccessModel（taskUserData.fileAccessModel），默认 0
- `isFrIndex` boolean：是否 FR 索引（taskUserData.isFrIndex），默认 false
- `isRebuildIndex` boolean：是否重建索引（taskUserData.isRebuildIndex），默认 false
- `materialPath`（必填） string：检材目录路径（taskUserData.materialPath，例如 .../dev/Monkey.E01）
- `overwrite` boolean：是否覆盖已有索引（taskUserData.overwrite），默认 true
- `rebuildAppNames` array：重建索引的 app 名列表（taskUserData.rebuildAppNames），默认 []

## 取证结果库

### query_computer_forensics_results_overview
读取计算机取证结果概览（ResultsStatistics.json、DiskPartitions.json、IntegrateForensics 插件库 .mfs）。插件结果库路径：{caseRoot}/dev/{检材名}/data/IntegrateForensics/{插件名}.mfs；表结构定义见 MYOS 安装目录 MYAppPlugins/Computer/{插件名}/{插件名}.xml。深度查询请配合 myos-forensics.sqlite_query 使用返回的 integrateForensicsDatabases / sqliteQueryHints。计算机磁盘镜像与 U 盘镜像取证完成后均可调用；推荐只传 caseId。建议在 submit_computer_forensic_task 完成且任务终态后调用。

参数：
- `caseDir` string：案件根目录（CreateCase.casePath）。未传 caseId 时与 caseName 一起使用。
- `caseId` string：案件 ID（推荐）。与 caseDir+caseName 二选一；传 caseId 时自动解析案件路径。
- `caseName` string：案件名称（CreateCase.caseName）。未传 caseId 时与 caseDir 一起使用。
- `devDirName` string：检材根目录名；默认 dev（即 caseRootPath/dev/*）
- `sanitizePasswords` boolean：为 true（默认）时清理 ResultsStatistics 中疑似异常的账号密码字段（如 HTML 错误页误写入密码列）。

### query_phone_forensics_results_overview
查询手机取证结果数据源与 sqlite_query 提示。在 start_phone_* 取证完成后调用；深度分析请配合 sqlite_query 执行返回的 hints。

参数：
- `caseMaterialId`（必填） string：手机检材 ID（建议传 start_phone_*_forensics_task 返回的 deviceId）
- `includeMfsStats` boolean：是否读取 data/MApps.mfs 与 App 子库 .mfs 的原始计数信息（不做业务分析，可能较慢）。默认 true
- `includeRawJson` boolean：是否返回 ResultsStatistics.json / DiskPartitions.json 原始内容，默认 true

### query_phone_file_forensics_result_summary
查询手机文件取证结果简要统计（条数、耗时等）。完整数据源与 SQL 提示见 query_phone_forensics_results_overview。

参数：
- `caseMaterialId`（必填） string：案件检材 ID（casemanager.AddMaterials 返回的 materialId，即 start_phone_file_forensics 返回的 caseMaterialId）

### sqlite_query
只读执行 SQLite SELECT 查询（含加密 .mfs 取证库）。计算机：IntegrateForensics/{插件名}.mfs，字段定义见 MYAppPlugins/Computer/{插件名}/{插件名}.xml；手机：MApps.mfs / App 子库；常与 query_*_forensics_results_overview 的 sqliteQueryHints 配合。

参数：
- `dbPath`（必填） string：SQLite 数据库文件路径。计算机取证插件库：{caseRoot}/dev/{检材名}/data/IntegrateForensics/{插件名}.mfs（表结构见 MYOS 安装目录 MYAppPlugins/Computer/{插件名}/{插件名}.xml）。手机取证：data/MApps.mfs 或各 App 子库 .mfs。文件系统：FSData.mfs。常与 query_*_forensics_results_overvie…
- `maxRows` integer：可选：最大返回行数，默认 1000（超出会 truncated=true）。
- `sql`（必填） string：查询语句（SELECT ...）。注意：当前以只读方式打开 DB。

## 任务

### submit_computer_forensic_task 🔒
提交计算机取证任务，支持镜像、物理磁盘、文件集合（materialKind=image|disk|files）。U 盘镜像与计算机磁盘镜像均用 materialKind=image（先 add_image_material）。须先 add_*_material；materialId 用返回的 materialId 字段（非 materialIds 数组名）。image/files 须传 paths（可与添加检材时相同；可省略并由 materialId 自动补全）。返回子任务 taskId，用 query_task_status 查进度；默认 compactResponse 精简返回。

[Workflow] image 取证（最常见）：
  1) add_image_material(caseId, imagePaths, materialName?)  -> 拿 materialId
  2) submit_computer_forensic_task(...)                     <-- 当前工具
  3) query_task_status(taskId=子任务 id) 或 wait_task_completion(taskId)
  4) load_case(caseId, materialId) 挂载取证结果
  5) query_device_info / global_search_content / query_filesystem 等

[易错点]
  - caseName 是 OpenCase/create_case_and_open 返回的 caseName（不是 displayName）。
  - materialName 与 add_*_material 时同名（默认取 imagePaths 第一个文件主文件名）。
  - materialKind 必须小写 'image' | 'disk' | 'files' 之一，默认 image。
  - caseDir 默认 D:/MYOS/Case，部署在 E:/MYOS/Case 时须显式传入。

参数：
- `appForensic` boolean：taskUserData.AppForensic；默认 true
- `caseDir` string：案件根路径（CreateCase.casePath）；默认 D:/MYOS/Case
- `caseId`（必填） string：案件 ID（须已 OpenCase）
- `caseName`（必填） string：案件目录名（CreateCase.caseName，用于 .../caseDir/caseName/dev/...）
- `compactResponse` boolean：为 true（默认）时 structuredContent 仅返回 taskId/parentTaskId 等关键字段，不含完整 taskUserData/forensicItems；需要完整载荷时传 false。
- `devPath` string：当 materialKind=disk 时必填；物理磁盘路径（例如 \\.\PHYSICALDRIVE0）
- `forensicItems` array：取证项列表（id/group/name/type/sysType/icon/appVersion 等）；若省略且 AppForensic 可用，则自动查询 isDefault 项，无默认项则使用全量
- `materialId`（必填） string：检材 ID（字符串）。来自 add_*_material 返回的 materialId（等于 materialIds 数组首项，勿混淆字段名）。
- `materialIds` array：可选：add_*_material 返回的 materialIds；若未传 materialId，则取本数组第一项作为 materialId。
- `materialKind`（必填） string：检材类型：image（镜像，含计算机与 U 盘镜像文件）、disk（物理磁盘/卷）或 files（文件集合）
- `materialName`（必填） string：检材目录名（须与 AddMaterials 时 MaterialInfo.name 一致，对应 dev 下子目录名）
- `modelNumber` string：当 materialKind=disk 时可选；写入 taskUserData.materialInfo.materialData.model_number
- `parseMeta` integer：fSSettings.parse_meta；默认 2
- `paths` string：路径列表，多个用 ';' 分隔。**materialKind=image 或 files 时必填**（与 add_*_material 时一致）。若省略且已传 materialId，将尝试从案件检材 detail.FILE_PATH 自动补全。
- `serialNumber` string：当 materialKind=disk 时可选；写入 taskUserData.materialInfo.materialData.serial_number
- `size` integer：当 materialKind=disk 时可选；磁盘大小（字节），写入 taskUserData.materialInfo.materialData.size
- `subTaskWaitTimeoutMs` integer：等待 subTaskAdded 取得子任务 taskId 的超时（毫秒）；默认 120000
- `taskName` string：任务名称（taskOption.taskName）；默认 计算机取证
- `taskType` string：任务类型（taskOption.taskType）；默认 Computer

### restart_computer_forensics 🔒
计算机重新取证：在首次镜像取证完成且 FSData.mfs 已存在时使用（如解密后需再次提取应用数据）。适用于计算机与 U 盘镜像检材；首次取证请用 add_image_material + submit_computer_forensic_task。返回 taskId 后可用 MCP 通知 myos-forensics/forensics/taskProgress 观察进度。

参数：
- `dbPath` string：devPath 别名；与 devPath 二选一。
- `devPath` string：检材数据库路径。通常为首次计算机取证完成后生成的 .../dev/<检材名>/data/FSData.mfs；也可传 .../data 目录（工具会自动定位 FSData.mfs）。解密、挂载或数据更新后需再次跑应用取证时使用此路径。
- `forensicItems` array：可选：指定重新取证的取证项 id 列表（字符串数组）。省略时自动 QueryForensicItems 并取 isDefault=true 的项；若无默认项则使用全量。
- `inTaskId` string：可选：StartForensics 透传 inTaskid（关联上一次取证/解密任务 ID，便于桌面端追踪）。
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时按 devPath 反查。
- `savePath` string：StartForensics 的结果保存目录（检材 dev 目录，即 FSData.mfs 的上级或上上级）。省略时由 devPath 自动推导。

### start_computer_image_emulation_task 🔒
对计算机镜像创建仿真任务（虚拟机环境）。须已有 caseId；与镜像取证、重新取证为不同流程。返回 keyFlowLog 与任务信息，可用 query_task_status 查进度。

参数：
- `caseId`（必填） string：已有案件 ID（必填）。如无特别要求，建议先调用 myos-forensics.create_case_and_open 新建案件并获取 caseId 后再传入。
- `folder` string：仿真目录名（taskUserData.folder），默认 yyyyMMddhhmmss。
- `gidx` string：可选：仿真分组索引，默认 default。
- `imagePath`（必填） string：镜像路径。单个镜像传绝对路径；多分段镜像用 ';' 分隔。
- `mode` string：仿真模式（taskUserData.mode），默认 automatic。
- `parseTimeoutMs` integer：等待 filesystemparse.sigResult 的超时（毫秒），默认 600000。
- `password` string：默认登录密码，默认空。
- `repairs` array：修复选项（taskUserData.repairs），默认 [2]。
- `snapshots` array：快照列表；默认使用 GetSystemInfo 返回值。
- `taskName` string：taskmanager.addTask 的 taskName，默认镜像主文件名。
- `taskType` string：taskmanager.addTask 的 taskType，默认 Emulation。
- `user` string：默认登录用户，默认空。
- `users` array：绕过密码的用户名列表；为空时默认取系统用户列表。
- `workdir` string：仿真工作目录（taskUserData.workdir），默认 D:/MYEmulatorCase。

### query_task_status
按 taskId 查询任务进度与状态。返回 taskState 整数值及 taskStateName/taskStateText 中文状态名称、isTerminal/isSuccess；默认 summaryOnly 精简返回。

参数：
- `includeSubTasks` boolean：兼容别名：为 true 时等价于 summaryOnly=false，返回完整 subTaskJsonArray。
- `summaryOnly` boolean：为 true（默认）时仅返回进度/状态摘要及 subTaskSummary，不含完整 subTaskJsonArray/taskUserData，避免响应过大。
- `taskId`（必填） string：任务 ID（计算机/U 盘镜像取证：须为 submit_computer_forensic_task 返回的子任务 taskId，不要用 parentTaskId）

### wait_task_completion
阻塞等待任务达到终态。默认 summaryOnly 精简返回；参数与 query_task_status 相同。

参数：
- `includeSubTasks` boolean：兼容别名：为 true 时等价于 summaryOnly=false，返回完整 subTaskJsonArray。
- `pollIntervalMs` integer：轮询间隔（毫秒），默认 1000，最小 200，最大 5000
- `summaryOnly` boolean：为 true（默认）时仅返回进度/状态摘要及 subTaskSummary，不含完整 subTaskJsonArray/taskUserData，避免响应过大。
- `taskId`（必填） string：任务 ID（计算机/U 盘镜像取证：须为 submit_computer_forensic_task 返回的子任务 taskId，不要用 parentTaskId）
- `timeoutMs` integer：最长等待时长（毫秒），默认 120000，最小 1000，最大 600000

### query_case_running_tasks
查询案件当前前台运行中任务；每项同时返回 taskStateName/taskStateText 中文状态名称。可指定 caseMaterialId 缩小范围。

参数：
- `caseId`（必填） string：案件 ID
- `caseMaterialId` string：可选：检材 ID（materialId）；指定时查询该检材的前台运行任务
- `includeAllDeviceTasks` boolean：为 true 且提供 caseMaterialId 时，返回该检材全部任务（含已完成），而非仅前台运行中；默认 false
- `summaryOnly` boolean：为 true（默认）时精简返回，不含 subTaskJsonArray/taskUserData
- `taskType` string：可选：按 taskType 字符串过滤（如手机取证任务类型）

### stop_task 🔒
停止指定 TaskManager 任务（计算机取证子任务、添加检材任务等）。手机 D-Bus 取证任务请用 stop_phone_forensics_task。

参数：
- `taskId`（必填） string：要停止的任务 ID（TaskManager.stopTask）

## 手机取证任务

### start_auto_mobile_forensics 🔒
在指定的已有案件中启动手机自动取证（WiFi/USB 等），不会创建新案件。必须传 caseId；若用户只提供案件名称，先调用 query_cases，仅在 caseName/displayName 精确匹配且唯一时使用其 caseId。返回 accepted 表示 DBus 已接受请求；startSignalReceived 表示已收到任务启动信号。startSignalReceived=false 且 waitReason=startSignalTimeout 不能推断为未发现手机，应以服务后续任务状态或失败原因判断。执行进度通过 MCP 手机取证相关通知推送。

参数：
- `caseId`（必填） string：已有 MYOS 案件 ID。若用户只提供案件名称，须先调用 query_cases，对 caseName/displayName 精确匹配且确认唯一后取得 caseId；不得自动创建案件。
- `forensicType` integer：手机自动取证类型（StartAutoMobileForensic 的 nForensicsType），默认 1）
- `lock_password` string：手机解锁密码（会作为 strParamJson.lock_password 传入）。非必要：不传则默认空串。
- `timeoutMs` integer：等待与本次 caseId 匹配的任务启动信号的最长时间（毫秒），默认 60000。超时只表示未收到启动信号，不能据此判断未连接手机。
- `wifiNo` string：WiFiNo（StartAutoMobileForensic 的 strWiFiNo）。非必要：不传则默认空串。

### start_phone_file_forensics_task 🔒
手机文件取证（推荐入口）：覆盖手机文件、手机镜像、备份包、压缩包等单文件来源。支持自动等待完成；若需密码且未提供，返回 messageNeeded，请用 reply_phone_forensics_message 回填后再查 query_phone_forensics_results_overview。

参数：
- `backupPassword` string：可选：手机备份文件密码。仅在用户明确提供时填写；未提供且任务出现密码输入弹窗时，工具返回 wait.reason=messageNeeded，由上层询问用户。
- `caseDir` string：可选：案件目录（CreateCase.casePath）。未传 forensicPath 时可与 caseName 一起自动生成 dev 路径
- `caseId` string：案件 ID。完整对齐 UI 流程时必填：用于 AddMaterials、taskmanager.addTask、UpdateMaterial，并在未传 forensicPath 时反查案件目录
- `caseName` string：可选：案件名称（CreateCase.caseName）。未传 forensicPath 时可与 caseDir 一起自动生成 dev 路径
- `configIds` array：可选：显式指定配置项 ID 列表；不传时自动按 useDefaultConfigs 决定
- `extend` string：StartForensicsEx 的 extend 参数，默认空串
- `filePath` string：待取证手机单文件路径。可为手机文件、手机镜像、带密码/不带密码备份文件、不带密码普通压缩文件或 phoneforensics 可识别的其他单文件检材；推荐使用本字段。
- `forensicPath` string：可选：StartForensicsEx 的 path 参数（案件 dev 工作目录/输出目录）。不传时可结合 caseId 或 caseDir+caseName 自动拼接
- `forensicWay` integer：手机取证方式（MYOS_PhoneForensics::ForensicWay）。默认 1=File；可传 6=EvidenceFile
- `itemIds` array：可选：显式指定取证项 ID 列表；不传时自动按 useDefaultItems 决定
- `language` integer：Initialize 的语言枚举值（MYOS::Language），默认 1（与 UI 抓包一致）
- `materialName` string：可选：生成 caseRoot/dev/<materialName> 时使用的检材目录名；不传时默认取 params[0] 的末级名称
- `ownerCertTypeCode` integer：检材持有人证件类型代码（OwnerInfo.certTypeCode），默认 111
- `ownerId` string：检材持有人 GUID（可选）。不传则由 casemanager 自动分配
- `ownerName` string：检材持有人姓名（对应 UI "手机持有人姓名"）。不传时默认使用 "未填写持有人"
- `ownerNo` string：检材持有人编号（可选）
- `ownerRequired` boolean：是否按 "持有人姓名必填" 模式处理。true 且未传 ownerName 时会自动填充兜底姓名；false 时允许 ownerName 为空
- `params` array：兼容字段：CreateMaterial 的 params 参数。文件取证优先使用 filePath；未传 filePath 时使用 params[0] 作为源文件路径。EvidenceFile 场景可传 EvidenceFileParams JSON 串
- `returnOnMessageNeeded` boolean：未提供 backupPassword 且出现 messageNeeded 时是否立刻返回给上层处理。默认 true
- `sdpath` string：CreateMaterial 的 sdpath 参数，默认空串
- `sourcePath` string：兼容字段：待取证手机单文件路径。推荐新调用统一使用 filePath。
- `startViaTaskManager` boolean：是否仅通过 taskmanager 触发取证（推荐，默认 true）。true 时不再由 MCP 直接调用 StartForensicsEx，避免重复启动导致 UI 刷新异常
- `systemType` integer：QueryAllItems 的 SystemTypeFlag。默认 56=MobilePhone(Android|iOS|Other)。旧服务不支持 typed overload 时自动 fallback 到无参 QueryAllItems。
- `timeoutMs` integer：等待任务结束/交互/超时的时长（毫秒）。默认 600000（10 分钟）
- `useDefaultConfigs` boolean：未传 configIds 时，是否只选默认配置项；默认 true
- `useDefaultItems` boolean：未传 itemIds 时，是否只选默认取证项；默认 true
- `waitForCompletion` boolean：是否在工具内阻塞等待任务结束/密码交互/超时。默认 true；HTTP 等长连接场景建议 false，启动后用 query_task_status / query_materials 轮询。

### start_phone_folder_forensics_task 🔒
对手机导出文件夹启动取证。流程与手机文件取证类似，返回 taskId；结果用 query_phone_forensics_results_overview 查询。

参数：
- `caseDir` string：可选：案件目录（CreateCase.casePath）。未传 forensicPath 时可与 caseName 一起自动生成 dev 路径
- `caseId` string：案件 ID。完整对齐 UI 流程时必填：用于 AddMaterials、taskmanager.addTask、UpdateMaterial，并在未传 forensicPath 时反查案件目录
- `caseName` string：可选：案件名称（CreateCase.caseName）。未传 forensicPath 时可与 caseDir 一起自动生成 dev 路径
- `configIds` array：可选：显式指定配置项 ID 列表；不传时自动按 useDefaultConfigs 决定
- `extend` string：StartForensicsEx 的 extend 参数，默认空串
- `folderPath`（必填） string：待取证手机文件夹路径（例如手机导出的目录）
- `forensicPath` string：可选：StartForensicsEx 的 path 参数（案件 dev 工作目录/输出目录）。不传时可结合 caseId 或 caseDir+caseName 自动拼接
- `forensicWay` integer：手机取证方式（MYOS_PhoneForensics::ForensicWay）。默认 1=File；可传 6=EvidenceFile
- `itemIds` array：可选：显式指定取证项 ID 列表；不传时自动按 useDefaultItems 决定
- `language` integer：Initialize 的语言枚举值（MYOS::Language），默认 1（与 UI 抓包一致）
- `materialName` string：可选：生成 caseRoot/dev/<materialName> 时使用的检材目录名；不传时默认取 params[0] 的末级名称
- `ownerCertTypeCode` integer：检材持有人证件类型代码（OwnerInfo.certTypeCode），默认 111
- `ownerId` string：检材持有人 GUID（可选）。不传则由 casemanager 自动分配
- `ownerName` string：检材持有人姓名（对应 UI "手机持有人姓名"）。不传时默认使用 "未填写持有人"
- `ownerNo` string：检材持有人编号（可选）
- `ownerRequired` boolean：是否按 "持有人姓名必填" 模式处理。true 且未传 ownerName 时会自动填充兜底姓名；false 时允许 ownerName 为空
- `params` array：兼容字段：CreateMaterial 的 params 参数。文件取证优先使用 filePath；未传 filePath 时使用 params[0] 作为源文件路径。EvidenceFile 场景可传 EvidenceFileParams JSON 串
- `sdpath` string：CreateMaterial 的 sdpath 参数，默认空串
- `sourcePath` string：兼容字段：待取证手机单文件路径。推荐新调用统一使用 filePath。
- `startViaTaskManager` boolean：是否仅通过 taskmanager 触发取证（推荐，默认 true）。true 时不再由 MCP 直接调用 StartForensicsEx，避免重复启动导致 UI 刷新异常
- `systemType` integer：QueryAllItems 的 SystemTypeFlag。默认 56=MobilePhone(Android|iOS|Other)。旧服务不支持 typed overload 时自动 fallback 到无参 QueryAllItems。
- `timeoutMs` integer：等待任务结束/交互/超时的时长（毫秒）。默认 600000（10 分钟）
- `useDefaultConfigs` boolean：未传 configIds 时，是否只选默认配置项；默认 true
- `useDefaultItems` boolean：未传 itemIds 时，是否只选默认取证项；默认 true
- `waitForCompletion` boolean：是否在工具内阻塞等待任务结束/密码交互/超时。默认 true；HTTP 等长连接场景建议 false，启动后用 query_task_status / query_materials 轮询。

### start_phone_direct_forensics_task 🔒
启动手机 USB/直连取证：识别设备、添加案件检材、创建手机检材并提交 Phone 任务。

参数：
- `allowDirectDeviceMaterialFallback` boolean：CreateMaterial(Directly) fails; use device.id/port from query_phone_direct_devices to continue direct task submission.
- `caseId` string：案件 ID；未传时自动使用当前已打开案件。
- `configIds` array：配置项 ID 列表；不传时使用默认配置。
- `deviceId` string：query_phone_direct_devices 返回的设备 id/SN/serial；多设备时必填。
- `extend` string：StartForensicsEx extend 参数，默认空。
- `forensicPath` string：取证输出目录；默认 caseRoot/dev/materialName。
- `itemIds` array：取证项 ID 列表；不传时使用默认项，默认项为空则使用全部项。
- `materialName` string：检材名称；默认由品牌/型号/设备名推断。
- `materialTypeCode` string：CaseManager.MaterialInfo.typeCode；默认 07，实机确认专用类型码后可覆盖。
- `ownerName` string：检材持有人姓名；不传则为空。
- `ownerNo` string：检材持有人编号；不传且 ownerName 有值时使用 ownerName。
- `params` array：覆盖 PhoneForensics.CreateMaterial(Directly) 的 params；实机接口差异排查时使用。
- `port` integer：设备端口号；deviceId 未传时可用。
- `startViaTaskManager` boolean：是否通过 TaskManager 启动，默认 true；false 时直接调用 StartForensicsEx。
- `timeoutMs` integer：waitForCompletion=true 时等待超时，默认 600000。
- `useDefaultConfigs` boolean：未传 configIds 时是否只选默认配置，默认 true。
- `useDefaultItems` boolean：未传 itemIds 时是否只选默认项，默认 true。
- `waitForCompletion` boolean：是否在工具内等待终态；直连长任务推荐 false 后用 query_task_status 轮询。

### query_phone_direct_devices
查询 USB/直连手机识别结果，返回 deviceId/port/手机基础信息。

参数：
- `language` integer：PhoneDetection.Initialize 语言枚举值，默认 1。
- `portConfigPath` string：端口配置路径；通常留空。

### query_phone_forensic_items
查询手机直连取证可选取证项和配置项，便于指定 itemIds/configIds。

参数：
- `includeAll` boolean：是否返回完整取证项和配置项列表，默认 true。
- `systemType` integer：系统类型枚举：Android=8，iOS=16；未传则默认 Android。
- `systemTypeName` string：系统类型名称：android / ios；优先级低于 systemType。

### reply_phone_forensics_message 🔒
响应手机取证过程中的交互提示（如密码输入）。在 start_phone_* 返回 messageNeeded 后调用。

参数：
- `returnCode` integer：MessageReturn.returnCode
- `returnItems` array：MessageReturn.returnItems：元素形如 {type:int, items:[int,...]}
- `returnText` array：MessageReturn.returnText：元素形如 {type:int, text:string}
- `taskId`（必填） string：MessageNeeded 回调中的 taskId

### reply_phone_detection_message 🔒
响应手机识别/授权阶段的 PhoneDetection.MessageNeeded 提示。

参数：
- `deviceId`（必填） string：PhoneDetection.MessageNeeded 中的 id / 设备 id。
- `returnCode` integer：MessageReturn.returnCode。
- `returnItems` array：元素形如 {type:int, items:[int,...]}。
- `returnText` array：元素形如 {type:int, text:string}。

### reset_phone_detection 🔒
重置手机直连识别状态；设备拔插、授权状态卡住时使用。

参数：
- `language` integer：PhoneDetection.Initialize 语言枚举值，默认 1。
- `portConfigPath` string：端口配置路径；通常留空。

### stop_phone_forensics_task 🔒
停止手机取证 D-Bus 任务（PhoneForensics.StopForensics）。TaskManager 子任务请用 stop_task。

参数：
- `taskId`（必填） string：手机取证任务 ID（start_phone_* 返回的 taskId）

## 全盘搜索

### global_search_content 🔒
跨检材原始数据全局内容搜索任务。返回 taskId，用 query_task_status 查进度。

参数：
- `bEnableMaxHits` integer：可选：condition.bEnableMaxHits（0/1），默认 1
- `caseId`（必填） string：案件ID（taskmanager.addTask.caseId）
- `checkType` integer：可选：condition.checkType（MYOS_Search::EM_FS_CHECK_TPYE），默认 0
- `condition` object：可选：整块 condition 覆盖/合并到默认 condition 之上（后合并的键覆盖先设置的默认值）。用于一次传入与 MYOS_Tasks::sourceSearchUserData 完全一致的子对象。
- `createTime` object：可选：condition.createTime，{ start, end } 字符串
- `deviceId` string：检材ID（taskmanager.addTask.deviceId）。addTask 要求非空；若留空且已补全 materialDirToId，则默认取其中第一条 matiralId。
- `keyword`（必填） string：全局搜索关键字（condition.keywords）
- `keywordItems` array：可选：condition.keywordItems（与 sourceSearchUserData::toJson 中单项字段一致：id, group, name, type, checkState, content, encodings, additionalCodes, caseSensitive, regExp）
- `lastVisitedTime` object：可选：condition.lastVisitedTime
- `materialDirToId` array：可选：目录与检材 ID（taskUserData.materialDirToId，与 sourceSearchUserData::toJson 一致）。每项使用 matiralDir + matiralId（SDK 拼写）；也可传 materialDir/materialId。若未传完整映射，可将 resolveMaterialDirToIdFromCase 设为 true（默认），由本工具按 caseId+QueryCases+Que…
- `materials`（必填） array：检材列表（taskUserData.SourceMaterial）。每项 devPath、dbPath 必填；写入 JSON 时路径会规范为使用 “/” 分隔（与 normMaterialPath 一致）；可选 partitions（分区 entryId，字符串 "1;2" 或整数数组）；可选 materialId / matiralId / deviceGuid / materialGuid：写入 materialDirToId（ma…
- `maxFileSize` string：可选：condition.maxFileSize，默认 "-1"
- `maxHits` integer：可选：condition.maxHits（十进制整数），默认 100000
- `minFileSize` string：可选：condition.minFileSize（字符串，与 SDK JSON 一致），默认 "-1"
- `modifyTime` object：可选：condition.modifyTime
- `onlyCheckedFiles` boolean：可选：condition.onlyCheckedFiles
- `resolveMaterialDirToIdFromCase` boolean：可选：为 true（默认）时，对尚未写入 materialDirToId 的 devPath，通过 CaseManager.QueryCases + QueryMaterials 解析检材目录并补全 matiralDir/matiralId。
- `specificType` integer：可选：condition.specificType，默认 55
- `suffixes` string：可选：condition.suffixes

### raw_data_content_search 🔒
与 global_search_content 相同的全局内容搜索（别名）。返回 taskId，用 query_task_status 查进度。

参数：
- `bEnableMaxHits` integer：可选：condition.bEnableMaxHits（0/1），默认 1
- `caseId`（必填） string：案件ID（taskmanager.addTask.caseId）
- `checkType` integer：可选：condition.checkType（MYOS_Search::EM_FS_CHECK_TPYE），默认 0
- `condition` object：可选：整块 condition 覆盖/合并到默认 condition 之上（后合并的键覆盖先设置的默认值）。用于一次传入与 MYOS_Tasks::sourceSearchUserData 完全一致的子对象。
- `createTime` object：可选：condition.createTime，{ start, end } 字符串
- `deviceId` string：检材ID（taskmanager.addTask.deviceId）。addTask 要求非空；若留空且已补全 materialDirToId，则默认取其中第一条 matiralId。
- `keyword`（必填） string：全局搜索关键字（condition.keywords）
- `keywordItems` array：可选：condition.keywordItems（与 sourceSearchUserData::toJson 中单项字段一致：id, group, name, type, checkState, content, encodings, additionalCodes, caseSensitive, regExp）
- `lastVisitedTime` object：可选：condition.lastVisitedTime
- `materialDirToId` array：可选：目录与检材 ID（taskUserData.materialDirToId，与 sourceSearchUserData::toJson 一致）。每项使用 matiralDir + matiralId（SDK 拼写）；也可传 materialDir/materialId。若未传完整映射，可将 resolveMaterialDirToIdFromCase 设为 true（默认），由本工具按 caseId+QueryCases+Que…
- `materials`（必填） array：检材列表（taskUserData.SourceMaterial）。每项 devPath、dbPath 必填；写入 JSON 时路径会规范为使用 “/” 分隔（与 normMaterialPath 一致）；可选 partitions（分区 entryId，字符串 "1;2" 或整数数组）；可选 materialId / matiralId / deviceGuid / materialGuid：写入 materialDirToId（ma…
- `maxFileSize` string：可选：condition.maxFileSize，默认 "-1"
- `maxHits` integer：可选：condition.maxHits（十进制整数），默认 100000
- `minFileSize` string：可选：condition.minFileSize（字符串，与 SDK JSON 一致），默认 "-1"
- `modifyTime` object：可选：condition.modifyTime
- `onlyCheckedFiles` boolean：可选：condition.onlyCheckedFiles
- `resolveMaterialDirToIdFromCase` boolean：可选：为 true（默认）时，对尚未写入 materialDirToId 的 devPath，通过 CaseManager.QueryCases + QueryMaterials 解析检材目录并补全 matiralDir/matiralId。
- `specificType` integer：可选：condition.specificType，默认 55
- `suffixes` string：可选：condition.suffixes

## 分区解密

### query_encrypt_types
列出设备上可解密的分区及支持的加密类型。配合 decrypt_partition 使用。

参数：
- `deviceGuid`（必填） string：设备 GUID（QueryEncryptType.device_guid）
- `fsdbDir`（必填） string：filesystemload 数据目录（QueryEncryptType.fsdb_dir），通常为 .../data
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时按 fsdbDir 反查。

### decrypt_partition 🔒
对加密分区启动解密任务，返回 taskId。建议先用 query_encrypt_types 确认 entryId 与加密类型；进度用 query_decrypt_task_status 查询，完成后可 restart_computer_forensics 重新取证。

参数：
- `deviceGuid`（必填） string：设备 GUID（QueryEncryptType.device_guid）
- `encryptType` string：可选：加密类型名称（如 Bitlocker/TrueCrypt/VeraCrypt/Luks）。不传则默认取该 entryId 的第一个支持类型。
- `entryId`（必填） string：需要解密的分区 entryId（uint64，来自 QueryEncryptType 返回的 EntryInfo.entry_id）。为避免精度丢失，建议以字符串传入；支持十进制或 0x 十六进制。
- `fsdbDir`（必填） string：数据目录（QueryEncryptType.fsdb_dir），通常为 .../data
- `key`（必填） string：密码或密钥（DecryptInfo.strKey）。
- `keyFiles` array：可选：密钥文件或者内存密钥文件路径列表（DecryptInfo.lsPath），默认 []
- `keyType` integer：可选：密钥类型（DecryptInfo.nKeyEncryptType），默认 1（常见为1:密码，2: 恢复密钥串 6:内存密钥文件）。
- `materialId` string：检材 GUID（add_*_material 返回的 materialId）。未传时按 fsdbDir 反查。
- `materialMfsPath` string：可选：FSData.mfs 路径（decrypter.StartDecrypting.materialPath）。不传则使用 fsdbDir/FSData.mfs。
- `parsePaths` array：可选：快速解析路径列表（DecryptInfo.lsParsePath），默认 []
- `pimCode` integer：可选：VeraCrypt 的 PIM（DecryptInfo.nPimCode），默认 0

### query_decrypt_task_status
查询分区解密任务状态/进度；status 中同时返回 statusName/statusText 中文状态名称。taskId 来自 decrypt_partition。

参数：
- `taskId`（必填） string：decrypter.StartDecrypting 返回的 taskId

## 导出

### export_case 🔒
导出案件。对应桌面端“导出数据 -> 导出案件”，支持 ZIP 和 M01 镜像格式；不需要采集员、采集单位、单位编码、人员编码这 4 个 BCP 必填项。

参数：
- `caseId`（必填） string：案件 ID（必填）。可通过 myos-forensics.query_cases 获取。
- `format` string：导出案件格式：zip（ZIP压缩包）或 m01（M01镜像），默认 zip。
- `includeCaseAttachments` boolean：是否导出案件附件（包含媒体文件、应用程序附件等），默认 false。兼容旧参数 includeAttachments。
- `includeMYReader` boolean：是否导出 MYReader（案件数据浏览工具），默认 false。
- `includeReport` boolean：是否导出取证报告，默认 false。
- `password` string：加密密码（可选，不传则不加密）。
- `savePath`（必填） string：导出保存路径（必填），例如 D:/Export/output 或 C:/Users/xxx/Desktop/output

### export_bcp 🔒
导出 BCP 数据包。对应桌面端“导出数据 -> 导出BCP数据包”；数据包格式固定为部标 BCP，支持按案件、按检材、按持有人三种存储方式，未指定时默认按案件。调用前案件必须是关闭状态；如果案件当前打开，请先调用 myos-forensics.close_case。

参数：
- `caseId`（必填） string：案件 ID（必填）。可通过 myos-forensics.query_cases 获取。
- `collectorName`（必填） string：采集员（必填）。兼容旧参数 policeName。
- `collectorUnit`（必填） string：采集单位（必填）。兼容 collectUnit、collectionUnit、policeUnit。
- `includeAlbumAudio` boolean：是否导出相册音频，默认 true。
- `includeAlbumImages` boolean：是否导出相册图片，默认 true。
- `includeAlbumVideos` boolean：是否导出相册视频，默认 true。
- `includeAppAttachments` boolean：是否导出应用附件，默认 true。
- `includeAttachments` boolean：是否导出媒体、文档和应用附件，默认 true。
- `includeDocuments` boolean：是否导出文档，默认 true。
- `includeMediaFiles` boolean：是否导出媒体文件；为 true 时包含相册图片、视频、音频和文档，默认 true。
- `packType` string：打包类型：complete（完整数据包，默认）、simplified（精简数据包）。
- `password` string：BCP 加密密码（可选，不传则不加密）。
- `personCode`（必填） string：人员编码（必填）。兼容旧参数 policeNumber。
- `savePath`（必填） string：导出保存路径（必填），例如 D:/Export/output 或 C:/Users/xxx/Desktop/output
- `storeWay` string：BCP 数据包存储方式：case（按案件，默认）、material（按检材）、owner（按持有人）。
- `unitCode`（必填） string：单位编码（必填）。兼容旧参数 organCode。
