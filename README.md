# Minecraft iOS JSON UI Patches

Minecraft 基岩版 iOS JSON UI 设置功能补丁工具。通过一个入口选择需要的功能，自动组合原生补丁与配套资源包，支持后续改选和撤销，便于按模块维护。

**当前为实验工具。**整合版本为 **1.2.0-test1**，新增本次提供的 iOS ARM64 构建适配，并保留此前 26.70.24 后端。结构检查通过与离线验证不代表游戏内功能已验证，也不代表支持相同版本号下的所有构建。

## 可选模块

| 编号 | 功能 | 维护位置 |
|---|---|---|
| 1 | 极限模式 | `modules/hardcore/` |
| 2 | 在线音频 | `modules/audio/` |
| 3 | 超平坦预设选择 | `modules/worldtypes/` |
| 4 | 旧版世界选择 | `modules/worldtypes/` |
| 5 | 玩家路径点 | `modules/waypoints/` |

超平坦与旧版世界共用一个原生选择器后端，但可以分别选择菜单条目。各功能仍为实验状态；新增构建按 UUID 和完整文件 SHA256 识别，同一版本号的其它构建不自动视为兼容。旧构建仍使用原有后端。

本项目不包含关闭 Ore UI 的功能，也不会替你切换到 JSON UI。

## IPA 内置写入（新增）

将原始 IPA 拖入同一个入口，选好模块后，默认输出 **`Minecraft_JSONUI.ipa`**：其中已同时替换主程序并内置所选 JSON UI，无须再导入 `.mcpack`。生成后需要重新签名，并停用此前这些功能的外部测试资源包。全部操作在本机执行，不需要上传 IPA。

资源处理沿用用户提供的 `IPAJsonUI-Windows.zip` 内 Python 源码的实现方式：读取版本 1 的 brarchive，按资源虚拟路径定位，只重建改过的归档；已有普通文件副本同步修改，新增文件优先进入对应目录的现有归档。其它 ZIP 成员保留解压后的内容和属性，外层 ZIP 会重新压缩并检查 CRC。

内置模式不整页替换旧 UI：在线音频只插入对应控件；世界类型只修改目标选择项；路径点修改控件引用并增加定义；`_ui_defs.json` 合并原有注册。未修改文件保持原始字节；修改过的 JSON/JSONC 会重新序列化，注释与排版不保留。二进制资源保持原样，不转换 MCB。不覆盖内置包的 manifest。

**改选 IPA 模块时，重新提供原始 IPA。**当前版本不撤销内置资源；生成过的 IPA 带有构建标记，重新输入时会提示使用原始 IPA，避免残留模块。`UNDO.json` 仍只管理单独输出的 `minecraftpe`，不负责 IPA 资源回退。

通过 `--ui-mode pack` 可保留旧的“主程序 + 外部资源包”输出方式；`--target-pack` 可指定目标内置包，默认 `vanilla`。缺少预期文件或控件、未知归档版本、重复键等情况会停止，不提交半成品。归档处理不会扩大主程序的版本适配范围。

## 原生构建适配

新增构建 UUID：`D384CA96-830E-3BC0-B874-99E2FA436FB6`，文件长度 `343480224` 字节；原始 SHA256：

```text
9cd2ac4e7a3da2a9dc15ccec8c878db587adce451d1ec047f911e8b532e9c124
```

| 模块 | 本次处理 |
|---|---|
| 极限模式 | 游戏内禁用开关并阻止 setter 写入，创建/编辑界面保持原有可用性；JSON setter 转接 Ore 原生 setter |
| 在线音频 | 注册 `online_audio_enabled` 原生选项，保留原有 WebSocket 选项 |
| 超平坦预设 / 旧版世界 | 迁移原生类型选择器、九个预设与预设写入接口 |
| 玩家路径点 | 迁移创建/编辑世界时的整数规则写入和回读；保留模板限制及游戏内原路径 |

极限回调可确认写入极限状态、清除作弊与另一个相关标志；本工具不把未知标志解释为奖励箱，也不据此宣称已验证生存/困难等全部联动。其它设置选项随极限状态禁用的逻辑仍为待办。本次先限制游戏内的极限开关，当前状态依然可见；创建/编辑界面保持此前行为。全套仍需游戏内测试，尤其是设置退出重进、Ore UI 同步、预设实际地形及旧版世界生成。

已使用 1.1.0-test1 的用户可将旧输出与对应的 `UNDO.json` 一起保留，再用新版入口重新选择，工具会先还原基底。缺少记录时请使用原始主程序。

使用原始主程序测试；本次构建已有 Stage8/Stage9 等独立补丁的输入不在新配置的可叠加名单内。新整合工具自己的模块可互相叠加、改选和撤销。外部资源包仍使用现有定义；IPA 内置模式会读取输入包体中的 UI，只合并所选控件。尚未用本次真实新版 IPA 完成设备验证。


## 下载与使用

1. 点击仓库的 **Code → Download ZIP**，完整解压。电脑需要 Python 3.8 或更新版本，无须安装 pip 依赖。
2. Windows 下把 `minecraftpe` 或 IPA 拖到 **`启动工具.bat`**；也可以双击后输入路径。
3. 输入编号，例如 `1,2,5`；`all` 为全选。工具按固定顺序处理选中模块。
4. 成功后查看 `JSONUI_Output` 目录。再次运行会另存为 `JSONUI_Output_2` 等目录，原文件不覆盖。

| 输出 | 用途 |
|---|---|
| `Minecraft_JSONUI.ipa` | IPA 输入时默认生成，已内置原生补丁和 UI；需要重新签名 |
| `IPA_BUILD.json` | IPA 的输入/输出哈希、改动成员和 UI 文件清单 |
| `minecraftpe` | 单独主程序输出，用于手动替换及其 UNDO 操作 |
| `JSON_UI_Selected.mcpack` | 主程序输入或 `--ui-mode pack` 时生成；仅选极限模式时不生成 |
| `UNDO.json` | 与本次输出保持在一起，后续改选和恢复需要它 |
| `结果说明.txt` | 本次选择与安装说明 |

导入新生成的资源包时，停用旧的相关测试资源包，再启用本次整合包，避免相同界面互相覆盖。IPA 输入默认生成内置修改的新 IPA，工具不自动签名。

首次使用推荐提供原始、可分析的主程序。未知旧补丁组合或不匹配构建会被原有后端拒绝，工具不会跳过这些检查。

## 命令行

```sh
python3 JsonUI_Patcher.py Original.ipa --select all --output IPA_Result
python3 JsonUI_Patcher.py Original.ipa --select 1,2,5 --ui-mode pack --output External_Result
python3 JsonUI_Patcher.py minecraftpe --select 1,2,5 --output Result_A
python3 JsonUI_Patcher.py Result_A/minecraftpe --select all --output Result_B
python3 JsonUI_Patcher.py Result_B/minecraftpe --remove waypoints --output Result_C
python3 JsonUI_Patcher.py Result_B/minecraftpe --restore --output Restored
```

Windows 可将 `python3` 替换为 `py -3`。输入 `--list` 查看选项。

已有整合主程序输出（`minecraftpe`）可以再次拖入入口重新选择功能；工具根据同目录的 `UNDO.json` 还原输入基底后重新生成。记录不在同一目录时，用 `--manifest "对应的UNDO.json"` 指定。重新签名或其它修改可能造成哈希不匹配，届时应回到保留的原始输入生成。

## 模块维护

每次适配一个功能时，更新对应模块目录即可，无须复制整套工具：

- `backend.py`：原生定位、校验和修改逻辑。
- `profiles/<构建ID>.json`：该模块在已知构建上的修改记录与汇编说明。
- 其它同目录 JSON：旧后端指令模板、选项 ID 或构建特征。
- `assets/ui/`：对应界面资源（如有）。

`profiles/` 保存共享构建身份与接口校验；新构建需增加对应身份，已有构建调整某项功能时修改该模块的配置。`core/profile_patch.py` 对已知模块的完整叠加状态归一化，再校验原始文件完整哈希；部分补丁、未知修改、区域重叠均拒绝。入口优先处理构建配置，未命中时回退到旧后端。

`core/` 保存共享分析代码；`JsonUI_Patcher.py` 负责菜单、模块顺序、资源合并和统一撤销。任一选中模块失败时，不提交本次输出，另存失败日志。

更多说明见 [使用说明](README_使用说明.md)。

## 验证范围

整合时已完成：

- 全选五项后的主程序与此前四个原生模块叠加结果逐字节一致。
- 完整撤销恢复输入；从全选改为仅保留路径点的结果与旧独立模块一致。
- 32 种界面选项组合的资源结构、菜单筛选和路径点定义合并检查。
- 选择、撤销、改选、失败不提交和记录不匹配拒绝的单元检查。

运行测试：

```sh
python3 -m unittest discover -s tests -v
```

新增 IPA 流程已在合成测试包中检查归档往返、共享内容/二进制条目、普通文件镜像、32 种 UI 选择、原有定义保留、主程序与 UI 同时写入、输出 CRC、原包不变、失败不提交和禁止重复使用已生成 IPA。真实新版 IPA 仍待本地测试。

新增构建已检查 16 种原生模块组合的归一化、ARM64 回调执行、ASLR、元数据与静态引用、全选改选及完整恢复。ARM64 测试截获部分原生服务调用，不等价于在 iOS 运行。开发者可安装 `unicorn` 执行可选模拟测试；设置 `MCPE_TEST_INPUT` 为原始主程序路径可执行构建审计。工具本身仍无需 pip 依赖。

离线验证摘要见 [VALIDATION.json](VALIDATION.json)。游戏内的预设生成、设置持久化、Ore UI 状态同步与路径点行为仍需对应构建实测。

## 反馈

请说明游戏完整版本号、选中模块、失败发生的步骤和错误日志。若脚本成功但游戏内功能异常，请描述新建世界、编辑世界或进入世界后的具体操作。不要在公开 Issue 上传游戏主程序、IPA、个人存档或账户信息。

本仓库不包含游戏主程序或 IPA，与 Mojang / Microsoft 无隶属关系。工具源码采用 [MIT License](LICENSE)。

