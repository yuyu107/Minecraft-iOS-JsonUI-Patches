# Minecraft iOS JSON UI Patches

Minecraft 基岩版 iOS JSON UI 设置功能补丁工具。通过一个入口选择需要的功能，自动组合原生补丁与配套资源包，支持后续改选和撤销，便于按模块维护。

**当前为实验工具。**整合版本为 1.0.0，主要针对此前分析的 26.70.24 iOS ARM64 构建。结构检查通过与离线验证不代表游戏内功能已验证，也不代表支持相同版本号下的所有构建。

## 可选模块

| 编号 | 功能 | 维护位置 |
|---|---|---|
| 1 | 极限模式 | `modules/hardcore/` |
| 2 | 在线音频 | `modules/audio/` |
| 3 | 超平坦预设选择 | `modules/worldtypes/` |
| 4 | 旧版世界选择 | `modules/worldtypes/` |
| 5 | 玩家路径点 | `modules/waypoints/` |

超平坦与旧版世界共用一个原生选择器后端，但可以分别选择菜单条目。各功能保留原有实验状态与限制，整合本身没有扩大版本支持或修复此前待验证的问题。极限模式保留原来的结构识别和拒绝规则。

本项目不包含关闭 Ore UI 的功能，也不会替你切换到 JSON UI。

## 下载与使用

1. 点击仓库的 **Code → Download ZIP**，完整解压。电脑需要 Python 3.8 或更新版本，无须安装 pip 依赖。
2. Windows 下把 `minecraftpe` 或 IPA 拖到 **`启动工具.bat`**；也可以双击后输入路径。
3. 输入编号，例如 `1,2,5`；`all` 为全选。工具按固定顺序处理选中模块。
4. 成功后查看 `JSONUI_Output` 目录。再次运行会另存为 `JSONUI_Output_2` 等目录，原文件不覆盖。

| 输出 | 用途 |
|---|---|
| `minecraftpe` | 用于替换应用主程序，之后自行重新签名 |
| `JSON_UI_Selected.mcpack` | 按选中功能生成的整合资源包；仅选极限模式时不生成 |
| `UNDO.json` | 与本次输出保持在一起，后续改选和恢复需要它 |
| `结果说明.txt` | 本次选择与安装说明 |

导入新生成的资源包时，停用旧的相关测试资源包，再启用本次整合包，避免相同界面互相覆盖。IPA 输入只提取主程序，不重新生成或签名 IPA。

首次使用推荐提供原始、可分析的主程序。未知旧补丁组合或不匹配构建会被原有后端拒绝，工具不会跳过这些检查。

## 命令行

```sh
python3 JsonUI_Patcher.py minecraftpe --select 1,2,5 --output Result_A
python3 JsonUI_Patcher.py Result_A/minecraftpe --select all --output Result_B
python3 JsonUI_Patcher.py Result_B/minecraftpe --remove waypoints --output Result_C
python3 JsonUI_Patcher.py Result_B/minecraftpe --restore --output Restored
```

Windows 可将 `python3` 替换为 `py -3`。输入 `--list` 查看选项。

已有整合输出可以再次拖入入口重新选择功能；工具根据同目录的 `UNDO.json` 还原输入基底后重新生成。记录不在同一目录时，用 `--manifest "对应的UNDO.json"` 指定。重新签名或其它修改可能造成哈希不匹配，届时应回到保留的原始输入生成。

## 模块维护

每次适配一个功能时，更新对应模块目录即可，无须复制整套工具：

- `backend.py`：原生定位、校验和修改逻辑。
- 同目录 JSON：指令模板、选项 ID 或构建特征。
- `assets/ui/`：对应界面资源（如有）。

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

离线验证摘要见 [VALIDATION.json](VALIDATION.json)。游戏内的预设生成、设置持久化、Ore UI 状态同步与路径点行为仍需对应构建实测。

## 反馈

请说明游戏完整版本号、选中模块、失败发生的步骤和错误日志。若脚本成功但游戏内功能异常，请描述新建世界、编辑世界或进入世界后的具体操作。不要在公开 Issue 上传游戏主程序、IPA、个人存档或账户信息。

本仓库不包含游戏主程序或 IPA，与 Mojang / Microsoft 无隶属关系。工具源码采用 [MIT License](LICENSE)。
