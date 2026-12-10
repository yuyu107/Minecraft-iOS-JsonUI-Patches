# iOS JSON UI 模块工具 1.3.1-test1

以后保留这一份工具目录即可，只有一个入口：`启动工具.bat`（也可以运行 `JsonUI_Patcher.py`）。不包含关闭 Ore UI 的脚本或选项。

## 选择功能

| 编号 | 菜单选项 | 维护目录 | 来源 |
|---|---|---|---|
| 1 | 极限模式 | modules/hardcore | AutoAdapt v0.5 |
| 2 | 在线音频 | modules/audio | Test2 原生注册 |
| 3 | 超平坦预设选择 | modules/worldtypes | 原生选择器 Test2 |
| 4 | 旧版世界选择 | modules/worldtypes | Test3 世界类型界面 |
| 5 | 玩家路径点 | modules/waypoints | 独立模块6 |

超平坦与旧版世界共用一个世界类型后端，但菜单可以分别勾选。选旧版世界时仍会应用共用选择器原生代码，只在资源包中显示所选条目。旧版世界选择仍属于实验功能，不能据此保证生成、边界或重新打开的行为。

整合的是已有修改方案，未宣称修复原方案尚未解决的游戏内问题。路径点、预设生成、在线音频保存等仍需按此前情况实测。新增构建在游戏内禁用极限模式开关，并在 setter 拒绝游戏内写入；保留状态显示。其它设置项的联动禁用仍为待办。

## 使用

1. 电脑安装 Python 3.8 或更新版本，无须 pip 依赖。完整解压工具，保留 `core`、`modules` 和 `profiles`。
2. 将**原始、可分析的** `minecraftpe` 或 IPA 拖到 `启动工具.bat`；也可以双击启动后输入路径。IPA 输入默认生成内置原生补丁与 JSON UI 的新 IPA；不自动签名。
3. 输入所选编号，例如 `1,2,5`，或输入 `all` 全选。不需要自己决定应用顺序。
4. 等待结构检查。成功后只出现一个 `JSONUI_Output` 结果目录，原输入不覆盖。再次运行会使用 `JSONUI_Output_2` 等新目录；也可以用 `--output` 指定新目录（显式指定的已有目录不会覆盖）。
5. IPA 输入时，将结果中的 `Minecraft_JSONUI.ipa` 重新签名后安装，无须导入 mcpack，并停用旧的相关外部测试包。单独主程序输入时，用结果目录里的 `minecraftpe` 替换应用主程序，按原来的方法重新签名。若生成了 `JSON_UI_Selected.mcpack`，导入它，并**停用旧的这些功能测试资源包，仅启用本次整合包**。仅选极限模式时不生成额外界面包，使用原本 JSON UI。

输入 `none` 可在已有整合主程序输出上清除本工具模块；原始 IPA 选择 none 会重新打包未加功能的基底并附构建标记。

## 世界内的玩家路径点

新构建选择第 5 项后，创建/编辑界面保留原有整数写入；游戏内改用专用原生命令请求分支，发送 off/everyone 前再检查一次原生可用性。不写离线副本、不提前假定请求成功，服务器仍保留权限检查。此项只对新精确配置及匹配更新规则的构建启用，旧 26.70.24 后端保持原有行为。

模拟执行已覆盖命令、权限拒绝与无离线写入，游戏内实时更新、回读和重进保存仍待实测。要使用此更新需重新生成主程序或 IPA；从旧主程序输出升级时保留其 UNDO，IPA 则重新提供原始包体。

## 未知构建自动识别

默认启用，正常选择模块即可。已知构建用精确配置；未知构建尝试按完整函数、直接依赖、原生调用/回调表关系定位，再重定位补丁。当前只覆盖结构相同、地址移动的情况；寄存器、字段、栈布局、函数长度等变化会拒绝，不保证任意版本。

识别成功会输出 `AUTO_ADAPT.json`，随后按选中模块应用，依然生成统一 UNDO。拒绝时保留原有旧后端检查；整体失败不会提交结果，会另存识别报告。

```bat
py -3 JsonUI_Patcher.py minecraftpe --select all --probe-only --output Probe_Result
py -3 JsonUI_Patcher.py Original.ipa --select all --output Auto_Result
```

`--probe-only` 不修改程序或回包；`--no-auto-adapt` 停用未知构建识别。当前真实样本仍只有一个构建，第二个实际游戏版本待本地验证。识别规则和拒绝范围详见 README。

## IPA 内置输出与改选

此功能移植自用户提供的 IPAJsonUI 工具源码，不依赖其 EXE。自动读写版本 1 的 brarchive；只合并所选 UI 控件，保留其它定义，合并原有注册表。已有普通副本同步修改，新增文件写入现有同目录归档或作为普通文件。修改过的 JSON 会重新序列化，注释和排版不保留。其它成员保留解压后内容；外层 ZIP 重压并检查 CRC。

输出 `Minecraft_JSONUI.ipa` 和 `IPA_BUILD.json`，需重新签名。当前 IPA 内置流程改选须重新提供原始 IPA；生成过的 IPA 会拒绝再次作为输入，避免资源残留。保留原 IPA 用于恢复。配套 `minecraftpe` 和 `UNDO.json` 只管理主程序，不撤销 IPA 内的 UI。

```bat
py -3 JsonUI_Patcher.py Original.ipa --select all --output IPA_Result
py -3 JsonUI_Patcher.py Original.ipa --select 1,2,5 --ui-mode pack --output External_Result
```

`--ui-mode pack` 使用旧输出方式；`--target-pack vanilla` 指定内置目标包。所有处理都在本地完成，不用上传大 IPA。尚未用真实新版包体完成设备验证。

## 主程序后续改选、移除和恢复

保留结果中的 `UNDO.json`，与本次输出 `minecraftpe` 放在一起。下次把这份输出主程序再次拖入工具，就能重新选择整套功能。工具会先按记录还原最初输入基底，再按新选择应用，不会在已有补丁上反复叠加。

例如从五项全选改为“极限模式 + 在线音频”：将结果中的 `minecraftpe` 拖入入口，输入 `1,2`。生成新结果后，停用旧整合资源包，启用新生成的资源包。

命令行示例：

```bat
py -3 JsonUI_Patcher.py minecraftpe --select 1,2,5 --output Result_A
py -3 JsonUI_Patcher.py Result_A/minecraftpe --select all --output Result_B
py -3 JsonUI_Patcher.py Result_B/minecraftpe --remove waypoints --output Result_C
py -3 JsonUI_Patcher.py Result_B/minecraftpe --restore --output Restored
```

如果文件与记录不在同一目录，显式增加 `--manifest "对应的UNDO.json"`。恢复目标是最初输入基底：输入原本已带其它修改时，恢复后仍带那些修改。哈希不符时会停止。重新签名或被其它工具改写后的主程序可能不再匹配记录，此时请回到保留的原始输入重新生成。

旧版单独脚本的回退记录不等同于本工具的 UNDO。首次整合推荐使用原始主程序。仍保留各原后端的构建与哈希检查，因此未知旧补丁组合可能拒绝，不会强行绕过检查。

## 适配与维护

已有构建的功能调整只修改对应模块配置；增加新构建时另加共享构建身份。不要再维护多套完整工具副本。

- `backend.py`：该模块的原生定位、检查和修改。
- `profiles/<构建ID>.json`：该模块在已知构建上的修改与汇编说明。
- 其它同目录 JSON：旧后端的指令模板、选项 ID 或构建特征。
- `assets/ui/`：该模块的界面资源（如有）。

`core` 是共享的 Mach-O 分析与安全检查。`JsonUI_Patcher.py` 负责菜单、固定应用顺序、临时工作文件、统一撤销、生成资源包；通常适配一个现有模块不必改它。入口先通过 `core/profile_patch.py` 匹配新构建配置；未命中时用独立 Python 子进程运行原后端。

新增支持 UUID `D384CA96-830E-3BC0-B874-99E2FA436FB6` 的本次输入构建（完整 SHA256 见 README）；五个选项均已迁移。此前 26.70.24 后端保留。新增构建会检查所有已知模块的完整叠加状态及归一化后的原始文件哈希；部分补丁和未知修改拒绝。未知构建可尝试结构识别，仍不等于支持所有新版本。所选任一模块失败，本次整体不提交输出，并留下失败日志。未选中的模块不会运行原生后端。

本包不附带游戏主程序、IPA 或存档。补丁后的主程序需要自行重新签名。


