# ZV-E10 Symbols

从索尼原厂固件中查找第一代 ZV-E10 未公开功能的线索。以已有社区研究中验证的 ISO AUTO 最小快门和 5 GHz 频带菜单为对照，将菜单节点、视图库引用、界面资源和业务库的证据关联起来。

[2.03 首轮扫描记录](docs/zve10-2.03.md)

## 复现扫描

对当前目录的官方 2.03 Windows 更新包，使用 Python 3.11+、GNU binutils 的 `readelf`、`cabextract` 或支持 CAB 的 CMake。解包使用 fwtool.py 和 `pycryptodomex`，下方的 fwtool 提交沿用上游的离线提取记录。 [fwtool.py](https://github.com/ma1co/fwtool.py) · [ZV-E10-5GHz-WiFi-Unlock 提取记录](https://github.com/dino2048/ZV-E10-5GHz-WiFi-Unlock/blob/main/docs/wbi.zh-CN.md)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install pycryptodomex
git clone https://github.com/ma1co/fwtool.py.git work/fwtool
git -C work/fwtool checkout cdba742b73eed5981480c326aeb30033aabf0223

.venv/bin/python tools/extract_zve10.py Update_ZVE10V203.exe \
  --fwtool work/fwtool --output work/zve10-2.03
.venv/bin/python tools/scan_firmware.py work/zve10-2.03/usr \
  --output out/zve10-2.03.json
```

解包器按 SHA-256 校验已知 2.03 EXE、CAB 和 DAT，从 FDAT 主载荷中的 ext2 分区导出 `/usr` 普通文件，并校验三个原厂库的哈希。来源和分区哈希写入 `work/zve10-2.03/provenance.json`。提取期间工作盘需要约 1.6 GiB 空间。分析在电脑上离线运行，输入文件以只读方式打开。

已有从其他版本或机型导出的文件树时，可直接运行扫描器。它也接受单个二进制文件。重新运行时选择新的输出路径。

```sh
python3 tools/scan_firmware.py /path/to/extracted/usr --output out/comparison.json
```

## 阅读报告

| 字段 | 用途 |
| --- | --- |
| `inventory` | 文件相对路径、大小、ELF 标记和 SHA-256。跨版本先比较同路径文件的哈希。 |
| `features` | 按 [规则表](rules/features.json) 汇总路径命中和 ASCII、UTF-16LE 中可打印 ASCII 片段的命中。每条样本包含匹配字符串起始处的文件偏移。 |
| `menu_evidence` | `CautionConfig.so` 和 `viewUnified*` 的 `cmnViewSettingNodeRoot*` 动态符号及具名重定位。这里的地址是 ELF VMA。 |

在规则表里添加正则可以追踪新的功能名。即使没有关键词规则，也可从菜单根节点清单找候选项。既有菜单里的常用功能（如代理录制）用于核对工具能找到正常可达的菜单。相同模式命中多次通常来自共用菜单表和机型配置。复核时应继续追踪目标机型实际选用的父表、选项处理和后端依赖。两份固件的 ELF VMA 或文件偏移需要各自核对。

## 免责声明

本项目是独立的固件分析研究。Sony 及相关产品名称归各自权利人所有，固件请从 Sony 官方渠道取得。

扫描结果属于静态分析线索，功能是否可用需要进一步验证。刷写或修改相机固件可能造成数据丢失、设备故障，并可能影响保修。本项目按现状提供，使用者应自行评估并承担相关风险。

## 参考资料

- 第一代 ZV-E10 的 ISO AUTO 最小快门和频带菜单结构。 [ZV-E10-Mods 技术记录](https://github.com/dino2048/ZV-E10-Mods/blob/main/docs/technical.zh-CN.md)
- 原厂库指纹和地区菜单表的对照。 [ZV-E10-5GHz-WiFi-Unlock 技术记录](https://github.com/dino2048/ZV-E10-5GHz-WiFi-Unlock/blob/main/docs/technical.zh-CN.md)
- 最小快门和 FTP 的跨机型对照。 [ZV-1 实机研究](https://github.com/Shangjin-Xiao/zv1-minss-ftp-unlock-notes/blob/main/docs/evidence.md)
