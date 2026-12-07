# dsh-binary-tools

**iOS 二进制分析** · DSH 插件 · v1.1.0

在设备上静态检查 Mach-O、Assets.car、`.app`/`.ipa`、Debian 包、plist 与 APK：段表、符号、Objective-C 类、entitlements、ARM64 反汇编与伪代码、交叉引用、Swift 类型与字段、C++ 符号还原、资源表清单、APK v2/v3 签名校验，**无需原生分析引擎**。

## 能力

| 目标 | 检查内容 |
| --- | --- |
| Mach-O（`.dylib` / 可执行文件 / Framework） | 段表、加载命令、符号表、Objective-C 类与 ivar、entitlements、代码签名 blob、ARM64 反汇编、交叉引用、Swift 类型与字段、C++ 符号 demangle |
| `Assets.car` | CoreUI BOMStore 容器、key 表、block 表、四棵树与 BOMPaths 叶子、每个 rendition 的名称与大小 |
| `.app` / `.ipa` | bundle 标识、版本、最低系统、可执行文件、全部 Mach-O、Framework、总大小、内嵌 provisioning profile |
| Debian 包（`.deb`） | ar 归档成员、control 字段、data.tar 内容清单 |
| plist | XML 与二进制 bplist00 |
| APK | 清单（包名、SDK、权限、组件）、DEX 类名、方法签名与 smali、v2/v3 签名摘要与证书校验 |

## 结构

```
dsh-binary-tools/
├── package.json          @local/binary-tools v1.1.0
├── cordis.patch.yml      插件注册
├── index.js              全部工具实现（17KB）
├── verify-plugin.mjs     自检脚本
├── icon.svg
├── locale/               en.json / zh.json
└── docs/DETAIL.md
```

## 安装

```bash
dsh plugin --profile web add /path/to/dsh-binary-tools
```

自检：

```bash
node verify-plugin.mjs
```

## 为什么单独做

iOS 设备上没有 `otool`、`nm`、`ldid`、`xcrun`，Ghidra / IDA / JVM / capstone 也跑不起来。这套工具用纯 JavaScript 直接解析二进制格式，把原本只能在桌面端做的事搬到手机上。
