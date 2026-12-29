# IP Purity Monitor

轻量级 Windows 托盘公网 IP 纯净度检测器（原生 WinForms `NotifyIcon`，无需 Python / pystray，不依赖 Clash API）。

## 功能特点（v2.3）
- **默认仅使用 Ping0**：默认只查询出口 IP 并访问 `https://ping0.cc/ip/<IP>`；可在右键「设置」中按需勾选开启 **IPPure**（`https://my.ippure.com/v1/info`）对比。
- **SSL/TLS 瞬断自动重试与详细报错**：
  - 使用 `SocketsHttpHandler`（连接超时 5s、单次请求超时 8s、总体 35s），遇到代理/TUN 节点偶发 TLS 握手中断或瞬断时，自动延时 300ms 并降级一次 `TLS 1.2 + HTTP/1.1` 重试（**不关闭证书校验**）。
  - 获取公网 IP 主用 `https://api.ipify.org?format=json`，主接口失败时自动回退至 `https://checkip.amazonaws.com/`。
  - 若仍失败，完整展开 `InnerException` 调用链并给出中文排查提示，不再只显示模糊的 `The SSL connection could not be established, see inner exception.`。
- **无背景放大彩色数字托盘图标**：
  - 非中国大陆 IP：去掉圆底背景与边框，直接在透明背景上绘制铺满画布的粗体彩色数字：
    - `< 40`：绿色 `RGB(22, 163, 74)`
    - `40–69`：琥珀黄 `RGB(217, 138, 0)`
    - `≥ 70`：红色 `RGB(220, 38, 38)`
  - 中国大陆 IP（不含港澳台）：显示简化版中国国旗图标。
  - 状态标识：`--` 未检测、`...` 检测中、`!` Ping0 触发人机验证、`ERR` 请求失败、`N/A` 暂无分值。
- **两行地区悬停提示（原始共享人数，不再简写）**（严格控制在 Windows 63 字符限制内）：
  - 默认 Ping0 模式：
    ```text
    所在地区：日本
    Ping0 风控 100 | 共享 10000+
    ```
  - 开启 IPPure 对比模式：
    ```text
    IPPure 系数 95 | 日本
    Ping0 风控 100 | 共享 10000+
    ```
- **人机验证自动跳转浏览器**：
  - 当 Ping0 返回 Cloudflare Turnstile / AliyunCaptcha / 挑战页或内容过短时，**不弹出检测详情窗口**，托盘图标变为琥珀黄 `!`，并自动用默认浏览器打开 `https://ping0.cc/`，完成验证后重新点击托盘图标检测。
  - 本程序**不会**绕过或自动破解任何人机验证。
- **Ping0 解析修复与详情精简**：
  - 自动清除页面混入的 `(说明?)` 提示文本并排除标题中的 `查询` 字样干扰，兼容 `IDC机房 IP` / `代理 IP` / `IP 位置` 等带空格标签。
  - 检测详情中的「Ping0 关键信息（精简）」保留“风控值”后最多 **20** 字符，以及“共享人数”后去除 `★`/`☆` 星号并折叠空白后的最多 **120** 字符。
  - 详情窗口共享人数直接显示原始值（如 `10000+`、`500`、`1500`），不再转换为 `1b` / `1k` / `1w`。
- **低打扰 & 资源安全**：
  - 左键单击托盘图标手动检测；启动不自动检测、不轮询、不保存历史记录。
  - 托盘图标切换时调用 `DestroyIcon` 并释放旧 `Icon`，详情窗口复用并释放 `Font` 对象，避免 GDI 句柄泄漏。
  - 右键菜单支持：立即检测 / 刷新、查看详情、设置、暂停 / 恢复检测、开机启动、退出。

## 构建与发布（已大幅瘦身）
环境要求：Windows 10/11 与 .NET 11 SDK。

项目已启用 `<SatelliteResourceLanguages>zh-Hans</SatelliteResourceLanguages>` 并在 `Release` 下关闭调试符号，提供两种发布方式：

| 方式 | 脚本 / 命令 | 实测体积 | 适用场景 |
| --- | --- | --- | --- |
| **轻量单文件版（推荐）** | `build-x64.bat` | **约 118 KB（0.12 MB）** | 已安装 .NET 11 Desktop Runtime 的电脑 |
| **独立压缩单文件版** | `build-x64-standalone.bat` | **约 50.1 MB**（原约 117 MB） | 未安装运行库、希望双击即用的电脑 |

> 注：未对 WinForms 启用 `PublishTrimmed`（官方不支持，可能导致运行时异常）。安装包缩小主要节省磁盘体积，运行内存仍取决于 .NET CLR 基础开销。

```powershell
# 编译并运行
dotnet build -c Release
dotnet run

# 轻量单文件版（需 .NET 11 Desktop Runtime）
dotnet publish -c Release -r win-x64 --self-contained false /p:PublishSingleFile=true

# 独立压缩单文件版（无需运行库）
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true /p:EnableCompressionInSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true -o "bin\Release\net11.0-windows\win-x64\publish-standalone"
```

## 注意事项
1. 默认不使用 Windows 系统代理。TUN 模式通常保持关闭；仅启用系统代理时可在「设置」中开启。
2. 综合风险等级与颜色阈值仅为启发式参考，不是官方纯净度认证，也不保证特定网站接受率。
3. Ping0 页面结构可能随站方调整而变化，若触发验证请先在浏览器访问 `https://ping0.cc/` 完成验证后重试。
4. 如开启 IPPure，程序会核对其返回出口 IP 与公网 IP 查询结果是否一致，不一致或遇到 Cloudflare 挑战时不会纳入判断。

## 版本变更
- **v2.3**：新增 SSL/TLS 瞬断自动重试（`TLS 1.2 + HTTP/1.1` 降级重试，不关闭证书校验）、公网 IP 备用接口回退与 `InnerException` 完整报错；共享人数改用原始值（取消 `1b`/`1k`/`1w` 简写）；详情摘要“共享人数”截取由 100 字符扩至 120 字符并移除 `★`/`☆` 星号；新增轻量版（0.12 MB）与独立压缩版（50.1 MB）发布脚本并优化 `DetailForm` 字体释放。
- **v2.2**：默认仅使用 Ping0（IPPure 改为设置项且默认关闭）；Ping0 触发人机验证时不弹窗并自动打开浏览器到 `https://ping0.cc/`；修复单源风险评估逻辑；修复 `CS8602` 警告。
- **v2.1**：无背景放大彩色数字托盘图标；两行地区悬停提示；修复 Ping0 `(说明?)` / 标题干扰 / 带空格标签解析；精简详情摘要；修复 `HICON` 句柄泄漏。
- **v2.0**：Windows 原生 `NotifyIcon` 首版（`net11.0-windows`）。

## 参考
架构思路借鉴 `tombcato/clash-ip-checker` 的多数据源适配与失败隔离模式；本项目独立编写，未复制其源码。
