# YuProxy Switcher（Burp Suite 插件 / Jython）

一个用于 **Burp Suite** 的代理切换插件：支持从本地文件加载代理、按策略轮换、按请求数切换、测试连通性，并新增 **Auto Fetch Proxies** 一键在线抓取代理（包含 socks / socks5 的列表，但在 Burp 上游是否可用取决于协议支持，详见说明）。

---

## 功能特性

- **插件名**：YuProxy Switcher（在 Burp 里显示此名称）
- **代理加载**
  - 从本地文件加载（支持多种行格式，见下方“代理格式”）
  - 一键在线抓取（Auto Fetch Proxies）
- **轮换策略**
  - Round-robin（轮询）
  - Random（随机）
  - **Requests-per-proxy**（每 N 个请求切一次代理）
- **代理认证**
  - 支持 `user:pass@host:port`（通过 `Proxy-Authorization: Basic ...`）
- **可控生效范围**
  - 可选择仅对某些 Burp 工具生效（如 Repeater / Intruder）
  - 可选 **Only in scope**（只对 scope 内请求生效）
- **可用性测试**
  - 对选中的代理做 TCP 连通性测试（Test Selected）
- **日志输出**
  - 插件加载、UI 初始化等会输出到 Burp Extender 的输出区域
  - 插件面板内也带日志区域（Clear Log）

---

## 环境要求

- Burp Suite（Community / Professional 均可）
- Jython（Burp Extender > Python environment 需要配置 Jython JAR）
  - 常见：Jython 2.7.x（用于 Burp 的 Jython 扩展）

---

## 安装步骤（Burp）

1. 打开 Burp → **Extender** → **Options**
2. 在 **Python Environment** 里选择 Jython standalone JAR
3. 进入 **Extender** → **Extensions** → **Add**
4. 选择：
   - **Extension type**：Python
   - **Extension file**：选择本插件脚本文件（例如：`yuproxy_autofetch.py`）
5. 加载成功后：
   - Burp 输出窗口会看到类似日志：`[YuProxy Switcher] Loading extension...`
   - Burp 顶部会新增一个 Tab：**YuProxy Switcher**

---

## 使用说明（面板按钮）

### 1）从本地文件加载代理

- 点击 **Browse** 选择代理文件（txt 等）
- 点击 **Load** 读取并解析代理列表
- 选择轮换策略、Requests-per-proxy 等参数
- 打开 **Enabled**（如果面板有启用开关/勾选项）

### 2）一键在线抓取代理（Auto Fetch Proxies）

- 点击 **Auto Fetch Proxies**
- 插件会从内置的多个在线源拉取代理（包含你指定的 proxifly 数据源）
- 抓取到的代理会被加入代理池，供轮换使用

> 说明：在线源里包含 socks/socks5 列表，插件会“照单全收”放入列表中，但 **Burp 作为上游代理是否能直接使用 socks** 取决于 Burp 的代理链路支持与当前实现方式（本插件按 HTTP 代理语义转发，socks 可能不可用）。即使不可用，也会被保留在列表中，符合“先加进去不管有没有用”的要求。

### 3）测试代理连通性（Test Selected）

- 在列表中选中某个代理
- 点击 **Test Selected**
- 会进行 TCP 层的连通性探测（能否连上 host:port）

### 4）移除/重置

- **Remove Selected**：移除选中的代理
- **Reset Rotation**：重置轮换状态（例如轮询下标、计数器等）

---

## 代理格式支持（每行一个）

插件支持解析以下常见格式（可混用）：

- `host:port`
- `user:pass@host:port`
- `http://host:port`
- `https://host:port`（用于显示；实际作为上游代理仍按 HTTP 代理语义）
- `socks5://host:port` / `socks://host:port`（会被包含进列表，但可能无法作为上游生效）

建议文件示例：

```txt
127.0.0.1:8080
user:pass@11.22.33.44:3128
http://8.8.8.8:8080
socks5://1.2.3.4:1080
