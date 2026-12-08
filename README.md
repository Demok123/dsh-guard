# Destructive Guard for DeepSeek Harness

[English](#english) | [中文](#中文)

---

## English

### What is this?

Destructive Guard is a safety plugin for [DeepSeek Harness](https://github.com/nicepkg/dsh) (DSH) that automatically blocks destructive operations before they execute. It registers a synchronous `tools.guard()` that inspects every tool call's arguments and denies any action classified as potentially destructive — including database drops, recursive force-deletes, filesystem destruction, dangerous git operations, disk/partition commands, and shell-based data annihilation across bash, PowerShell, cmd, Python, Node.js, Ruby, PHP, Perl, Go, Rust, Java, C/C++, C#, SQL, and more.

### ⚠️ DISCLAIMER — READ BEFORE USING

**This plugin has NOT been thoroughly tested. Use at your own risk.**

- This is a **best-effort safety measure**, not a guarantee of protection.
- The pattern-matching engine uses regex-based detection which **will have false positives and false negatives**.
- Sophisticated obfuscation (custom encoders, split commands across multiple calls, etc.) may bypass this guard entirely.
- **Do NOT rely on this as your sole defense against data loss.** Always maintain backups, use sandboxed environments, and follow proper operational security practices.
- The authors assume **NO RESPONSIBILITY** for any data loss, system damage, or other consequences arising from the use or misuse of this plugin.
- By installing and using this plugin, you acknowledge that you understand these limitations and accept all risks.

### Installation

1. Clone or download this repository.
2. In DSH Web GUI: **Plugins** > **Add plugin** > select the `dsh-destructive-guard` directory.
   Or via CLI: `dsh plugin add /path/to/dsh-destructive-guard`

### Configuration

Edit the plugin config in your profile's `cordis.patch.yml`:

```yaml
- id: destructive-guard
  name: '@local/dsh-destructive-guard'
  config:
    blockRecursiveDelete: true
    blockDatabaseDestructive: true
    blockFilesystemDestructive: true
    blockGitDestructive: true
    blockDiskCommands: true
    blockShellWipe: true
    blockSqlDestructive: true
    extraBlockPatterns: []
    allowlistPaths: []
```

### Testing

Run the test suite (pure pattern matching, no actual commands executed):

```bash
node test-guard.mjs
```

### License

MIT

---

## 中文

### 这是什么？

Destructive Guard 是一个 [DeepSeek Harness](https://github.com/nicepkg/dsh) (DSH) 的安全插件，在工具执行前自动拦截破坏性操作。它注册一个同步的 `tools.guard()`，检查每次工具调用的参数，拒绝任何被归类为潜在破坏性的操作——包括数据库删除、递归强制删除、文件系统破坏、危险的 git 操作、磁盘/分区命令，以及跨 bash、PowerShell、cmd、Python、Node.js、Ruby、PHP、Perl、Go、Rust、Java、C/C++、C#、SQL 等语言的 shell 数据销毁。

### ⚠️ 免责声明 — 使用前必读

**本插件未经充分测试。使用风险自负。**

- 这是一个**尽力而为的安全措施**，不是保护保证。
- 模式匹配引擎基于正则表达式检测，**必然存在误报和漏报**。
- 复杂的混淆手段（自定义编码、跨多次调用拆分命令等）可能完全绕过此守卫。
- **不要将此作为防止数据丢失的唯一防线。** 请始终维护备份、使用沙箱环境、遵循正确的运维安全实践。
- 作者对因使用或滥用本插件而导致的任何数据丢失、系统损坏或其他后果**不承担任何责任**。
- 安装和使用本插件即表示您理解这些限制并接受所有风险。

### 安装

1. 克隆或下载本仓库。
2. 在 DSH Web GUI 中：**Plugins** > **Add plugin** > 选择 `dsh-destructive-guard` 目录。
   或通过 CLI：`dsh plugin add /path/to/dsh-destructive-guard`

### 配置

在 profile 的 `cordis.patch.yml` 中编辑插件配置：

```yaml
- id: destructive-guard
  name: '@local/dsh-destructive-guard'
  config:
    blockRecursiveDelete: true      # 拦截递归强制删除
    blockDatabaseDestructive: true   # 拦截数据库破坏性命令
    blockFilesystemDestructive: true # 拦截文件系统级破坏
    blockGitDestructive: true        # 拦截危险 git 操作
    blockDiskCommands: true          # 拦截磁盘/分区和系统命令
    blockShellWipe: true             # 拦截 shell 数据销毁
    blockSqlDestructive: true        # 拦截危险 SQL 操作
    extraBlockPatterns: []           # 自定义正则拦截模式
    allowlistPaths: []               # 始终安全的路径白名单
```

### 测试

运行测试套件（纯模式匹配，不执行实际命令）：

```bash
node test-guard.mjs
```

### 许可证

MIT