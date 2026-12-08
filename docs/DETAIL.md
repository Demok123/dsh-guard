# Destructive Guard

Auto-review safety guard for DeepSeek Harness that automatically blocks destructive operations before they execute.

## What it does

Destructive Guard registers a synchronous `tools.guard()` that inspects every tool call's arguments before the tool body runs. If the call matches any known destructive pattern, it is denied with a structured error message explaining why.

### Protected categories

| Category | Examples |
|----------|----------|
| Recursive delete | `rm -rf`, `Remove-Item -Recurse -Force`, `rmdir /s`, `del /s /q` |
| Database destructive | `DROP TABLE`, `TRUNCATE`, `DELETE FROM` without WHERE, `db.dropDatabase()`, `FLUSHALL` |
| Filesystem destruction | `format`, `mkfs`, `dd of=/dev/sd*`, `diskpart`, `fdisk`, `cipher /w` |
| Git destructive | `git push --force`, `git reset --hard`, `git clean -fd`, `git branch -D` |
| Secure wipe | `shred`, `srm`, `wipe`, `wipefs` |
| Language-specific | Python `shutil.rmtree`, Node.js `fs.rm`, Ruby `FileUtils.rm_rf`, Go `os.RemoveAll`, Rust `fs::remove_dir_all`, Java `Files.delete`, C# `File.Delete` |
| Shell destruction | Base64-encoded rm, `eval` with destructive commands, curl-pipe-to-shell |
| System destruction | `chmod 777 /`, `killall -9 init`, `shutdown`, `reg delete`, `bcdedit /delete` |
| Container/VM | `docker rm -f`, `docker system prune`, `kubectl delete all --force`, `virsh destroy` |
| Cloud | `terraform destroy`, `aws s3 rb --force`, `gcloud compute instances delete` |
| Config destruction | Overwriting `/etc/hosts`, sudoers, clearing PATH/HOME env vars |

### How it works

1. **Synchronous guard**: Uses `ctx.tools.guard()` which is evaluated after all `tools/pre-execute` listeners and before the tool body. Once a guard denies, no later listener can re-allow the call.

2. **Multi-language coverage**: Patterns cover bash, PowerShell, cmd.exe, Python, Node.js, Ruby, PHP, Perl, Go, Rust, Java, C/C++, C#, SQL (MySQL, PostgreSQL, SQLite, MongoDB, Redis, Cassandra), and more.

3. **Obfuscation resistance**: Detects base64-encoded commands, `eval` wrappers, and other common evasion techniques.

4. **Configurable**: Each category can be individually enabled/disabled via the plugin config in `cordis.patch.yml`. Custom regex patterns and path allowlists are also supported.

### Configuration

Edit the plugin's config block in your profile's `cordis.patch.yml`:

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
    extraBlockPatterns:
      - "my-custom-dangerous-pattern"
    allowlistPaths:
      - "./safe-dir/*"
```

### Limitations

- The guard uses regex-based pattern matching. Extremely sophisticated obfuscation (e.g., custom encoders, split commands across multiple tool calls) may not be detected.
- It does not replace the built-in sandbox or approval systems; it adds an additional layer of defense.
- File-write rules check paths but cannot prevent all forms of data loss through legitimate write operations.

### Installation

Install this bundle into your DSH profile through the Plugin Manager or CLI:

```sh
dsh plugin add /path/to/dsh-destructive-guard
```

Or install from the Web GUI: **Plugins** > **Add plugin** > select the directory.