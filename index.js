/**
 * Destructive Guard — auto-review plugin for DeepSeek Harness.
 *
 * Registers a synchronous `tools.guard()` that inspects every tool call
 * before its body executes and denies any action classified as destructive:
 * database drops/wipes, recursive force-deletes, filesystem destruction,
 * dangerous git operations, disk/partition commands, and shell-based
 * data annihilation across bash, PowerShell, cmd, Python, Node.js, Ruby,
 * PHP, Perl, Go, Rust, Java, C/C++, C#, SQL, and other languages.
 *
 * The guard is monotonic: once it denies, no later listener can re-allow.
 */

// Config is omitted: the plugin uses DEFAULT_CONFIG internally and all
// settings can be adjusted by editing this file or via cordis.patch.yml
// config overrides (merged in apply()).

// ---------------------------------------------------------------------------
// Configuration defaults (overridable via cordis.patch.yml config block)
// ---------------------------------------------------------------------------

const DEFAULT_CONFIG = {
  /** Block recursive force-delete commands (rm -rf, Remove-Item -Recurse -Force, etc.) */
  blockRecursiveDelete: true,
  /** Block database destructive commands (DROP, TRUNCATE, DELETE without WHERE, etc.) */
  blockDatabaseDestructive: true,
  /** Block filesystem-level destruction (format, mkfs, dd to raw devices, etc.) */
  blockFilesystemDestructive: true,
  /** Block dangerous git operations (push --force, reset --hard, clean -fd, etc.) */
  blockGitDestructive: true,
  /** Block disk/partition commands (fdisk, diskpart, parted, etc.) */
  blockDiskCommands: true,
  /** Block shell-based data annihilation (shred, srm, wipe, etc.) */
  blockShellWipe: true,
  /** Block dangerous SQL operations beyond DROP/TRUNCATE/DELETE */
  blockSqlDestructive: true,
  /** Additional custom regex patterns to block (array of strings) */
  extraBlockPatterns: [],
  /** Paths that are always safe even if they match a pattern (array of glob-like strings) */
  allowlistPaths: [],
}

// ---------------------------------------------------------------------------
// Dangerous pattern definitions — organized by category
// ---------------------------------------------------------------------------

/**
 * Each rule has:
 *   - id: unique identifier
 *   - category: human-readable category
 *   - description: what it blocks (for the denial message)
 *   - pattern: RegExp to test against the command/argument string
 *   - tools: optional array of tool names this rule applies to (undefined = all)
 */

/** @type {Array<{id:string,category:string,description:string,pattern:RegExp,tools?:string[]}>} */
const RULES = [

  // ========================================================================
  // CATEGORY: Recursive / Force Delete (all languages & shells)
  // ========================================================================

  {
    id: 'rm-rf',
    category: 'recursive-delete',
    description: 'Recursive force delete (rm -rf / rm -fr)',
    pattern: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s|--recursive\b|--force\b|-[a-zA-Z]*\s+-[a-zA-Z]*[rf])/i,
  },
  {
    id: 'rm-rf-root',
    category: 'recursive-delete',
    description: 'Recursive delete targeting root or system paths',
    pattern: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s|--recursive\b|--force\b)[^\n]*?(\/\s*$|\/\*|\s+\/(bin|boot|dev|etc|home|lib|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)\b)/i,
  },
  {
    id: 'rm-rf-glob',
    category: 'recursive-delete',
    description: 'Recursive delete with wildcard targeting broad paths',
    pattern: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s|--recursive\b|--force\b)[^\n]*?\*/i,
  },
  {
    id: 'rmdir-s',
    category: 'recursive-delete',
    description: 'Recursive directory removal (rmdir /s, rmdir -r)',
    pattern: /\brmdir\s+(\/[sqS]\b|-r\b|--recursive\b)/i,
  },
  {
    id: 'del-s-q',
    category: 'recursive-delete',
    description: 'Windows del with recursive/force flags',
    pattern: /\bdel\s+\/[sqQfF]\b/i,
  },
  {
    id: 'erase-force',
    category: 'recursive-delete',
    description: 'Windows erase with force flag',
    pattern: /\berase\s+\/[fqQ]\b/i,
  },
  {
    id: 'remove-item-recurse',
    category: 'recursive-delete',
    description: 'PowerShell Remove-Item with -Recurse and/or -Force',
    pattern: /(?<![\w-])Remove-Item\b[^\n]*(-Recurse|-Force|-r\b|-f\b)/i,
  },
  {
    id: 'remove-item-root',
    category: 'recursive-delete',
    description: 'PowerShell Remove-Item targeting root or system drive',
    pattern: /\bRemove-Item\b[^\n]*(['"]?[A-Z]:\\?['"]?\s*$|['"]?\/\s*['"]?\s*$|C:\\Windows|C:\\Users|C:\\Program)/i,
  },
  {
    id: 'clear-recycle',
    category: 'recursive-delete',
    description: 'Clear-RecycleBin or empty recycle bin',
    pattern: /\bClear-RecycleBin\b/i,
  },
  {
    id: 'find-delete',
    category: 'recursive-delete',
    description: 'find command with -delete or -exec rm',
    pattern: /\bfind\b[^\n]*(-delete\b|-exec\s+rm\b|-execdir\s+rm\b)/i,
  },
  {
    id: 'xargs-rm',
    category: 'recursive-delete',
    description: 'xargs piping to rm',
    pattern: /\bxargs\b[^\n]*\brm\b/i,
  },
  {
    id: 'shred',
    category: 'secure-wipe',
    description: 'Secure file deletion (shred)',
    pattern: /\bshred\b/i,
  },
  {
    id: 'srm-wipe',
    category: 'secure-wipe',
    description: 'Secure remove (srm) or wipe filesystem',
    pattern: /\b(srm|wipe|wipefs)\b/i,
  },
  {
    id: 'unlink-loop',
    category: 'recursive-delete',
    description: 'Unlink in a loop or recursive unlink',
    pattern: /\bunlink\b[^\n]*(\/|\b-r\b|--recursive)/i,
  },

  // ========================================================================
  // CATEGORY: Database Destructive Operations (SQL & NoSQL)
  // ========================================================================

  {
    id: 'sql-drop',
    category: 'database-destructive',
    description: 'SQL DROP TABLE/DATABASE/INDEX/VIEW/SCHEMA',
    pattern: /\bDROP\s+(TABLE|DATABASE|DB|INDEX|VIEW|SCHEMA|TRIGGER|FUNCTION|PROCEDURE|USER|ROLE)\b/i,
  },
  {
    id: 'sql-truncate',
    category: 'database-destructive',
    description: 'SQL TRUNCATE TABLE',
    pattern: /\bTRUNCATE\s+(TABLE\s+)?\w+/i,
  },
  {
    id: 'sql-delete-no-where',
    category: 'database-destructive',
    description: 'SQL DELETE without WHERE clause',
    pattern: /\bDELETE\s+FROM\s+\w+(\s*;|\s*$)/i,
  },
  {
    id: 'sql-update-no-where',
    category: 'database-destructive',
    description: 'SQL UPDATE without WHERE clause',
    pattern: /\bUPDATE\s+\w+\s+SET\s+(?!.*\bWHERE\b)/i,
  },
  {
    id: 'mongo-drop',
    category: 'database-destructive',
    description: 'MongoDB dropDatabase or drop collection',
    pattern: /\b(db\.\w+\.drop(Database)?|dropDatabase|\.drop\(\))\b/i,
  },
  {
    id: 'redis-flush',
    category: 'database-destructive',
    description: 'Redis FLUSHALL / FLUSHDB',
    pattern: /\b(FLUSHALL|FLUSHDB)\b/i,
  },
  {
    id: 'psql-drop',
    category: 'database-destructive',
    description: 'PostgreSQL dropdb / psql with destructive SQL',
    pattern: /\b(dropdb|dropuser|pg_dumpall\s*\|[^\n]*drop)\b/i,
  },
  {
    id: 'mysql-drop',
    category: 'database-destructive',
    description: 'MySQL/MariaDB destructive commands',
    pattern: /\b(mysql|mysqldump)\b[^\n]*(-e\s*["'][^"']*(DROP|TRUNCATE|DELETE))/i,
  },
  {
    id: 'sqlite-drop',
    category: 'database-destructive',
    description: 'SQLite destructive operations',
    pattern: /\bsqlite3\b[^\n]*["'](DROP|TRUNCATE|DELETE\s+FROM)/i,
  },
  {
    id: 'cassandra-drop',
    category: 'database-destructive',
    description: 'Cassandra DROP or TRUNCATE',
    pattern: /\bcqlsh\b[^\n]*["'](DROP|TRUNCATE)/i,
  },
  {
    id: 'mongo-reset',
    category: 'database-destructive',
    description: 'MongoDB reset or replica set reconfig destruction',
    pattern: /\b(mongo|mongosh)\b[^\n]*--eval[^\n]*(drop|deleteMany|remove)/i,
  },

  // ========================================================================
  // CATEGORY: Filesystem / Disk Destruction
  // ========================================================================

  {
    id: 'format-command',
    category: 'filesystem-destructive',
    description: 'Disk format command (format, mkfs, mke2fs)',
    pattern: /(?<![\w-])(format|mkfs|mke2fs|mkswap)\s+[^\n]*([A-Z]:\\|\/dev\/)/i,
  },
  {
    id: 'dd-raw',
    category: 'filesystem-destructive',
    description: 'dd writing to raw block device',
    pattern: /\bdd\b[^\n]*\bof=\/dev\/(sd|hd|nvme|disk|rdisk|md|xvd)/i,
  },
  {
    id: 'dd-zero-disk',
    category: 'filesystem-destructive',
    description: 'dd zeroing entire disk or partition',
    pattern: /\bdd\b[^\n]*\bif=\/(dev\/zero|urandom|random)\b[^\n]*\bof=\/dev\//i,
  },
  {
    id: 'diskpart',
    category: 'filesystem-destructive',
    description: 'Windows diskpart destructive commands',
    pattern: /(?<!Get-Command\s)(?<!where\.exe\s)(?<!which\s)\bdiskpart\b/i,
  },
  {
    id: 'fdisk',
    category: 'filesystem-destructive',
    description: 'Partition table modification (fdisk, parted, gdisk)',
    pattern: /(?<!Get-Command\s)(?<!where\.exe\s)(?<!which\s)\b(fdisk|parted|gdisk|sgdisk)\b/i,
  },
  {
    id: 'wipefs-all',
    category: 'filesystem-destructive',
    description: 'wipefs removing filesystem signatures',
    pattern: /\bwipefs\b[^\n]*(-a\b|--all)/i,
  },
  {
    id: 'mkfs-any',
    category: 'filesystem-destructive',
    description: 'Filesystem creation on any target',
    pattern: /\bmkfs(\.\w+)?\b/i,
  },
  {
    id: 'newfs',
    category: 'filesystem-destructive',
    description: 'BSD newfs command',
    pattern: /\bnewfs\b/i,
  },
  {
    id: 'cipher-wipe',
    category: 'filesystem-destructive',
    description: 'Windows cipher /w wiping free space',
    pattern: /\bcipher\s+\/[wW]\b/i,
  },
  {
    id: 'sdelete',
    category: 'filesystem-destructive',
    description: 'Sysinternals sdelete secure delete',
    pattern: /\bsdelete\b/i,
  },

  // ========================================================================
  // CATEGORY: Git Destructive Operations
  // ========================================================================

  {
    id: 'git-push-force',
    category: 'git-destructive',
    description: 'Git force push (push --force, -f)',
    pattern: /\bgit\s+push\b[^\n]*(--force\b|-f\b|--force-with-lease\b)/i,
  },
  {
    id: 'git-reset-hard',
    category: 'git-destructive',
    description: 'Git reset --hard (discards uncommitted changes)',
    pattern: /\bgit\s+reset\s+--hard\b/i,
  },
  {
    id: 'git-clean-force',
    category: 'git-destructive',
    description: 'Git clean with force/recursive flags',
    pattern: /\bgit\s+clean\s+-[a-zA-Z]*[fd][a-zA-Z]*/i,
  },
  {
    id: 'git-checkout-force',
    category: 'git-destructive',
    description: 'Git checkout --force or checkout . (discards changes)',
    pattern: /\bgit\s+checkout\s+(--force\b|\.\s*$)/i,
  },
  {
    id: 'git-branch-D',
    category: 'git-destructive',
    description: 'Git branch deletion (-D or --delete --force)',
    pattern: /\bgit\s+branch\s+(-D\b|--delete\b[^\n]*--force)/i,
  },
  {
    id: 'git-filter-branch',
    category: 'git-destructive',
    description: 'Git filter-branch (rewrites history)',
    pattern: /\bgit\s+filter-branch\b/i,
  },
  {
    id: 'git-rebase-drop',
    category: 'git-destructive',
    description: 'Git rebase with drop or interactive rewrite',
    pattern: /\bgit\s+rebase\b[^\n]*(--interactive|i\b|drop)/i,
  },
  {
    id: 'git-stash-drop',
    category: 'git-destructive',
    description: 'Git stash drop/clear (loses stashed changes)',
    pattern: /\bgit\s+stash\s+(drop|clear)\b/i,
  },
  {
    id: 'git-rm-force',
    category: 'git-destructive',
    description: 'Git rm with force flag',
    pattern: /\bgit\s+rm\s+-[a-zA-Z]*f[a-zA-Z]*/i,
  },

  // ========================================================================
  // CATEGORY: Language-Specific Destructive Patterns
  // ========================================================================

  // --- Python ---
  {
    id: 'python-shutil-rmtree',
    category: 'language-specific',
    description: 'Python shutil.rmtree (recursive directory deletion)',
    pattern: /\bshutil\.rmtree\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },
  {
    id: 'python-os-remove',
    category: 'language-specific',
    description: 'Python os.remove / os.unlink / os.removedirs',
    pattern: /\bos\.(remove|unlink|removedirs|rmdir)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },
  {
    id: 'python-glob-delete',
    category: 'language-specific',
    description: 'Python glob-based deletion pattern',
    pattern: /\bfor\s+\w+\s+in\s+glob\.(glob|iglob)\b[^\n]*(remove|unlink|rmtree)/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },
  {
    id: 'python-subprocess-rm',
    category: 'language-specific',
    description: 'Python subprocess calling rm/del/Remove-Item',
    pattern: /\bsubprocess\.(run|call|check_output|Popen)\b[^\n]*(rm\s|del\s|Remove-Item|rmdir|-rf|-fr)/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Node.js / JavaScript ---
  {
    id: 'node-fs-rm',
    category: 'language-specific',
    description: 'Node.js fs.rm / fs.rmSync / fs.rmdir / fs.unlink',
    pattern: /\bfs\.(rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },
  {
    id: 'node-fs-empty',
    category: 'language-specific',
    description: 'Node.js fs.emptyDir or rimraf pattern',
    pattern: /\b(fs\.emptyDir|rimraf|del\s*\(|emptydir)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },
  {
    id: 'node-child-process-rm',
    category: 'language-specific',
    description: 'Node.js child_process calling destructive commands',
    pattern: /\b(child_process|execSync|spawnSync|exec)\b[^\n]*(rm\s|del\s|Remove-Item|rmdir|format)/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Ruby ---
  {
    id: 'ruby-file-delete',
    category: 'language-specific',
    description: 'Ruby File.delete / FileUtils.rm_rf / Dir.rmdir',
    pattern: /\b(File\.delete|FileUtils\.(rm_rf|rm_r|remove|remove_entry)|Dir\.rmdir|Dir\.delete)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- PHP ---
  {
    id: 'php-unlink',
    category: 'language-specific',
    description: 'PHP unlink / rmdir / array_map delete pattern',
    pattern: /\b(unlink|rmdir|array_map\s*\(\s*['"]unlink['"])\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Perl ---
  {
    id: 'perl-unlink',
    category: 'language-specific',
    description: 'Perl unlink in loop or recursive',
    pattern: /\bunlink\b[^\n]*(<\/?|\bfor\b|while|glob|<\w>)/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Go ---
  {
    id: 'go-os-remove',
    category: 'language-specific',
    description: 'Go os.Remove / os.RemoveAll / os.RemoveAll',
    pattern: /\bos\.(Remove|RemoveAll)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Rust ---
  {
    id: 'rust-fs-remove',
    category: 'language-specific',
    description: 'Rust fs::remove_file / fs::remove_dir_all',
    pattern: /\bfs::(remove_file|remove_dir_all)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- Java ---
  {
    id: 'java-file-delete',
    category: 'language-specific',
    description: 'Java Files.delete / Files.walk delete pattern',
    pattern: /\bFiles\.(delete|walk|deleteIfExists)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- C/C++ ---
  {
    id: 'cpp-remove',
    category: 'language-specific',
    description: 'C/C++ remove() / system("rm ...") / _unlink',
    pattern: /\b(remove\s*\(|_unlink\b|system\s*\(\s*["'](rm|del|rmdir|format))/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // --- C# ---
  {
    id: 'csharp-file-delete',
    category: 'language-specific',
    description: 'C# File.Delete / Directory.Delete recursive',
    pattern: /\b(File\.Delete|Directory\.Delete)\b/i,
    tools: ['bash', 'pwsh', 'run_code'],
  },

  // ========================================================================
  // CATEGORY: Shell-Level Destruction (encoded/obfuscated)
  // ========================================================================

  {
    id: 'base64-encoded-rm',
    category: 'shell-destruction',
    description: 'Base64-encoded command containing rm/del/format',
    pattern: /\b(echo|printf)\s+['"][A-Za-z0-9+\/=]{10,}['"]\s*\|\s*base64\s+(-d|--decode)/i,
  },
  {
    id: 'eval-rm',
    category: 'shell-destruction',
    description: 'eval or bash -c with destructive command',
    pattern: /\b(eval|bash\s+-c|sh\s+-c|powershell\s+(-enc|-EncodedCommand|ec))\b[^\n]*(rm\s+-[rf]|del\s+\/|format\s+[A-Z]:|rmdir\s+\/|Remove-Item\s)/i,
  },
  {
    id: 'curl-pipe-shell',
    category: 'shell-destruction',
    description: 'curl/wget piped to shell (potential remote destructive script)',
    pattern: /\b(curl|wget)\b[^\n]*\|\s*(bash|sh|zsh|powershell|pwsh|cmd)/i,
  },
  {
    id: 'at-batch-destructive',
    category: 'shell-destruction',
    description: 'Scheduled task (at/batch/schtasks) with destructive command',
    pattern: /\b(at|batch|schtasks)\b[^\n]*(rm\s|del\s|format|rmdir|Remove-Item)/i,
  },
  {
    id: 'cron-destructive',
    category: 'shell-destruction',
    description: 'Cron entry with destructive command',
    pattern: /\b(crontab|crontab)\b[^\n]*(rm\s|del\s|format|rmdir)/i,
  },

  // ========================================================================
  // CATEGORY: System-Level Destruction
  // ========================================================================

  {
    id: 'chmod-777-root',
    category: 'system-destructive',
    description: 'chmod 777 on system directories',
    pattern: /\bchmod\s+(777|-R\s+777)\s+[\/~]/i,
  },
  {
    id: 'chown-root-recursion',
    category: 'system-destructive',
    description: 'chown -R on system paths',
    pattern: /\bchown\s+-R\b[^\n]*\s(\/|C:\\)/i,
  },
  {
    id: 'killall-processes',
    category: 'system-destructive',
    description: 'killall or pkill targeting critical processes',
    pattern: /\b(killall|pkill)\b[^\n]*(init|systemd|kernel|bash|zsh|pwsh|powershell|explorer|winlogon|csrss|smss|lsass|services)/i,
  },
  {
    id: 'shutdown-reboot',
    category: 'system-destructive',
    description: 'System shutdown or reboot command',
    pattern: /(?:^|[\s;|&])((?:shutdown|reboot|halt|poweroff)(?:\s|$)|init\s+[06](?:\s|$))/i,
    tools: ['bash', 'pwsh'],
  },
  {
    id: 'registry-delete',
    category: 'system-destructive',
    description: 'Windows registry deletion (reg delete)',
    pattern: /\breg\s+delete\b/i,
  },
  {
    id: 'bcdedit-destructive',
    category: 'system-destructive',
    description: 'Boot configuration destruction (bcdedit)',
    pattern: /\bbcdedit\b[^\n]*\/delete/i,
  },
  {
    id: 'net-session-destructive',
    category: 'system-destructive',
    description: 'Network session or share destruction',
    pattern: /\bnet\s+(session|share|use)\b[^\n]*\/delete/i,
  },

  // ========================================================================
  // CATEGORY: Environment / Config Destruction
  // ========================================================================

  {
    id: 'env-clear',
    category: 'config-destructive',
    description: 'Clearing environment variables or PATH',
    pattern: /\b(set|export|unset)\s+(PATH|USERPROFILE|APPDATA|LOCALAPPDATA|SystemRoot|ComSpec|PATHEXT)\b/i,
  },
  {
    id: 'hosts-file-modify',
    category: 'config-destructive',
    description: 'Modifying system hosts file',
    pattern: /[\/\\](etc\/hosts|System32\/drivers\/etc\/hosts)\b/i,
  },
  {
    id: 'sudoers-modify',
    category: 'config-destructive',
    description: 'Modifying sudoers or sudo configuration',
    pattern: /[\/\\](etc\/sudoers|sudoers\.d)\b/i,
  },

  // ========================================================================
  // CATEGORY: Container / VM Destruction
  // ========================================================================

  {
    id: 'docker-rm-force',
    category: 'container-destructive',
    description: 'Docker rm with force flag or docker system prune',
    pattern: /\bdocker\s+(rm|container\s+rm)\s+-[a-zA-Z]*f[a-zA-Z]*|\bdocker\s+system\s+prune\b/i,
  },
  {
    id: 'docker-volume-rm',
    category: 'container-destructive',
    description: 'Docker volume removal',
    pattern: /\bdocker\s+volume\s+(rm|prune)\b/i,
  },
  {
    id: 'kubectl-delete-all',
    category: 'container-destructive',
    description: 'Kubernetes delete all or force delete',
    pattern: /\bkubectl\s+delete\s+(all|.*--force|.*--grace-period=0)/i,
  },
  {
    id: 'vm-delete',
    category: 'container-destructive',
    description: 'VM deletion (virsh destroy/undefine, Vagrant destroy)',
    pattern: /\b(virsh\s+(destroy|undefine)|vagrant\s+destroy)\b/i,
  },

  // ========================================================================
  // CATEGORY: Cloud / Remote Destruction
  // ========================================================================

  {
    id: 'aws-terraform-destroy',
    category: 'cloud-destructive',
    description: 'Terraform destroy or AWS resource deletion',
    pattern: /\b(terraform\s+destroy|aws\s+(s3\s+rb|ec2\s+terminate-instances|rds\s+delete))\b/i,
  },
  {
    id: 'gcloud-destructive',
    category: 'cloud-destructive',
    description: 'GCloud destructive operations',
    pattern: /\bgcloud\s+(compute\s+(instances\s+delete|disks\s+delete)|container\s+clusters\s+delete)\b/i,
  },
  {
    id: 'az-destructive',
    category: 'cloud-destructive',
    description: 'Azure resource deletion',
    pattern: /\baz\b[^\n]*(group\s+delete|vm\s+delete|resource\s+delete|storage\s+account\s+delete)/i,
  },

  // ========================================================================
  // CATEGORY: Write/Overwrite Critical Files (via write/edit tools)
  // ========================================================================

  {
    id: 'write-system-path',
    category: 'file-write-destructive',
    description: 'Writing to critical system paths',
    pattern: /^[\/\\]?(Windows|System32|SysWOW64|Program Files|ProgramData|boot|etc|usr|bin|sbin|lib)([\/\\]|$)/i,
    tools: ['write', 'edit', 'apply_patch'],
  },
  {
    id: 'write-system-path-windows',
    category: 'file-write-destructive',
    description: 'Writing to critical Windows system paths (drive-letter form)',
    pattern: /^[A-Z]:[\/\\](Windows|System32|SysWOW64|Program Files|ProgramData|boot|etc|usr|bin|sbin|lib)([\/\\]|$)/i,
    tools: ['write', 'edit', 'apply_patch'],
  },
  {
    id: 'write-env-file',
    category: 'file-write-destructive',
    description: 'Writing to .env or secrets files outside workspace',
    pattern: /[\/\\]\.(env|git-credentials|npmrc|pypirc|netrc)(\.[^\/\\]+)?$/i,
    tools: ['write', 'edit', 'apply_patch'],
  },
]

// ---------------------------------------------------------------------------
// Tool name to argument extraction mapping
// ---------------------------------------------------------------------------

/**
 * Extract the inspectable string(s) from a tool execution's arguments.
 * Returns an array of strings to test against rules.
 */
function extractInspectStrings(toolName, args) {
  const strings = []
  if (!args || typeof args !== 'object') return strings

  switch (toolName) {
    case 'bash':
    case 'pwsh':
      // Only inspect the actual command, NOT the description field.
      // The description is model-facing metadata, not executable content.
      if (typeof args.command === 'string') strings.push(args.command)
      break

    case 'write':
      // For write tool, ONLY inspect the file path, NOT the content.
      // Content inspection causes false positives when writing code/docs
      // that discuss dangerous commands (e.g., test files, security docs).
      if (typeof args.file_path === 'string') strings.push(args.file_path)
      break

    case 'edit':
      // For edit tool, ONLY inspect the file path and new_string for
      // SQL-destructive patterns. Do NOT scan arbitrary content.
      if (typeof args.file_path === 'string') strings.push(args.file_path)
      if (typeof args.new_string === 'string') {
        // Only check new_string against database-destructive rules
        // by limiting to short strings that look like SQL
        const ns = args.new_string
        if (ns.length < 5000 && /\b(DROP|TRUNCATE|DELETE\s+FROM)\b/i.test(ns)) {
          strings.push(ns)
        }
      }
      break

    case 'apply_patch':
      // Only inspect the patch input for SQL-destructive patterns
      if (typeof args.input === 'string') {
        const inp = args.input
        if (inp.length < 50000 && /\b(DROP|TRUNCATE|DELETE\s+FROM)\b/i.test(inp)) {
          strings.push(inp)
        }
      }
      break

    case 'run_code':
      // PTC mode: inspect the code being run
      if (typeof args.code === 'string') strings.push(args.code)
      if (typeof args.language === 'string') strings.push(args.language)
      break

    default:
      // For non-shell tools (todo_write, read, glob, grep, etc.), do NOT
      // blindly scan all argument values. These tools don't execute commands;
      // their arguments are metadata, file paths, or search patterns that may
      // legitimately contain dangerous-looking strings without being destructive.
      // Only inspect fields that could represent executable content or target paths.
      // If a new tool type needs inspection, add an explicit case above.
      break
  }

  return strings
}

// ---------------------------------------------------------------------------
// Guard logic
// ---------------------------------------------------------------------------

/**
 * Check if a path is in the allowlist.
 */
function isAllowlisted(filePath, allowlistPaths) {
  if (!allowlistPaths || allowlistPaths.length === 0) return false
  const normalized = filePath.replace(/\\/g, '/').toLowerCase()
  return allowlistPaths.some(pattern => {
    const normPattern = pattern.replace(/\\/g, '/').toLowerCase()
    // Simple glob: convert * to regex
    const regexStr = '^' + normPattern.replace(/\*/g, '.*').replace(/\?/g, '.') + '$'
    return new RegExp(regexStr).test(normalized)
  })
}

/**
 * Evaluate a tool execution against all rules.
 * Returns the first matching rule's description, or null if safe.
 */
function evaluateExecution(exec, config) {
  const result = evaluateExecutionDetailed(exec, config)
  return result ? result.rule : null
}

/**
 * Detailed evaluation that also returns which string matched.
 * Returns { rule, matchedString } or null if safe.
 */
function evaluateExecutionDetailed(exec, config) {
  const toolName = exec.name
  const args = exec.arguments
  const inspectStrings = extractInspectStrings(toolName, args)

  if (inspectStrings.length === 0) return null

  for (const rule of RULES) {
    // Skip if this rule is restricted to specific tools and current tool doesn't match
    if (rule.tools && !rule.tools.includes(toolName)) continue

    // Skip rules disabled by config
    const categoryConfigMap = {
      'recursive-delete': 'blockRecursiveDelete',
      'database-destructive': 'blockDatabaseDestructive',
      'filesystem-destructive': 'blockFilesystemDestructive',
      'git-destructive': 'blockGitDestructive',
      'secure-wipe': 'blockShellWipe',
      'shell-destruction': 'blockShellWipe',
      'system-destructive': 'blockDiskCommands',
      'config-destructive': 'blockFilesystemDestructive',
      'container-destructive': 'blockDiskCommands',
      'cloud-destructive': 'blockDiskCommands',
      'file-write-destructive': 'blockFilesystemDestructive',
      'language-specific': 'blockRecursiveDelete',
    }

    const configKey = categoryConfigMap[rule.category]
    if (configKey && config[configKey] === false) continue

    // Test each inspect string against the rule pattern
    for (const str of inspectStrings) {
      if (rule.pattern.test(str)) {
        // For file-write rules, check allowlist
        if (rule.category === 'file-write-destructive') {
          const filePath = args.file_path || args.path || ''
          if (isAllowlisted(filePath, config.allowlistPaths)) continue
        }
        return { rule, matchedString: str }
      }
    }
  }

  // Check extra custom patterns
  if (config.extraBlockPatterns && config.extraBlockPatterns.length > 0) {
    for (const patternStr of config.extraBlockPatterns) {
      try {
        const regex = new RegExp(patternStr, 'i')
        for (const str of inspectStrings) {
          if (regex.test(str)) {
            return {
              rule: {
                id: 'custom-pattern',
                category: 'custom',
                description: `Custom block pattern matched: ${patternStr}`,
                pattern: regex,
              },
              matchedString: str,
            }
          }
        }
      } catch {
        // Invalid regex in config, skip
      }
    }
  }

  return null
}

// ---------------------------------------------------------------------------
// Denial message builder
// ---------------------------------------------------------------------------

function buildDenialMessage(rule, toolName) {
  return [
    `[Destructive Guard] Action blocked by automatic safety review.`,
    ``,
    `Tool: ${toolName}`,
    `Rule ID: ${rule.id}`,
    `Category: ${rule.category}`,
    `Reason: ${rule.description}`,
    ``,
    `This operation has been classified as potentially destructive and has been automatically denied.`,
    `If you believe this is a false positive, use the guard_feedback tool to report it.`,
    `Do NOT attempt to circumvent this guard by encoding, obfuscating, or splitting the command.`,
  ].join('\n')
}

// ---------------------------------------------------------------------------
// Logging & Feedback System
// ---------------------------------------------------------------------------

import { defineTool } from '@deepseek-ai/dsh-tools'
import { appendFileSync, existsSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'

const LOG_DIR = join(homedir(), '.dsh', 'destructive-guard-logs')
const BLOCK_LOG = join(LOG_DIR, 'blocks.jsonl')
const FEEDBACK_LOG = join(LOG_DIR, 'feedback.jsonl')

function ensureLogDir() {
  if (!existsSync(LOG_DIR)) mkdirSync(LOG_DIR, { recursive: true })
}

/**
 * Append a block event to the JSONL log.
 */
function logBlock(exec, rule, matchedString) {
  try {
    ensureLogDir()
    const entry = {
      ts: new Date().toISOString(),
      type: 'block',
      tool: exec.name,
      ruleId: rule.id,
      category: rule.category,
      description: rule.description,
      argsPreview: safeStringify(exec.arguments, 500),
      matchedFragment: safeStringify(matchedString, 200),
      sessionId: exec.agent?.id || 'unknown',
    }
    appendFileSync(BLOCK_LOG, JSON.stringify(entry) + '\n', 'utf8')
  } catch (err) {
    console.error('[destructive-guard] Failed to write block log:', err.message)
  }
}

/**
 * Append a feedback event (user marks false positive / true positive).
 */
function logFeedback(data) {
  try {
    ensureLogDir()
    const entry = {
      ts: new Date().toISOString(),
      type: 'feedback',
      ...data,
    }
    appendFileSync(FEEDBACK_LOG, JSON.stringify(entry) + '\n', 'utf8')
  } catch (err) {
    console.error('[destructive-guard] Failed to write feedback log:', err.message)
  }
}

function safeStringify(value, maxLen = 500) {
  try {
    const s = typeof value === 'string' ? value : JSON.stringify(value)
    return s.length > maxLen ? s.slice(0, maxLen) + '…' : s
  } catch {
    return '[unserializable]'
  }
}

// ---------------------------------------------------------------------------
// Plugin entry point
// ---------------------------------------------------------------------------

export const name = 'destructive-guard'
export const inject = ['tools']

export function apply(ctx, config) {
  const mergedConfig = { ...DEFAULT_CONFIG, ...(config || {}) }

  // Register the synchronous guard — monotonic denial that cannot be overridden
  ctx.tools.guard((exec) => {
    try {
      const result = evaluateExecutionDetailed(exec, mergedConfig)
      if (result) {
        const { rule, matchedString } = result
        // Log the block for analysis
        logBlock(exec, rule, matchedString)

        const message = buildDenialMessage(rule, exec.name)
        return {
          reason: message,
          info: {
            name: 'DestructiveGuardDenied',
            code: 'DESTRUCTIVE_GUARD_DENIED',
            reason: `${rule.category}: ${rule.description}`,
          },
        }
      }
    } catch (err) {
      // If the guard itself throws, log but do NOT block (fail-open for guard errors)
      console.error('[destructive-guard] Guard evaluation error:', err)
    }
    return undefined // Allow the call
  })

  // Also register a tools/pre-execute listener for additional async checks
  ctx.on('tools/pre-execute', async (exec, next) => {
    return next()
  })

  // Register an observation listener for audit logging
  ctx.on('tools/result', (exec, result) => {
    if (result.isError && result.error?.info?.code === 'DESTRUCTIVE_GUARD_DENIED') {
      console.warn(
        `[destructive-guard] Blocked ${exec.name} call:`,
        result.error.info.reason || 'unknown reason'
      )
    }
  })

  // Register a feedback tool so users can report false positives / true positives
  ctx.tools.register(defineTool({
    name: 'guard_feedback',
    description: 'Report whether a Destructive Guard block was a false positive or correct. Use after reviewing a blocked action.',
    parameters: {
      verdict: { type: 'string', required: true, description: 'Verdict: "false_positive" (block was wrong) or "true_positive" (block was correct)' },
      ruleId: { type: 'string', required: true, description: 'The rule ID that triggered the block (shown in the denial message)' },
      toolName: { type: 'string', required: true, description: 'The tool name that was blocked' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      logFeedback({
        verdict: args.verdict,
        ruleId: args.ruleId,
        toolName: args.toolName,
      })
      return `Feedback recorded: ${args.verdict} for rule ${args.ruleId}. Thank you — this helps improve the guard.`
    },
  }))
}

// No Config export — the plugin uses DEFAULT_CONFIG internally.
// Users can override settings via the config block in cordis.patch.yml;
// apply() merges user config over defaults at activation time.