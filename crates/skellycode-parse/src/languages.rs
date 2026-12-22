use skellycode_core::normalize_path_separators;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassifyMode {
    Code,
    Os,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Bash,
    C,
    Cpp,
    CSharp,
    Go,
    Java,
    Ruby,
    Php,
    Kotlin,
    Swift,
    Scala,
    Sql,
}

impl CodeLang {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Bash => "bash",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::CSharp => "csharp",
            Self::Go => "go",
            Self::Java => "java",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
            Self::Scala => "scala",
            Self::Sql => "sql",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLang {
    CargoToml,
    PackageJson,
    Toml,
    Json,
    Yaml,
    Markdown,
    Dockerfile,
    Shader,
    Bazel,
    CMake,
    Maven,
    Gradle,
    Terraform,
    Proto,
    Thrift,
    GraphQl,
    SystemdUnit,
    DesktopEntry,
    DbusService,
    KeyFile,
    DconfLocks,
    DconfProfile,
    ShellVars,
    Css,
    SysXml,
    UdevRules,
    SymlinkRef,
    OsSnapshot,
}

impl ConfigLang {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CargoToml => "cargo_toml",
            Self::PackageJson => "package_json",
            Self::Toml => "toml",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Markdown => "markdown",
            Self::Dockerfile => "dockerfile",
            Self::Shader => "shader",
            Self::Bazel => "bazel",
            Self::CMake => "cmake",
            Self::Maven => "maven",
            Self::Gradle => "gradle",
            Self::Terraform => "terraform",
            Self::Proto => "proto",
            Self::Thrift => "thrift",
            Self::GraphQl => "graphql",
            Self::SystemdUnit => "systemd_unit",
            Self::DesktopEntry => "desktop_entry",
            Self::DbusService => "dbus_service",
            Self::KeyFile => "keyfile",
            Self::DconfLocks => "dconf_locks",
            Self::DconfProfile => "dconf_profile",
            Self::ShellVars => "shell_vars",
            Self::Css => "css",
            Self::SysXml => "sys_xml",
            Self::UdevRules => "udev_rules",
            Self::SymlinkRef => "symlink_ref",
            Self::OsSnapshot => "os_snapshot",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCategory {
    Code(CodeLang),
    Config(ConfigLang),
}

impl FileCategory {
    pub fn language_name(&self) -> &'static str {
        match self {
            Self::Code(c) => c.as_str(),
            Self::Config(c) => c.as_str(),
        }
    }
}

pub fn classify_file(path: &Path) -> Option<FileCategory> {
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let fl = fname.to_ascii_lowercase();
    if fname == "Cargo.toml" {
        return Some(FileCategory::Config(ConfigLang::CargoToml));
    }
    if fname == "package.json" {
        return Some(FileCategory::Config(ConfigLang::PackageJson));
    }
    if fl == "dockerfile" || fl.starts_with("dockerfile.") {
        return Some(FileCategory::Config(ConfigLang::Dockerfile));
    }
    if matches!(
        fname,
        "BUILD" | "BUILD.bazel" | "WORKSPACE" | "WORKSPACE.bazel" | "MODULE.bazel"
    ) {
        return Some(FileCategory::Config(ConfigLang::Bazel));
    }
    if fname == "CMakeLists.txt" {
        return Some(FileCategory::Config(ConfigLang::CMake));
    }
    if fname == "pom.xml" {
        return Some(FileCategory::Config(ConfigLang::Maven));
    }
    if matches!(
        fl.as_str(),
        "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts"
    ) {
        return Some(FileCategory::Config(ConfigLang::Gradle));
    }
    if matches!(
        fl.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "composer.lock"
            | "pipfile.lock"
            | "flake.lock"
            | "uv.lock"
            | "packages.lock.json"
    ) || [".min.js", ".min.mjs", ".bundle.js"]
        .iter()
        .any(|s| fl.ends_with(s))
    {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    Some(match ext.as_str() {
        "rs" => FileCategory::Code(CodeLang::Rust),
        "py" | "pyi" => FileCategory::Code(CodeLang::Python),
        "js" | "mjs" | "cjs" | "jsx" => FileCategory::Code(CodeLang::JavaScript),
        "ts" | "mts" | "cts" => FileCategory::Code(CodeLang::TypeScript),
        "tsx" => FileCategory::Code(CodeLang::Tsx),
        "sh" | "bash" | "zsh" => FileCategory::Code(CodeLang::Bash),
        "c" | "h" => FileCategory::Code(CodeLang::C),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "inl" => FileCategory::Code(CodeLang::Cpp),
        "cs" => FileCategory::Code(CodeLang::CSharp),
        "go" => FileCategory::Code(CodeLang::Go),
        "java" => FileCategory::Code(CodeLang::Java),
        "rb" => FileCategory::Code(CodeLang::Ruby),
        "php" => FileCategory::Code(CodeLang::Php),
        "kt" | "kts" => FileCategory::Code(CodeLang::Kotlin),
        "swift" => FileCategory::Code(CodeLang::Swift),
        "scala" | "sc" => FileCategory::Code(CodeLang::Scala),
        "sql" => FileCategory::Code(CodeLang::Sql),
        "bzl" => FileCategory::Config(ConfigLang::Bazel),
        "cmake" => FileCategory::Config(ConfigLang::CMake),
        "tf" => FileCategory::Config(ConfigLang::Terraform),
        "proto" => FileCategory::Config(ConfigLang::Proto),
        "thrift" => FileCategory::Config(ConfigLang::Thrift),
        "graphql" | "gql" => FileCategory::Config(ConfigLang::GraphQl),
        "hlsl" | "glsl" | "wgsl" | "vert" | "frag" | "comp" | "fx" => {
            FileCategory::Config(ConfigLang::Shader)
        }
        "toml" => FileCategory::Config(ConfigLang::Toml),
        "json" => FileCategory::Config(ConfigLang::Json),
        "yml" | "yaml" => FileCategory::Config(ConfigLang::Yaml),
        "md" | "markdown" => FileCategory::Config(ConfigLang::Markdown),
        _ => return None,
    })
}

/// Classifies `path` under either standard `Code` mode or Linux `Os` profile mode.
pub fn classify_path(path: &Path, mode: ClassifyMode) -> Option<FileCategory> {
    let raw_path = path.to_string_lossy();
    let norm = normalize_path_separators(&raw_path);
    let norm_trimmed = norm.trim_start_matches('/');
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let fl = fname.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    // Universal path rule before `.service` extension: D-Bus activation files are NOT systemd units.
    if ext == "service"
        && (norm_trimmed.contains("dbus-1/services/")
            || norm_trimmed.contains("dbus-1/system-services/"))
    {
        return Some(FileCategory::Config(ConfigLang::DbusService));
    }

    // Universal systemd & desktop rules
    if matches!(
        ext.as_str(),
        "service"
            | "socket"
            | "timer"
            | "target"
            | "mount"
            | "automount"
            | "path"
            | "slice"
            | "scope"
            | "swap"
    ) {
        return Some(FileCategory::Config(ConfigLang::SystemdUnit));
    }
    if ext == "conf" && norm_trimmed.contains("systemd/") && norm_trimmed.contains(".d/") {
        return Some(FileCategory::Config(ConfigLang::SystemdUnit));
    }
    if ext == "desktop" {
        return Some(FileCategory::Config(ConfigLang::DesktopEntry));
    }

    if mode == ClassifyMode::Os {
        if let Some(after_db) = norm_trimmed
            .strip_prefix("etc/dconf/db/")
            .or_else(|| norm_trimmed.split_once("/etc/dconf/db/").map(|(_, r)| r))
        {
            if let Some((_, rest)) = after_db.split_once(".d/") {
                if let Some(lock_file) = rest.strip_prefix("locks/") {
                    if !lock_file.is_empty() && !lock_file.contains('/') {
                        return Some(FileCategory::Config(ConfigLang::DconfLocks));
                    }
                } else if !rest.is_empty() && !rest.contains('/') {
                    return Some(FileCategory::Config(ConfigLang::KeyFile));
                }
            }
            return None;
        }
        if (norm_trimmed.starts_with("etc/dconf/profile/")
            || norm_trimmed.contains("/etc/dconf/profile/"))
            && !fname.is_empty()
        {
            return Some(FileCategory::Config(ConfigLang::DconfProfile));
        }
        if fl == "mimeapps.list"
            || fl.ends_with("-mimeapps.list")
            || fl.ends_with(".gschema.override")
        {
            return Some(FileCategory::Config(ConfigLang::KeyFile));
        }
        if norm_trimmed.starts_with("etc/sysconfig/")
            || norm_trimmed.contains("/etc/sysconfig/")
            || norm_trimmed.starts_with("etc/default/")
            || norm_trimmed.contains("/etc/default/")
            || norm_trimmed == "etc/environment"
            || norm_trimmed.ends_with("/etc/environment")
            || (ext == "conf" && norm_trimmed.contains("environment.d/"))
        {
            return Some(FileCategory::Config(ConfigLang::ShellVars));
        }
        if ext == "rules" && norm_trimmed.contains("polkit-1/rules.d/") {
            return Some(FileCategory::Code(CodeLang::JavaScript));
        }
        if ext == "rules" && norm_trimmed.contains("udev/rules.d/") {
            return Some(FileCategory::Config(ConfigLang::UdevRules));
        }
        if fl.ends_with(".gschema.xml")
            || (ext == "conf" && norm_trimmed.contains("dbus-1/system.d/"))
            || (ext == "xml" && norm_trimmed.contains("dbus-1/interfaces/"))
            || (ext == "policy" && norm_trimmed.contains("polkit-1/actions/"))
        {
            return Some(FileCategory::Config(ConfigLang::SysXml));
        }
        if matches!(
            ext.as_str(),
            "conf" | "ini" | "portal" | "network" | "netdev" | "link"
        ) {
            return Some(FileCategory::Config(ConfigLang::KeyFile));
        }
        if ext == "css" {
            return Some(FileCategory::Config(ConfigLang::Css));
        }
    }

    classify_file(path)
}

/// Detects script language from a file's leading bytes (`#!...`), rejecting ELF binaries and NUL bytes.
pub fn shebang_lang(prefix: &[u8]) -> Option<CodeLang> {
    if prefix.starts_with(b"\x7fELF") || prefix.contains(&0) {
        return None;
    }
    let rest = prefix.strip_prefix(b"#!")?;
    let line_end = rest
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(rest.len());
    let line = std::str::from_utf8(&rest[..line_end]).ok()?.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let first_base = first.rsplit('/').next().unwrap_or(first);
    let interp = if first_base == "env" {
        let mut found = None;
        for tok in parts {
            if tok.starts_with('-') || tok.contains('=') {
                continue;
            }
            found = Some(tok.rsplit('/').next().unwrap_or(tok));
            break;
        }
        found?
    } else {
        first_base
    };
    let lower = interp.to_ascii_lowercase();
    if lower.starts_with("python") {
        Some(CodeLang::Python)
    } else if matches!(lower.as_str(), "bash" | "sh" | "dash" | "zsh" | "ksh") {
        Some(CodeLang::Bash)
    } else if lower == "node" {
        Some(CodeLang::JavaScript)
    } else if lower == "ruby" {
        Some(CodeLang::Ruby)
    } else if lower == "php" {
        Some(CodeLang::Php)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebang_detects_env_and_direct_interpreters_rejects_elf_nul() {
        assert_eq!(
            shebang_lang(b"#!/usr/bin/env python3\nprint(1)\n"),
            Some(CodeLang::Python)
        );
        assert_eq!(
            shebang_lang(b"#!/usr/bin/env -S FOO=1 python3.12 -u\n"),
            Some(CodeLang::Python)
        );
        assert_eq!(
            shebang_lang(b"#!/bin/bash\necho hi\n"),
            Some(CodeLang::Bash)
        );
        assert_eq!(shebang_lang(b"#!/usr/bin/sh\n"), Some(CodeLang::Bash));
        assert_eq!(shebang_lang(b"#!/usr/bin/env zsh\n"), Some(CodeLang::Bash));
        assert_eq!(
            shebang_lang(b"#!/usr/bin/env node\n"),
            Some(CodeLang::JavaScript)
        );
        assert_eq!(shebang_lang(b"#!/usr/bin/ruby\n"), Some(CodeLang::Ruby));
        assert_eq!(shebang_lang(b"#!/usr/bin/env php\n"), Some(CodeLang::Php));

        assert_eq!(shebang_lang(b"\x7fELF\x02\x01\x01\x00"), None);
        assert_eq!(shebang_lang(b"#!/bin/bash\0binary"), None);
        assert_eq!(shebang_lang(b"echo not a shebang"), None);
    }

    #[test]
    fn dbus1_service_files_are_not_systemd_units() {
        let user_dbus = Path::new("/usr/share/dbus-1/services/org.gnome.Terminal.service");
        let sys_dbus =
            Path::new("/usr/share/dbus-1/system-services/org.freedesktop.UDisks2.service");
        let systemd = Path::new("/usr/lib/systemd/system/sshd.service");

        assert_eq!(
            classify_path(user_dbus, ClassifyMode::Code),
            Some(FileCategory::Config(ConfigLang::DbusService))
        );
        assert_eq!(
            classify_path(sys_dbus, ClassifyMode::Os),
            Some(FileCategory::Config(ConfigLang::DbusService))
        );
        assert_eq!(
            classify_path(systemd, ClassifyMode::Code),
            Some(FileCategory::Config(ConfigLang::SystemdUnit))
        );
    }

    #[test]
    fn classify_path_code_vs_os_modes() {
        // Universal rules apply in both modes
        assert_eq!(
            classify_path(
                Path::new("/etc/systemd/system/sshd.service.d/override.conf"),
                ClassifyMode::Code
            ),
            Some(FileCategory::Config(ConfigLang::SystemdUnit))
        );
        assert_eq!(
            classify_path(
                Path::new("/usr/share/applications/firefox.desktop"),
                ClassifyMode::Code
            ),
            Some(FileCategory::Config(ConfigLang::DesktopEntry))
        );

        // OS-only rules return None in Code mode and specific categories in Os mode
        let cases: &[(&str, FileCategory)] = &[
            (
                "/etc/dconf/db/local.d/locks/00-lockdown",
                FileCategory::Config(ConfigLang::DconfLocks),
            ),
            (
                "/etc/dconf/profile/user",
                FileCategory::Config(ConfigLang::DconfProfile),
            ),
            (
                "/etc/dconf/db/local.d/00-desktop",
                FileCategory::Config(ConfigLang::KeyFile),
            ),
            (
                "/home/alice/.config/mimeapps.list",
                FileCategory::Config(ConfigLang::KeyFile),
            ),
            (
                "/etc/sysconfig/network",
                FileCategory::Config(ConfigLang::ShellVars),
            ),
            (
                "/etc/environment",
                FileCategory::Config(ConfigLang::ShellVars),
            ),
            (
                "/etc/environment.d/10-vars.conf",
                FileCategory::Config(ConfigLang::ShellVars),
            ),
            (
                "/etc/polkit-1/rules.d/50-admin.rules",
                FileCategory::Code(CodeLang::JavaScript),
            ),
            (
                "/usr/lib/udev/rules.d/99-usb.rules",
                FileCategory::Config(ConfigLang::UdevRules),
            ),
            (
                "/usr/share/glib-2.0/schemas/org.gnome.desktop.interface.gschema.xml",
                FileCategory::Config(ConfigLang::SysXml),
            ),
            (
                "/usr/share/glib-2.0/schemas/10_fedora.gschema.override",
                FileCategory::Config(ConfigLang::KeyFile),
            ),
            (
                "/usr/share/dbus-1/system.d/org.freedesktop.PolicyKit1.conf",
                FileCategory::Config(ConfigLang::SysXml),
            ),
            (
                "/usr/share/polkit-1/actions/org.freedesktop.systemd1.policy",
                FileCategory::Config(ConfigLang::SysXml),
            ),
            (
                "/etc/sysctl.d/99-custom.conf",
                FileCategory::Config(ConfigLang::KeyFile),
            ),
            (
                "/home/alice/.config/gtk-4.0/gtk.css",
                FileCategory::Config(ConfigLang::Css),
            ),
        ];

        for (p, expected) in cases {
            assert_eq!(
                classify_path(Path::new(p), ClassifyMode::Os),
                Some(*expected),
                "Os mode mismatch for {p}"
            );
            assert_eq!(
                classify_path(Path::new(p), ClassifyMode::Code),
                None,
                "Code mode should not classify OS-only file {p}"
            );
        }

        // Compiled dconf binary directly under etc/dconf/db/<name> is ignored
        assert_eq!(
            classify_path(Path::new("/etc/dconf/db/local"), ClassifyMode::Os),
            None
        );

        // classify_file remains unchanged
        assert_eq!(
            classify_file(Path::new("/etc/sysctl.d/99-custom.conf")),
            None
        );
        assert_eq!(
            classify_file(Path::new("src/main.rs")),
            Some(FileCategory::Code(CodeLang::Rust))
        );
    }
}
