use std::path::Path;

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
