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
    let fname_l = fname.to_ascii_lowercase();

    if fname == "Cargo.toml" {
        return Some(FileCategory::Config(ConfigLang::CargoToml));
    }
    if fname == "package.json" {
        return Some(FileCategory::Config(ConfigLang::PackageJson));
    }
    if fname_l == "dockerfile" || fname_l.starts_with("dockerfile.") {
        return Some(FileCategory::Config(ConfigLang::Dockerfile));
    }
    if matches!(
        fname_l.as_str(),
        "cargo.lock" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "poetry.lock"
    ) || fname_l.ends_with(".min.js")
        || fname_l.ends_with(".min.mjs")
        || fname_l.ends_with(".bundle.js")
        || fname_l.ends_with(".min.css")
    {
        return None;
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;

    match ext.as_str() {
        "rs" => Some(FileCategory::Code(CodeLang::Rust)),
        "py" | "pyi" => Some(FileCategory::Code(CodeLang::Python)),
        "js" | "mjs" | "cjs" | "jsx" => Some(FileCategory::Code(CodeLang::JavaScript)),
        "ts" | "mts" | "cts" => Some(FileCategory::Code(CodeLang::TypeScript)),
        "tsx" => Some(FileCategory::Code(CodeLang::Tsx)),
        "sh" | "bash" | "zsh" => Some(FileCategory::Code(CodeLang::Bash)),
        "c" | "h" => Some(FileCategory::Code(CodeLang::C)),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "inl" => {
            Some(FileCategory::Code(CodeLang::Cpp))
        }
        "cs" => Some(FileCategory::Code(CodeLang::CSharp)),
        "go" => Some(FileCategory::Code(CodeLang::Go)),
        "java" => Some(FileCategory::Code(CodeLang::Java)),
        "rb" => Some(FileCategory::Code(CodeLang::Ruby)),
        "php" => Some(FileCategory::Code(CodeLang::Php)),
        "hlsl" | "glsl" | "wgsl" | "vert" | "frag" | "comp" | "fx" => {
            Some(FileCategory::Config(ConfigLang::Shader))
        }
        "toml" => Some(FileCategory::Config(ConfigLang::Toml)),
        "json" => Some(FileCategory::Config(ConfigLang::Json)),
        "yml" | "yaml" => Some(FileCategory::Config(ConfigLang::Yaml)),
        "md" | "markdown" => Some(FileCategory::Config(ConfigLang::Markdown)),
        _ => None,
    }
}
