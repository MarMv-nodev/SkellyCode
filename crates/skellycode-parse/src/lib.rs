pub mod config_parse;
pub mod indexer;
pub mod languages;
pub mod os_parse;
mod resolution_cache;
pub mod resolver;
pub mod treesitter;

pub use config_parse::AbsRef;
pub use indexer::{IndexStats, PARSER_VERSION, index_os_profile, index_repository};
pub use languages::{
    ClassifyMode, CodeLang, ConfigLang, FileCategory, classify_file, classify_path, shebang_lang,
};
