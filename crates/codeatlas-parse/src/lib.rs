pub mod config_parse;
pub mod indexer;
pub mod languages;
pub mod resolver;
pub mod treesitter;

pub use indexer::{IndexStats, PARSER_VERSION, index_repository};
pub use languages::{CodeLang, ConfigLang, FileCategory, classify_file};
