pub mod config_parse;
pub mod indexer;
pub mod languages;
pub mod resolver;
pub mod scip;
pub mod treesitter;

pub use indexer::{IndexStats, PARSER_VERSION, index_repository};
pub use languages::{CodeLang, ConfigLang, FileCategory, classify_file};
pub use scip::{ScipIngestStats, ingest_scip_bytes, ingest_scip_file};
