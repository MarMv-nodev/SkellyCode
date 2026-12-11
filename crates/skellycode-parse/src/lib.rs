pub mod config_parse;
pub mod indexer;
pub mod languages;
mod resolution_cache;
pub mod resolver;
#[cfg(feature = "scip")]
pub mod scip;
pub mod treesitter;

pub use indexer::{IndexStats, PARSER_VERSION, index_repository};
pub use languages::{CodeLang, ConfigLang, FileCategory, classify_file};
#[cfg(feature = "scip")]
pub use scip::{ScipIngestStats, ingest_scip_bytes, ingest_scip_file};
