pub mod drift;
pub mod embeddings;
pub mod federation;
pub mod format;
pub mod fs_sec;
pub mod identity;
pub mod model;
pub mod notes;
pub mod redact;
pub mod sanitize;
pub mod store;
pub mod tokenizer;
pub mod vault;

pub use drift::{extract_note_references, reference_exists, target_ids_for_touched_paths};
pub use embeddings::{
    Embedder, HttpLocalEmbedder, LocalEmbedder, ModelDownloadOptions,
    OFFICIAL_SKELLYEMBED_MODEL_ID, PinnedArtifact, PinnedModelSpec, QuantizedVectorEntry,
    QuantizedVectorIndex, binary_cosine_approx, builtin_pinned_models, configured_local_model_id,
    cosine_similarity, decode_f16_blob, decode_f32_blob, default_local_model_id, dir_size_bytes,
    dot_f32_i8, encode_f32_blob, f16_to_f32, is_offline_mode, lookup_pinned_model,
    models_cache_dir, quantize_f32_to_binary, quantize_f32_to_i8, resolve_embeddings_policy,
    resolve_local_model_id, resolve_model_dir, rrf_fuse_hits, sha256_file_streaming,
    should_activate_embeddings, validate_artifact_filename,
};
pub use federation::{
    FederatedRepo, FederatedRepoSpec, FederatedWorkspace, WorkspaceManifest, federated_node_id,
    is_shared_federated_channel, parse_federated_node_id,
};
pub use format::{format_overview_compact, format_search_compact, format_traverse_compact};
pub use fs_sec::{
    atomic_write, atomic_write_preserving_mode, atomic_write_private, create_dir_all_private,
    ensure_private_owned_dir, harden_file_mode_private, harden_sqlite_permissions,
    read_bounded_no_follow, read_to_string_bounded_no_follow,
};
pub use identity::{
    ProjectIdentity, ProjectPaths, VfsMode, base_cache_dir, base_data_dir, cache_root_commit,
    detect_unsafe_sqlite_fs, detect_vfs_mode, is_code_workspace, normalize_path_key,
    resolve_project_identity, resolve_project_identity_read_only, resolve_project_paths,
    resolve_safe_temp_cache_root, strip_url_credentials,
};
pub use model::{
    Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, OverviewReport, ScaleTier,
    SearchHit, SemanticAnnotation, TraverseDirection, TraverseReport, base64_encode,
    is_test_entity, subsystem_of,
};
pub use notes::{
    PersistenceMode, ProjectConfig, annotations_fingerprint, detect_active_mode,
    load_effective_config, load_merged_annotations, slug_for_target, switch_persistence_mode,
    write_annotation,
};
pub use redact::{redact_sensitive, redact_sensitive_cow};
pub use sanitize::{
    UNTRUSTED_CLOSE_TAG, UNTRUSTED_OPEN_TAG, frame_untrusted_output, sanitize_inline_untrusted,
    sanitize_untrusted_text, strip_jsonc,
};
pub use store::{
    AnalyticsNodeLite, BridgeNodeLite, CompactEdge, DEFAULT_MAX_BRIDGE_NODES, GraphEdgeLite,
    GraphNodeLite, SkellyStore, SymbolCandidate, build_semantic_card, resolve_db_encryption_key,
};
pub use vault::{
    MergeOutcome, VaultStatus, default_vault_dir, is_vault_initialized, merge_domain_markdown,
    validate_vault_remote_url, vault_init, vault_status, vault_sync,
};
