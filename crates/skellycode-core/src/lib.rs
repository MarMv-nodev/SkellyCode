pub mod embeddings;
pub mod format;
pub mod fs_sec;
pub mod identity;
pub mod model;
pub mod notes;
pub mod profile;
pub mod redact;
pub mod sanitize;
pub mod snapshot;
pub mod store;
pub mod tokenizer;

pub use embeddings::{
    Embedder, LocalEmbedder, OFFICIAL_SKELLYEMBED_MODEL_ID, PinnedArtifact, PinnedModelSpec,
    QuantizedVectorEntry, QuantizedVectorIndex, binary_cosine_approx, builtin_pinned_models,
    configured_local_model_id, cosine_similarity, decode_f16_blob, decode_f32_blob,
    default_local_model_id, dir_size_bytes, dot_f32_i8, encode_f32_blob, f16_to_f32,
    is_offline_mode, lookup_pinned_model, models_cache_dir, quantize_f32_to_binary,
    quantize_f32_to_i8, resolve_embeddings_policy, resolve_local_model_id, resolve_model_dir,
    rrf_fuse_hits, sha256_file_streaming, should_activate_embeddings, validate_artifact_filename,
};
pub use format::{format_overview_compact, format_search_compact, format_traverse_compact};
pub use fs_sec::{
    atomic_write, atomic_write_preserving_mode, atomic_write_private, check_private_owned_file,
    create_dir_all_private, ensure_private_owned_dir, harden_file_mode_private,
    harden_sqlite_permissions, read_bounded_no_follow, read_prefix_no_follow,
    read_private_owned_file_bounded, read_to_string_bounded_no_follow,
};
pub use identity::{
    ProjectIdentity, ProjectPaths, VfsMode, base_cache_dir, base_data_dir, cache_root_commit,
    detect_vfs_mode, git_command, is_code_workspace, normalize_path_key, normalize_path_separators,
    profile_identity, resolve_project_identity, resolve_project_identity_read_only,
    resolve_project_paths, strip_url_credentials,
};
pub use model::{
    Confidence, EdgeKind, EdgeRecord, FileRecord, NodeKind, NodeRecord, OverviewReport, ScaleTier,
    SearchHit, SemanticAnnotation, TIER1_MAX_FILES, TIER2_MAX_FILES, TraverseDirection,
    TraverseReport, is_test_entity, subsystem_of,
};
pub use notes::{
    ProjectConfig, annotations_fingerprint, load_annotations, load_effective_config,
    slug_for_target, write_annotation,
};
pub use profile::{
    DiscoveryStats, FsClass, OS_HOME_DENY_PREFIXES, OS_SYSTEM_DENY_PREFIXES, OsProfile,
    ProfileLimits, ProfileRoot, RefreshPolicy, RefreshPolicyMode, ValidatedProfile, ValidatedRoot,
    current_home_dir, entry_dev_matches, expand_tilde_only, is_builtin_os_noise_dir,
    is_builtin_os_noise_file, is_forbidden_root_prefix, is_os_sensitive_abs, list_profiles,
    load_profile, preset_linux_desktop_toml, profile_path, profiles_dir, save_preset_profile,
    validate_profile_doc, validate_profile_name,
};
#[cfg(target_os = "linux")]
pub use profile::{fs_class_from_magic, fs_type_name, stat_path_fs};
pub use redact::{redact_sensitive, redact_sensitive_cow};
pub use sanitize::{
    UNTRUSTED_CLOSE_TAG, UNTRUSTED_OPEN_TAG, frame_untrusted_output, sanitize_inline_untrusted,
    sanitize_untrusted_text, strip_jsonc,
};
pub use snapshot::{
    MAX_SNAPSHOT_BYTES, SnapshotKind, SnapshotMetaEntry, clear_all_snapshots, delete_snapshot,
    list_snapshot_files, read_snapshot_input_bounded, read_snapshot_reader_bounded, snapshot_path,
    snapshots_dir, write_snapshot_private,
};
pub use store::{
    AnalyticsNodeLite, BridgeNodeLite, CompactEdge, DEFAULT_MAX_BRIDGE_NODES, GraphEdgeLite,
    GraphNodeLite, SkellyStore, SymbolCandidate, build_semantic_card,
};
