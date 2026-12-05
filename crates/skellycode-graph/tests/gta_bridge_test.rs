use skellycode_core::{SkellyStore, resolve_project_identity, resolve_project_paths};
use skellycode_graph::{find_bridge, format_bridge_compact, run_transient_analytics};
use skellycode_parse::index_repository;
use std::fs;

/// Verifies the "GTA 6 test":
/// 1. Multi-subsystem C++ + HLSL game engine with a noisy utility Logger super-node.
/// 2. Direct cross-subsystem path: VehiclePhysics -> EventBus -> FoliageManager -> GrassBend.hlsl
///    routing cleanly through architectural DataChannels (avoiding utility hub noise).
/// 3. Disconnected greenfield subsystems (PerspirationSystem <-> FoliageManager) locate their
///    shared architectural substrate (SpatialHashGrid) for wiring new features.
#[test]
fn gta6_multi_subsystem_bridge_and_shared_substrate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("aaa_engine");
    for d in [
        "engine/vehicles",
        "engine/foliage",
        "engine/shaders",
        "engine/character",
        "engine/world",
        "engine/util",
    ] {
        fs::create_dir_all(root.join(d)).unwrap();
    }

    // Noisy utility hub called everywhere
    fs::write(
        root.join("engine/util/Logger.cpp"),
        "void LogTrace(const char* msg) {}\n",
    )
    .unwrap();

    // Shared world spatial substrate
    fs::write(
        root.join("engine/world/SpatialHashGrid.cpp"),
        "class SpatialHashGrid {\npublic:\n    void QueryNearbyEntities() {}\n};\n",
    )
    .unwrap();

    // Vehicle physics emits proximity event & queries SpatialHashGrid
    fs::write(
        root.join("engine/vehicles/VehiclePhysics.cpp"),
        "#include \"SpatialHashGrid.h\"\nclass VehiclePhysics {\npublic:\n    void UpdateVelocity() {\n        LogTrace(\"vel\");\n        QueryNearbyEntities();\n        Emit(\"VehicleNearFoliage\");\n    }\n};\n",
    )
    .unwrap();

    // Foliage manager subscribes to VehicleNearFoliage and sets shader uniform FoliageBendVector
    fs::write(
        root.join("engine/foliage/FoliageManager.cpp"),
        "#include \"SpatialHashGrid.h\"\nclass FoliageManager {\npublic:\n    void OnVehicleNear() {\n        LogTrace(\"foliage\");\n        QueryNearbyEntities();\n        Subscribe(\"VehicleNearFoliage\");\n        SetUniform(\"FoliageBendVector\");\n    }\n};\n",
    )
    .unwrap();

    // GPU shader reading FoliageBendVector uniform
    fs::write(
        root.join("engine/shaders/GrassBend.hlsl"),
        "uniform float4 FoliageBendVector;\nvoid BendGrassVertex() {}\n",
    )
    .unwrap();

    // Character sweat system (uses SpatialHashGrid, NOT connected to foliage/grass directly)
    fs::write(
        root.join("engine/character/PerspirationSystem.cpp"),
        "#include \"SpatialHashGrid.h\"\nclass PerspirationSystem {\npublic:\n    void UpdateSweatMask() {\n        LogTrace(\"sweat\");\n        QueryNearbyEntities();\n    }\n};\n",
    )
    .unwrap();

    let id = resolve_project_identity(&root).unwrap();
    let mut paths = resolve_project_paths(&id).unwrap();
    paths.db_path = tmp.path().join("graph.db");
    paths.solo_data_dir = tmp.path().join("solo");

    let mut store = SkellyStore::open(&paths.db_path).unwrap();
    let stats = index_repository(&id, &paths, &mut store).unwrap();
    assert_eq!(stats.total_files, 6);

    let analytics = run_transient_analytics(&mut store).unwrap();
    assert!(analytics.nodes_analyzed >= 10);
    assert!(analytics.clusters_count >= 1);

    // Scenario A: Direct bridge from VehiclePhysics -> GrassBend shader via Event + Shader DataChannels
    let report = find_bridge(
        &store,
        &["VehiclePhysics".to_string()],
        &["GrassBend".to_string()],
        6,
        3,
    )
    .unwrap();
    let compact = format_bridge_compact(&report, 1500);
    assert!(
        !report.direct_paths.is_empty(),
        "Expected direct bridge path; got:\n{compact}"
    );
    assert!(
        compact.contains("FoliageBendVector") || compact.contains("VehicleNearFoliage"),
        "Expected architectural DataChannel in bridge path; got:\n{compact}"
    );

    // Scenario B: Character sweat (PerspirationSystem) <-> Grass (FoliageManager)
    // shares SpatialHashGrid substrate!
    let report_b = find_bridge(
        &store,
        &["PerspirationSystem".to_string()],
        &["FoliageManager".to_string()],
        5,
        3,
    )
    .unwrap();
    let compact_b = format_bridge_compact(&report_b, 1500);
    assert!(
        compact_b.contains("SpatialHashGrid") || compact_b.contains("QueryNearbyEntities"),
        "Expected SpatialHashGrid substrate; got:\n{compact_b}"
    );
}
