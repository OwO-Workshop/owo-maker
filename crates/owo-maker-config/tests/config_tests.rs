//! Unit, schema parity, and POSIX filesystem security tests for `owo-maker-config`.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_maker_config::{
    BlenderConfig, CONFIG_DIR_MODE, CONFIG_FILE_MODE, DEFAULT_CONTROL_SOCKET_PATH, DfmConfig,
    ENV_CONFIG_DIR, EcadConfig, EcadEngine, MAKER_SCHEMA_VERSION, MAX_CONFIG_TOML_BYTES,
    MakerConfig, MakerConfigError, McadConfig, McadEngine, default_config_path_with_env,
    load_from_path, save_to_path, validate_control_socket_path,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Creates a private `0700` staging test directory outside `/tmp` and `/private/tmp`.
fn test_staging_dir(prefix: &str) -> Result<StagedTempDir, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    let root = resolve_staging_root(workspace_root)?;
    Ok(StagedTempDir::create(&root, prefix)?)
}

#[test]
fn minimal_toml_populates_all_schema_defaults() -> TestResult {
    let parsed = MakerConfig::from_toml("schema_version = 1\n")?;
    assert_eq!(parsed, MakerConfig::default());
    assert_eq!(parsed.schema_version, 1);
    assert!(parsed.local_only);
    assert_eq!(parsed.control_socket_path, DEFAULT_CONTROL_SOCKET_PATH);
    assert_eq!(
        parsed.mcad,
        McadConfig {
            enabled: true,
            engine: McadEngine::Build123d,
        }
    );
    assert_eq!(
        parsed.ecad,
        EcadConfig {
            enabled: true,
            engine: EcadEngine::Kicad,
        }
    );
    assert_eq!(
        parsed.blender,
        BlenderConfig {
            enabled: true,
            metal_gpu: true,
        }
    );
    assert_eq!(
        parsed.dfm,
        DfmConfig {
            enabled: true,
            allow_cloud_upload: false,
        }
    );
    Ok(())
}

#[test]
fn full_config_round_trips_through_toml() -> TestResult {
    let original = MakerConfig {
        schema_version: MAKER_SCHEMA_VERSION,
        local_only: true,
        control_socket_path: "/var/run/owo/maker/control.sock".to_owned(),
        mcad: McadConfig {
            enabled: false,
            engine: McadEngine::Build123d,
        },
        ecad: EcadConfig {
            enabled: true,
            engine: EcadEngine::Kicad,
        },
        blender: BlenderConfig {
            enabled: true,
            metal_gpu: false,
        },
        dfm: DfmConfig {
            enabled: false,
            allow_cloud_upload: false,
        },
    };
    let rendered = original.to_toml()?;
    let reparsed = MakerConfig::from_toml(&rendered)?;
    assert_eq!(reparsed, original);
    Ok(())
}

#[test]
fn missing_or_wrong_schema_version_is_rejected() -> TestResult {
    assert!(matches!(
        MakerConfig::from_toml("local_only = true\n"),
        Err(MakerConfigError::Parse { .. })
    ));
    assert!(matches!(
        MakerConfig::from_toml("schema_version = 0\n"),
        Err(MakerConfigError::Validation {
            field: "schema_version",
            ..
        })
    ));
    assert!(matches!(
        MakerConfig::from_toml("schema_version = 2\n"),
        Err(MakerConfigError::Validation {
            field: "schema_version",
            ..
        })
    ));
    for wrong_type in [
        "schema_version = -1\n",
        "schema_version = \"1\"\n",
        "schema_version = 1.0\n",
        "schema_version = true\n",
    ] {
        assert!(
            matches!(
                MakerConfig::from_toml(wrong_type),
                Err(MakerConfigError::Parse { .. })
            ),
            "expected Parse error for wrong schema_version type:\n{wrong_type}"
        );
    }
    Ok(())
}

#[test]
fn unknown_fields_rejected_at_root_and_every_section() -> TestResult {
    let cases = [
        "schema_version = 1\napi_key = \"secret\"\n",
        "schema_version = 1\n[mcad]\ncloud_urn = \"urn:bad\"\n",
        "schema_version = 1\n[ecad]\nautodesk_token = \"bad\"\n",
        "schema_version = 1\n[blender]\ncloud_render = true\n",
        "schema_version = 1\n[dfm]\nfab_api_url = \"https://example.invalid\"\n",
    ];
    for raw in cases {
        let res = MakerConfig::from_toml(raw);
        assert!(
            matches!(res, Err(MakerConfigError::Parse { .. })),
            "expected Parse error for unknown field in:\n{raw}"
        );
    }
    Ok(())
}

#[test]
fn adr_0014_local_only_and_dfm_cloud_upload_invariants_enforced() -> TestResult {
    let local_err = MakerConfig::from_toml("schema_version = 1\nlocal_only = false\n");
    assert!(matches!(
        local_err,
        Err(MakerConfigError::Validation {
            field: "local_only",
            ..
        })
    ));

    let dfm_err = MakerConfig::from_toml("schema_version = 1\n[dfm]\nallow_cloud_upload = true\n");
    assert!(matches!(
        dfm_err,
        Err(MakerConfigError::Validation {
            field: "dfm.allow_cloud_upload",
            ..
        })
    ));

    // Also verify invalid struct constructed in Rust cannot be serialized via to_toml().
    let cfg = MakerConfig {
        local_only: false,
        ..MakerConfig::default()
    };
    assert!(matches!(
        cfg.to_toml(),
        Err(MakerConfigError::Validation {
            field: "local_only",
            ..
        })
    ));

    let cfg2 = MakerConfig {
        dfm: DfmConfig {
            allow_cloud_upload: true,
            ..DfmConfig::default()
        },
        ..MakerConfig::default()
    };
    assert!(matches!(
        cfg2.to_toml(),
        Err(MakerConfigError::Validation {
            field: "dfm.allow_cloud_upload",
            ..
        })
    ));
    Ok(())
}

#[test]
fn proprietary_or_unknown_engines_are_rejected() -> TestResult {
    for raw in [
        "schema_version = 1\n[mcad]\nengine = \"fusion360\"\n",
        "schema_version = 1\n[mcad]\nengine = \"openscad\"\n",
        "schema_version = 1\n[ecad]\nengine = \"eagle\"\n",
    ] {
        assert!(
            matches!(
                MakerConfig::from_toml(raw),
                Err(MakerConfigError::Parse { .. })
            ),
            "expected engine rejection for:\n{raw}"
        );
    }
    Ok(())
}

#[test]
fn control_socket_path_validation_matches_schema_rules() -> TestResult {
    let max_ok = format!("/{}", "a".repeat(511));
    let max_utf8_ok = format!("/{}", "é".repeat(511));
    for valid in [
        DEFAULT_CONTROL_SOCKET_PATH,
        "/a",
        "~/a",
        "/var/run/owo/maker/control.sock",
        "~/Library/Application Support/owo/maker/my..sock",
        max_ok.as_str(),
        max_utf8_ok.as_str(),
    ] {
        validate_control_socket_path(valid)?;
    }

    let too_long = format!("/{}", "a".repeat(512));
    let too_long_utf8 = format!("/{}", "é".repeat(512));
    let invalid_cases = [
        "",
        "/",
        "~/",
        "/ ",
        "~/ ",
        "/..",
        "~/..",
        "control.sock",
        "./control.sock",
        "../control.sock",
        "/tmp/../control.sock",
        "~/../control.sock",
        "/a/b/..",
        "//control.sock",
        "/a//b/control.sock",
        "~//control.sock",
        "/a/b/",
        "~/a/b/",
        "/a/b ",
        "/a/b\t",
        "/a/\0b",
        "/a/\nb",
        "/a/\x1fb",
        "/a/\x7fb",
        "/a/\u{0085}b",
        too_long.as_str(),
        too_long_utf8.as_str(),
    ];
    for bad in invalid_cases {
        let res = validate_control_socket_path(bad);
        assert!(
            matches!(
                res,
                Err(MakerConfigError::Validation {
                    field: "control_socket_path",
                    ..
                })
            ),
            "expected control_socket_path rejection for `{bad:?}`"
        );
    }
    Ok(())
}

#[test]
fn schema_parity_matches_owo_spec_maker_schema_json() -> TestResult {
    let schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.owo-spec/schemas/v1/maker.schema.json");
    let raw_schema = fs::read_to_string(&schema_path)?;
    let schema: serde_json::Value = serde_json::from_str(&raw_schema)?;

    let default_cfg = MakerConfig::default();
    let default_json = serde_json::to_value(&default_cfg)?;

    let schema_props = schema["properties"]
        .as_object()
        .ok_or("maker.schema.json missing top-level properties")?;
    let cfg_obj = default_json
        .as_object()
        .ok_or("serialized MakerConfig is not a JSON object")?;

    let schema_keys: BTreeSet<&str> = schema_props.keys().map(String::as_str).collect();
    let cfg_keys: BTreeSet<&str> = cfg_obj.keys().map(String::as_str).collect();
    assert_eq!(cfg_keys, schema_keys, "top-level keys drifted from schema");

    // Verify top-level required, additionalProperties, consts, bounds & defaults.
    assert_eq!(schema["required"], serde_json::json!(["schema_version"]));
    assert_eq!(schema["additionalProperties"], serde_json::json!(false));
    assert_eq!(
        schema_props["control_socket_path"]["minLength"],
        serde_json::json!(2)
    );
    assert_eq!(
        schema_props["control_socket_path"]["maxLength"],
        serde_json::json!(512)
    );
    assert_eq!(
        schema_props["schema_version"]["const"],
        serde_json::json!(default_cfg.schema_version)
    );
    assert_eq!(
        schema_props["local_only"]["const"],
        serde_json::json!(default_cfg.local_only)
    );
    assert_eq!(
        schema_props["local_only"]["default"],
        serde_json::json!(default_cfg.local_only)
    );
    assert_eq!(
        schema_props["control_socket_path"]["default"],
        serde_json::json!(default_cfg.control_socket_path)
    );

    // Verify each subsection's keys, defaults, consts, and enums.
    for section in ["mcad", "ecad", "blender", "dfm"] {
        assert_eq!(
            schema_props[section]["additionalProperties"],
            serde_json::json!(false),
            "section `{section}` must forbid additionalProperties"
        );
        let sec_schema = schema_props[section]["properties"]
            .as_object()
            .ok_or("section missing properties in schema")?;
        let sec_cfg = cfg_obj[section]
            .as_object()
            .ok_or("section missing in serialized MakerConfig")?;
        let expected_keys: BTreeSet<&str> = sec_schema.keys().map(String::as_str).collect();
        let actual_keys: BTreeSet<&str> = sec_cfg.keys().map(String::as_str).collect();
        assert_eq!(
            actual_keys, expected_keys,
            "section `{section}` keys drifted from schema"
        );
        for (prop, spec) in sec_schema {
            if let Some(default_val) = spec.get("default") {
                assert_eq!(
                    &sec_cfg[prop], default_val,
                    "default mismatch for `{section}.{prop}`"
                );
            }
            if let Some(const_val) = spec.get("const") {
                assert_eq!(
                    &sec_cfg[prop], const_val,
                    "const mismatch for `{section}.{prop}`"
                );
            }
        }
    }

    assert_eq!(
        schema_props["mcad"]["properties"]["engine"]["enum"],
        serde_json::json!(["build123d"])
    );
    assert_eq!(
        schema_props["ecad"]["properties"]["engine"]["enum"],
        serde_json::json!(["kicad"])
    );
    Ok(())
}

#[test]
fn default_config_path_and_socket_resolution() -> TestResult {
    let from_override = default_config_path_with_env(|k| match k {
        ENV_CONFIG_DIR => Some(OsString::from("/opt/owo-cfg")),
        "HOME" => Some(OsString::from("/opt/owo-ignored")),
        _ => None,
    })?;
    assert_eq!(from_override, PathBuf::from("/opt/owo-cfg/maker.toml"));

    let from_home = default_config_path_with_env(|k| match k {
        "HOME" => Some(OsString::from("/opt/owo-home")),
        _ => None,
    })?;
    assert_eq!(
        from_home,
        PathBuf::from("/opt/owo-home/.config/owo/maker.toml")
    );

    assert!(matches!(
        default_config_path_with_env(|_| None),
        Err(MakerConfigError::UnsafePath { .. })
    ));
    assert!(matches!(
        default_config_path_with_env(|k| (k == ENV_CONFIG_DIR).then(|| OsString::from("relative"))),
        Err(MakerConfigError::UnsafePath { .. })
    ));
    assert!(matches!(
        default_config_path_with_env(
            |k| (k == ENV_CONFIG_DIR).then(|| OsString::from("/opt/owo/../escape"))
        ),
        Err(MakerConfigError::UnsafePath { .. })
    ));

    let cfg = MakerConfig::default();
    let resolved = cfg.resolve_control_socket_path_with_home(Path::new("/opt/owo-home"))?;
    assert_eq!(
        resolved,
        PathBuf::from("/opt/owo-home/Library/Application Support/owo/maker/control.sock")
    );
    Ok(())
}

#[test]
fn atomic_save_and_load_enforces_0700_dir_and_0600_file() -> TestResult {
    let dir = test_staging_dir("maker-cfg-rw")?;
    let cfg_dir = dir.path().join("owo-config");
    let cfg_path = cfg_dir.join("maker.toml");

    // Missing file returns NotFound.
    assert!(matches!(
        load_from_path(&cfg_path),
        Err(MakerConfigError::NotFound { .. })
    ));

    let mut cfg = MakerConfig::default();
    cfg.blender.metal_gpu = false;
    let committed = save_to_path(&cfg_path, &cfg)?;
    assert_eq!(committed, fs::canonicalize(&cfg_path)?);

    let dir_mode = fs::metadata(&cfg_dir)?.permissions().mode() & 0o7777;
    let file_mode = fs::metadata(&cfg_path)?.permissions().mode() & 0o7777;
    assert_eq!(dir_mode, CONFIG_DIR_MODE);
    assert_eq!(file_mode, CONFIG_FILE_MODE);

    let loaded = load_from_path(&cfg_path)?;
    assert_eq!(loaded, cfg);

    // Atomic overwrite updates content and retains 0600 permissions.
    cfg.mcad.enabled = false;
    save_to_path(&cfg_path, &cfg)?;
    assert_eq!(
        fs::metadata(&cfg_path)?.permissions().mode() & 0o7777,
        CONFIG_FILE_MODE
    );
    assert_eq!(load_from_path(&cfg_path)?, cfg);

    // Invalid config is refused before touching disk.
    let mut bad = cfg.clone();
    bad.local_only = false;
    assert!(matches!(
        save_to_path(&cfg_path, &bad),
        Err(MakerConfigError::Validation {
            field: "local_only",
            ..
        })
    ));
    assert_eq!(load_from_path(&cfg_path)?, cfg);
    Ok(())
}

#[test]
fn load_rejects_insecure_dir_and_file_permissions() -> TestResult {
    let dir = test_staging_dir("maker-cfg-perms")?;
    let cfg_dir = dir.path().join("cfg");
    let cfg_path = cfg_dir.join("maker.toml");
    save_to_path(&cfg_path, &MakerConfig::default())?;

    // Reject group/world-readable, executable, and setgid file modes.
    for bad_file_mode in [0o644, 0o640, 0o604, 0o700, 0o2600] {
        fs::set_permissions(&cfg_path, Permissions::from_mode(bad_file_mode))?;
        assert!(
            matches!(
                load_from_path(&cfg_path),
                Err(MakerConfigError::InsecurePermissions { .. })
            ),
            "expected InsecurePermissions for file mode {bad_file_mode:#05o}"
        );
    }
    fs::set_permissions(&cfg_path, Permissions::from_mode(CONFIG_FILE_MODE))?;
    assert!(load_from_path(&cfg_path).is_ok());

    // Reject group/world-accessible and setgid directory modes (0755, 0750, 0777, 02700) on both
    // load and save (without silently chmodding existing loose directories).
    for bad_dir_mode in [0o755, 0o750, 0o777, 0o2700] {
        fs::set_permissions(&cfg_dir, Permissions::from_mode(bad_dir_mode))?;
        assert!(
            matches!(
                load_from_path(&cfg_path),
                Err(MakerConfigError::InsecurePermissions { .. })
            ),
            "expected InsecurePermissions on load for dir mode {bad_dir_mode:#05o}"
        );
        assert!(
            matches!(
                save_to_path(&cfg_path, &MakerConfig::default()),
                Err(MakerConfigError::InsecurePermissions { .. })
            ),
            "expected InsecurePermissions on save for dir mode {bad_dir_mode:#05o}"
        );
        assert_eq!(
            fs::metadata(&cfg_dir)?.permissions().mode() & 0o7777,
            bad_dir_mode,
            "save_to_path must not silently chmod loose dir mode {bad_dir_mode:#05o}"
        );
    }
    fs::set_permissions(&cfg_dir, Permissions::from_mode(CONFIG_DIR_MODE))?;
    assert!(load_from_path(&cfg_path).is_ok());
    Ok(())
}

#[test]
fn symlink_file_and_symlink_dir_are_rejected_via_o_nofollow() -> TestResult {
    let dir = test_staging_dir("maker-cfg-sym")?;
    let real_dir = dir.path().join("real");
    let real_file = real_dir.join("maker.toml");
    save_to_path(&real_file, &MakerConfig::default())?;

    // 1. Symlinked file inside real 0700 dir.
    let link_file = real_dir.join("link.toml");
    symlink(&real_file, &link_file)?;
    assert!(matches!(
        load_from_path(&link_file),
        Err(MakerConfigError::SymlinkRejected { .. })
    ));
    assert!(matches!(
        save_to_path(&link_file, &MakerConfig::default()),
        Err(MakerConfigError::SymlinkRejected { .. })
    ));

    // 2. Symlinked parent directory.
    let link_dir = dir.path().join("link-dir");
    symlink(&real_dir, &link_dir)?;
    let via_link_dir = link_dir.join("maker.toml");
    assert!(matches!(
        load_from_path(&via_link_dir),
        Err(MakerConfigError::SymlinkRejected { .. })
    ));
    assert!(matches!(
        save_to_path(&via_link_dir, &MakerConfig::default()),
        Err(MakerConfigError::SymlinkRejected { .. })
    ));
    Ok(())
}

#[test]
fn oversized_and_non_utf8_config_files_fail_closed() -> TestResult {
    let dir = test_staging_dir("maker-cfg-bounds")?;
    let cfg_dir = dir.path().join("cfg");
    fs::create_dir(&cfg_dir)?;
    fs::set_permissions(&cfg_dir, Permissions::from_mode(CONFIG_DIR_MODE))?;

    let big_path = cfg_dir.join("big.toml");
    let oversized = vec![b'#'; MAX_CONFIG_TOML_BYTES + 1];
    fs::write(&big_path, oversized)?;
    fs::set_permissions(&big_path, Permissions::from_mode(CONFIG_FILE_MODE))?;
    assert!(matches!(
        load_from_path(&big_path),
        Err(MakerConfigError::PayloadTooLarge { .. })
    ));

    let bad_utf8_path = cfg_dir.join("bad-utf8.toml");
    fs::write(&bad_utf8_path, [0xff, 0xfe, 0xfd])?;
    fs::set_permissions(&bad_utf8_path, Permissions::from_mode(CONFIG_FILE_MODE))?;
    assert!(matches!(
        load_from_path(&bad_utf8_path),
        Err(MakerConfigError::Parse { .. })
    ));
    Ok(())
}

#[test]
fn load_and_save_reject_dot_segments_relative_paths_and_directories() -> TestResult {
    let dir = test_staging_dir("maker-cfg-hygiene")?;
    let cfg_dir = dir.path().join("cfg");
    let cfg_path = cfg_dir.join("maker.toml");
    save_to_path(&cfg_path, &MakerConfig::default())?;

    let trailing_dot = PathBuf::from(format!("{}/.", cfg_path.display()));
    assert!(matches!(
        load_from_path(&trailing_dot),
        Err(MakerConfigError::UnsafePath { .. })
    ));
    assert!(matches!(
        save_to_path(&trailing_dot, &MakerConfig::default()),
        Err(MakerConfigError::UnsafePath { .. })
    ));

    let relative = Path::new("relative/maker.toml");
    assert!(matches!(
        load_from_path(relative),
        Err(MakerConfigError::UnsafePath { .. })
    ));
    assert!(matches!(
        save_to_path(relative, &MakerConfig::default()),
        Err(MakerConfigError::UnsafePath { .. })
    ));

    // Directory at the target config path is rejected as non-regular file.
    let sub_dir = cfg_dir.join("not-a-file.toml");
    fs::create_dir(&sub_dir)?;
    fs::set_permissions(&sub_dir, Permissions::from_mode(CONFIG_DIR_MODE))?;
    assert!(matches!(
        load_from_path(&sub_dir),
        Err(MakerConfigError::UnsafePath { .. })
    ));
    Ok(())
}
