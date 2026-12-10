//! Integration tests for the `libexec/owo-maker` daemon binary, argument parsing,
//! retired standalone subcommand rejection, launchd plist contract, and One-CLI
//! `AbilityManifest` dispatch parity.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use owo_maker_cli::{CliCommand, HelpTopic, parse_cli_args, validate_cli_path};
use owo_maker_ipc::{MAKER_COMMAND_MAPPINGS, build_maker_ability_manifest};

#[test]
fn real_binary_help_and_version_advertise_daemon_only_surface() -> Result<(), String> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_owo-maker"));

    let help_out = Command::new(&bin)
        .arg("--help")
        .output()
        .map_err(|err| format!("spawn --help failed: {err}"))?;
    assert!(help_out.status.success(), "--help exited non-zero");
    let help = String::from_utf8_lossy(&help_out.stdout);
    assert!(help.contains("owo-maker serve"), "help={help}");
    assert!(help.contains("owo maker <action>"), "help={help}");
    assert!(help.contains("owo mcp --service maker"), "help={help}");
    assert!(help.contains("owo ui maker"), "help={help}");
    for retired in [
        "owo-maker doctor",
        "owo-maker mcad",
        "owo-maker ecad",
        "owo-maker blender",
        "owo-maker dfm",
        "owo-maker mcp",
        "owo-maker ui",
    ] {
        assert!(
            !help.contains(retired),
            "--help must not advertise retired subcommand `{retired}`:\n{help}"
        );
    }

    let ver_out = Command::new(&bin)
        .arg("--version")
        .output()
        .map_err(|err| format!("spawn --version failed: {err}"))?;
    assert!(ver_out.status.success(), "--version exited non-zero");
    let version = String::from_utf8_lossy(&ver_out.stdout);
    assert!(
        version.contains(env!("CARGO_PKG_VERSION")),
        "version={version}"
    );

    Ok(())
}

#[test]
fn serve_parses_all_daemon_flags_and_defaults() -> Result<(), String> {
    assert_eq!(parse_cli_args(&[])?, CliCommand::Help(HelpTopic::Root));
    assert_eq!(
        parse_cli_args(&["serve".to_owned(), "--help".to_owned()])?,
        CliCommand::Help(HelpTopic::Serve)
    );
    assert_eq!(
        parse_cli_args(&["--version".to_owned()])?,
        CliCommand::Version
    );

    let launchd_args = vec!["serve".to_owned(), "--launchd".to_owned()];
    match parse_cli_args(&launchd_args)? {
        CliCommand::Serve {
            launchd,
            idle_timeout_secs,
            owod_socket_path,
            ..
        } => {
            assert!(launchd);
            assert_eq!(idle_timeout_secs, Some(120));
            assert!(owod_socket_path.is_none());
        }
        other => return Err(format!("expected CliCommand::Serve, got {other:?}")),
    }

    let full_self_bound = vec![
        "serve".to_owned(),
        "--workspace".to_owned(),
        "/var/owo-example/ws".to_owned(),
        "--socket".to_owned(),
        "/var/owo-example/control.sock".to_owned(),
        "--policy".to_owned(),
        "/var/owo-example/mcp-policy.toml".to_owned(),
        "--profile".to_owned(),
        "maker-ro".to_owned(),
        "--config".to_owned(),
        "/var/owo-example/maker.toml".to_owned(),
        "--approvals-dir".to_owned(),
        "/var/owo-example/approvals".to_owned(),
        "--read-only".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "45".to_owned(),
        "--owod-socket".to_owned(),
        "/var/owo-example/owod.sock".to_owned(),
    ];
    match parse_cli_args(&full_self_bound)? {
        CliCommand::Serve {
            workspace,
            socket_path,
            policy_path,
            profile,
            config_path,
            approvals_dir,
            read_only,
            launchd,
            idle_timeout_secs,
            owod_socket_path,
        } => {
            assert_eq!(workspace, PathBuf::from("/var/owo-example/ws"));
            assert_eq!(
                socket_path.as_deref(),
                Some(Path::new("/var/owo-example/control.sock"))
            );
            assert_eq!(
                policy_path.as_deref(),
                Some(Path::new("/var/owo-example/mcp-policy.toml"))
            );
            assert_eq!(profile.as_deref(), Some("maker-ro"));
            assert_eq!(
                config_path.as_deref(),
                Some(Path::new("/var/owo-example/maker.toml"))
            );
            assert_eq!(
                approvals_dir.as_deref(),
                Some(Path::new("/var/owo-example/approvals"))
            );
            assert!(read_only);
            assert!(!launchd);
            assert_eq!(idle_timeout_secs, Some(45));
            assert_eq!(
                owod_socket_path.as_deref(),
                Some(Path::new("/var/owo-example/owod.sock"))
            );
        }
        other => return Err(format!("expected CliCommand::Serve, got {other:?}")),
    }

    Ok(())
}

#[test]
fn serve_rejects_conflicting_flags_invalid_timeouts_traversal_and_tmp_paths() {
    // --launchd + --socket must fail closed.
    let conflict = vec![
        "serve".to_owned(),
        "--launchd".to_owned(),
        "--socket".to_owned(),
        "/var/owo-example/control.sock".to_owned(),
    ];
    assert!(parse_cli_args(&conflict).is_err());

    // --idle-timeout-secs 0 and > 3600 must fail closed.
    let zero_idle = vec![
        "serve".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "0".to_owned(),
    ];
    assert!(parse_cli_args(&zero_idle).is_err());

    let over_max_idle = vec![
        "serve".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "3601".to_owned(),
    ];
    assert!(parse_cli_args(&over_max_idle).is_err());

    // Parent traversal and /tmp / /private/tmp must fail closed.
    assert!(validate_cli_path("../escape", "--workspace").is_err());
    assert!(validate_cli_path("/tmp/owo-maker.sock", "--socket").is_err());
    assert!(validate_cli_path("/private/tmp/owo-maker.sock", "--socket").is_err());

    let tmp_socket = vec![
        "serve".to_owned(),
        "--socket".to_owned(),
        "/tmp/forbidden.sock".to_owned(),
    ];
    assert!(parse_cli_args(&tmp_socket).is_err());

    let traversal_ws = vec![
        "serve".to_owned(),
        "--workspace".to_owned(),
        "../outside".to_owned(),
    ];
    assert!(parse_cli_args(&traversal_ws).is_err());
}

#[test]
fn retired_standalone_subcommands_fail_closed_with_one_cli_guidance() -> Result<(), String> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_owo-maker"));

    for (subcmd, expected_hint) in [
        ("doctor", "owo maker doctor"),
        ("mcad", "owo maker mcad"),
        ("ecad", "owo maker ecad"),
        ("blender", "owo maker blender"),
        ("dfm", "owo maker dfm"),
        ("mcp", "owo mcp --service maker"),
        ("ui", "owo ui maker"),
    ] {
        let out = Command::new(&bin)
            .arg(subcmd)
            .output()
            .map_err(|err| format!("spawn {subcmd} failed: {err}"))?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "retired `{subcmd}` must exit 2; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_hint),
            "retired `{subcmd}` stderr must direct users to `{expected_hint}`: {stderr}"
        );
    }

    Ok(())
}

#[test]
fn launchd_plist_template_matches_libexec_and_ticket_23_contract() -> Result<(), String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plist_path = manifest_dir
        .join("..")
        .join("..")
        .join("packaging")
        .join("launchd")
        .join("dev.constdecimalserrno.owo-maker.plist");
    let raw = fs::read_to_string(&plist_path)
        .map_err(|e| format!("read {}: {e}", plist_path.display()))?;
    for required in [
        "dev.constdecimalserrno.owo-maker",
        "libexec/owo-maker",
        "__OWO_MAKER_BIN__",
        "__CONTROL_SOCK_PATH__",
        "OwoMakerControlSocket",
        "<integer>384</integer>",
        "--launchd",
        "--idle-timeout-secs",
        "120",
        "<key>KeepAlive</key>",
        "<false/>",
        "<key>RunAtLoad</key>",
        "<key>ProcessType</key>",
        "<string>Standard</string>",
        "<key>ExitTimeOut</key>",
        "<integer>5</integer>",
        "<key>ThrottleInterval</key>",
        "<integer>1</integer>",
    ] {
        assert!(
            raw.contains(required),
            "launchd plist missing required entry: {required}"
        );
    }
    assert!(
        !raw.contains("/opt/homebrew/bin/owo-maker"),
        "launchd plist must reference libexec/owo-maker, not /opt/homebrew/bin/owo-maker"
    );
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        compact.contains("<key>KeepAlive</key><false/>"),
        "launchd plist must set KeepAlive=false for socket-activation safety"
    );
    assert!(
        compact.contains("<key>RunAtLoad</key><false/>"),
        "launchd plist must set RunAtLoad=false for on-demand socket activation"
    );
    Ok(())
}

#[test]
fn ability_manifest_covers_all_25_commands_and_5_ui_surfaces() {
    let manifest = build_maker_ability_manifest();
    assert_eq!(manifest.commands.len(), 25);
    assert_eq!(manifest.commands.len(), MAKER_COMMAND_MAPPINGS.len());
    assert_eq!(manifest.surfaces.len(), 5);

    let cmd_names: Vec<&str> = manifest.commands.iter().map(|c| c.name.as_str()).collect();
    for expected in [
        "maker.doctor",
        "maker.mcad_build",
        "maker.mcad_step_to_glb",
        "maker.mcad_inspect",
        "maker.mcad_clash",
        "maker.freecad_techdraw_export",
        "maker.ecad_inspect",
        "maker.ecad_check_drc",
        "maker.ecad_export",
        "maker.ecad_jobset",
        "maker.ecad_route",
        "maker.blender_verify",
        "maker.blender_render",
        "maker.dfm_check",
        "maker.dfm_gates",
        "maker.fab_pack_pcbway",
        "maker.fab_pack_bambu",
    ] {
        assert!(
            cmd_names.contains(&expected),
            "AbilityManifest missing expected command `{expected}`: {cmd_names:?}"
        );
    }
}
