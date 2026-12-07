//! Integration tests for `owo-maker ui` CLI argument parsing and `owo ui maker` argv delegation.

use owo_maker_cli::{CliCommand, HelpTopic, build_owo_ui_argv, parse_cli_args, usage_text};

#[test]
fn parse_ui_args_accepts_valid_flags_and_rejects_traversal() {
    let parsed = parse_cli_args(&[
        "ui".to_owned(),
        "--path".to_owned(),
        "approvals".to_owned(),
        "--browser".to_owned(),
        "--detach".to_owned(),
        "--json".to_owned(),
        "--no-open".to_owned(),
    ]);
    assert_eq!(
        parsed,
        Ok(CliCommand::Ui {
            subpath: Some("approvals".to_owned()),
            browser: true,
            detach: true,
            json_output: true,
            no_open: true,
        })
    );

    assert_eq!(
        parse_cli_args(&["ui".to_owned(), "--help".to_owned()]),
        Ok(CliCommand::Help(HelpTopic::Ui))
    );
    assert!(usage_text(HelpTopic::Ui).contains("owo-maker ui"));

    assert!(parse_cli_args(&["ui".to_owned(), "--path".to_owned(), "../etc".to_owned()]).is_err());
    assert!(parse_cli_args(&["ui".to_owned(), "--unknown".to_owned()]).is_err());
}

#[test]
fn build_owo_ui_argv_targets_canonical_maker_surface() {
    assert_eq!(
        build_owo_ui_argv(None, false, false, false, false),
        vec!["ui", "maker"]
    );
    assert_eq!(
        build_owo_ui_argv(Some("config"), true, true, true, true),
        vec![
            "ui",
            "maker/config",
            "--browser",
            "--detach",
            "--json",
            "--no-open"
        ]
    );
}
