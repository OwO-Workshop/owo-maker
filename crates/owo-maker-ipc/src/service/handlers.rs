//! Tool invocation dispatch, domain handlers, and health reporting for [`MakerService`].

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_cad_mcp::{
    CadToolBackend, DispatchOutcome, ServerConfig, dispatch_tool_call, validate_against_schema,
};
use owo_ctl::LogLevel;
use owo_fab_pack::{DfmCheckRequest, DfmMetrics, DfmProfile, ReleaseMode, run_dfm_check};
use owo_maker_config::{MakerConfig, save_to_path};
use serde_json::{Map, Value, json};

use crate::approvals::{ApprovalAction, ApprovalDecision, ApprovalStatus};
use crate::doctor::{BINARY_NAME, build_doctor_payload};
use crate::error::IpcError;
use crate::gates::run_dfm_gates_report;
use crate::policy::{LoadedPolicy, PolicyTier};
use crate::rpc::{HealthResult, HealthStatus, ToolCallResult};

use super::{
    ERROR_CODE_INVALID_PARAMS, ERROR_CODE_POLICY_DENIED, ERROR_CODE_POLICY_OFF,
    ERROR_CODE_READ_ONLY_MODE, ERROR_CODE_UNKNOWN_TOOL, MAX_RECENT_RUNS, MakerRunStateEvent,
    MakerService, RunRecord, SERVICE_NAME, all_service_tool_defs, config_propose_schema,
    dfm_check_schema, dfm_gates_schema, domain_error_result, empty_object_schema,
    extract_target_paths, is_existing_baseline_path, is_known_wire_tool, is_long_running_tool,
    mcad_clash_schema, normalize_wire_tool_alias, ok_json_result, resolve_dfm_path,
    run_category_for_tool, tool_invocation_requires_write, wire_to_command_name,
    wire_to_internal_tool,
};

impl<B: CadToolBackend> MakerService<B> {
    /// Executes a `tools/call` invocation under live policy enforcement and opt-in approval staging.
    pub fn invoke_tool(&self, wire_name: &str, arguments: &Value) -> ToolCallResult {
        self.invoke_tool_inner(wire_name, arguments, false)
    }

    /// Executes a `tools/call` invocation where a single-use Pillar 5 `approval_token` was already
    /// verified and consumed by the `owo-ctl/v1` transport layer. Still enforces `PolicyTier::Off`,
    /// `PolicyTier::ReadOnly`, profile allow/deny lists, and schema validation fail-closed.
    pub fn invoke_tool_with_consumed_approval(
        &self,
        wire_name: &str,
        arguments: &Value,
    ) -> ToolCallResult {
        self.invoke_tool_inner(wire_name, arguments, true)
    }

    fn invoke_tool_inner(
        &self,
        raw_wire_name: &str,
        arguments: &Value,
        approval_verified: bool,
    ) -> ToolCallResult {
        let wire_name = normalize_wire_tool_alias(raw_wire_name);
        let policy = self.effective_policy();
        if policy.tier == PolicyTier::Off {
            let reason = policy
                .fail_closed_reason
                .as_deref()
                .unwrap_or("services.maker is disabled (mode = off)");
            self.log_policy_denied(wire_name, ERROR_CODE_POLICY_OFF);
            return domain_error_result(
                ERROR_CODE_POLICY_OFF,
                format!("owo_maker MCP is disabled fail-closed: {reason}"),
            );
        }

        if !is_known_wire_tool(wire_name) {
            return domain_error_result(
                ERROR_CODE_UNKNOWN_TOOL,
                format!("unknown OwO Maker tool '{raw_wire_name}'"),
            );
        }

        if !policy.is_tool_permitted(wire_name) {
            self.log_policy_denied(wire_name, ERROR_CODE_POLICY_DENIED);
            return domain_error_result(
                ERROR_CODE_POLICY_DENIED,
                format!("tool '{wire_name}' is blocked by active mcp-policy.toml profile rules"),
            );
        }

        if !arguments.is_object() {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                format!("tool '{wire_name}' arguments must be a JSON object"),
            );
        }

        match wire_name {
            "owo_maker_version" => self.handle_version(arguments),
            "owo_maker_health" => self.handle_health_tool(arguments),
            "owo_maker_doctor" => self.handle_doctor(arguments),
            "owo_maker_dfm_gates" => self.handle_dfm_gates(arguments),
            "owo_maker_mcad_clash" => self.handle_mcad_clash(arguments),
            "owo_maker_config_get" => self.handle_config_get(arguments),
            "owo_maker_config_propose" => {
                self.handle_config_propose(arguments, &policy, approval_verified)
            }
            "owo_maker_approvals_list" => self.handle_approvals_list(arguments),
            "owo_maker_dfm_check" => self.handle_dfm_check(arguments),
            "owo_maker_runs_list" => self.handle_runs_list(arguments),
            _ => self.handle_cad_tool(wire_name, arguments, &policy, approval_verified),
        }
    }

    /// Human-confirmed resolution of a staged Micro-Approval Card (`owo ui maker` or CLI).
    ///
    /// On [`ApprovalDecision::Approve`], re-verifies that policy is not `Off`, verifies the staged
    /// target matches this service's configured paths, atomically marks the card approved under
    /// exclusive lock, and executes the exact staged mutation once. On [`ApprovalDecision::Deny`],
    /// marks the card denied without mutating workspace or config files.
    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<Value, IpcError> {
        if decision == ApprovalDecision::Approve {
            let policy = self.effective_policy();
            if policy.tier == PolicyTier::Off {
                return Err(IpcError::Approval(
                    "cannot apply approval card while mcp-policy.toml resolves to Off".to_owned(),
                ));
            }
        }
        let card = self.resolve_approval_card(approval_id, decision)?;
        if decision == ApprovalDecision::Deny {
            self.log_approval_resolved(&card.approval_id, "deny", "denied");
            return Ok(json!({
                "status": "denied",
                "approval_id": card.approval_id,
                "card": card,
            }));
        }

        match &card.action {
            ApprovalAction::OverwriteMakerConfig {
                config_path,
                proposed_toml,
            } => {
                if Path::new(config_path) != self.config.maker_config_path {
                    return Err(IpcError::Approval(format!(
                        "staged config_path '{config_path}' does not match active maker.toml path"
                    )));
                }
                let parsed = MakerConfig::from_toml(proposed_toml).map_err(|err| {
                    IpcError::Approval(format!("staged maker.toml failed re-validation: {err}"))
                })?;
                let saved =
                    save_to_path(&self.config.maker_config_path, &parsed).map_err(|err| {
                        IpcError::Approval(format!("failed committing approved maker.toml: {err}"))
                    })?;
                self.log_approval_resolved(&card.approval_id, "approve", "approved_and_applied");
                Ok(json!({
                    "status": "approved_and_applied",
                    "approval_id": card.approval_id,
                    "config_path": saved.display().to_string(),
                    "card": card,
                }))
            }
            ApprovalAction::ToolWrite {
                wire_tool,
                internal_tool,
                arguments,
                ..
            } => {
                if wire_to_internal_tool(wire_tool) != Some(internal_tool.as_str()) {
                    return Err(IpcError::Approval(format!(
                        "staged tool mapping mismatch: '{wire_tool}' -> '{internal_tool}'"
                    )));
                }
                let _job = is_long_running_tool(wire_tool).then(|| {
                    let label = wire_to_command_name(wire_tool).unwrap_or(wire_tool);
                    self.active_jobs.begin(label)
                });
                let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), false);
                match dispatch_tool_call(&self.backend, &server_cfg, internal_tool, arguments) {
                    DispatchOutcome::Success(payload) => {
                        self.maybe_record_print_handoff(wire_tool, arguments, &payload);
                        let artifact_path = extract_run_artifact_path(arguments, &payload);
                        self.record_run_with_artifact(
                            wire_tool,
                            "ok",
                            format!("{wire_tool} approved and applied"),
                            artifact_path,
                        );
                        self.log_approval_resolved(
                            &card.approval_id,
                            "approve",
                            "approved_and_applied",
                        );
                        Ok(json!({
                            "status": "approved_and_applied",
                            "approval_id": card.approval_id,
                            "result": payload,
                            "card": card,
                        }))
                    }
                    DispatchOutcome::DomainError(err) => {
                        self.record_run(
                            wire_tool,
                            "error",
                            format!("{}: {}", err.error_code, err.message),
                        );
                        Err(IpcError::Approval(format!(
                            "approved tool '{internal_tool}' failed ({}): {}",
                            err.error_code, err.message
                        )))
                    }
                    DispatchOutcome::InvalidParams(msg) => {
                        self.record_run(wire_tool, "error", format!("invalid params: {msg}"));
                        Err(IpcError::Approval(format!(
                            "approved tool '{internal_tool}' invalid params: {msg}"
                        )))
                    }
                }
            }
        }
    }

    fn handle_version(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        ok_json_result(json!({
            "binary": BINARY_NAME,
            "service": SERVICE_NAME,
            "version": self.config.service_version,
            "local_only": true,
        }))
    }

    fn handle_health_tool(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let health = self.build_health_result();
        match serde_json::to_value(&health) {
            Ok(val) => ok_json_result(val),
            Err(err) => domain_error_result("HEALTH_SERIALIZATION_FAILED", err.to_string()),
        }
    }

    fn handle_doctor(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), true);
        match dispatch_tool_call(&self.backend, &server_cfg, "cad_status", &json!({})) {
            DispatchOutcome::Success(cad_status) => {
                let freecad = (self.freecad_probe)();
                ok_json_result(build_doctor_payload(cad_status, &freecad))
            }
            DispatchOutcome::DomainError(err) => domain_error_result(&err.error_code, err.message),
            DispatchOutcome::InvalidParams(msg) => {
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    fn handle_dfm_gates(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &dfm_gates_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let mode = match arguments.get("mode").and_then(Value::as_str) {
            None | Some("prototype") => ReleaseMode::Prototype,
            Some("production") => ReleaseMode::Production,
            Some(other) => {
                return domain_error_result(
                    ERROR_CODE_INVALID_PARAMS,
                    format!("invalid mode '{other}' (expected 'prototype' or 'production')"),
                );
            }
        };
        let gates_path = arguments
            .get("gates_path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let _job = self.active_jobs.begin("maker.dfm_gates");
        self.emit_run_event("owo_maker_dfm_gates", "running", "evaluating release gates");
        let report = run_dfm_gates_report(
            &self.config.workspace_root,
            gates_path.as_deref(),
            mode,
            true,
        );
        if report.passed {
            self.record_run(
                "owo_maker_dfm_gates",
                "ok",
                format!("dfm gates passed ({})", report.mode_label),
            );
            ok_json_result(report.payload)
        } else {
            let reason = report
                .error
                .unwrap_or_else(|| "release gates evaluation failed".to_owned());
            self.record_run("owo_maker_dfm_gates", "error", reason.clone());
            domain_error_result("DFM_GATES_FAILED", reason)
        }
    }

    fn handle_mcad_clash(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &mcad_clash_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let _job = self.active_jobs.begin("maker.mcad_clash");
        self.emit_run_event(
            "owo_maker_mcad_clash",
            "running",
            "running MCAD interference check",
        );
        let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), true);
        match dispatch_tool_call(&self.backend, &server_cfg, "mcad_inspect", arguments) {
            DispatchOutcome::Success(payload) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "ok",
                    "owo_maker_mcad_clash succeeded".to_owned(),
                );
                ok_json_result(payload)
            }
            DispatchOutcome::DomainError(err) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "error",
                    format!("{}: {}", err.error_code, err.message),
                );
                domain_error_result(&err.error_code, err.message)
            }
            DispatchOutcome::InvalidParams(msg) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "error",
                    format!("invalid params: {msg}"),
                );
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    fn handle_config_get(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        match self.effective_maker_config() {
            Ok((cfg, exists)) => ok_json_result(json!({
                "exists": exists,
                "config_path": self.config.maker_config_path.display().to_string(),
                "config": cfg,
            })),
            Err(err) => domain_error_result(
                "CONFIG_INVALID",
                format!("failed loading maker.toml fail-closed: {err}"),
            ),
        }
    }

    fn handle_config_propose(
        &self,
        arguments: &Value,
        policy: &LoadedPolicy,
        approval_verified: bool,
    ) -> ToolCallResult {
        if policy.tier == PolicyTier::ReadOnly {
            return domain_error_result(
                ERROR_CODE_READ_ONLY_MODE,
                "tool 'owo_maker_config_propose' requires write approval and is blocked in read-only mode",
            );
        }
        if let Err(err) = validate_against_schema(arguments, &config_propose_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }

        let Some(proposed_raw) = arguments.get("toml").and_then(Value::as_str) else {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                "owo_maker_config_propose requires string field 'toml'",
            );
        };
        let reason = arguments
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("Proposed update to ~/.config/owo/maker.toml");

        let validated = match MakerConfig::from_toml(proposed_raw) {
            Ok(cfg) => cfg,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_VALIDATION_FAILED",
                    format!("proposed maker.toml failed schema validation: {err}"),
                );
            }
        };
        let canonical_toml = match validated.to_toml() {
            Ok(rendered) => rendered,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_VALIDATION_FAILED",
                    format!("failed rendering validated maker.toml: {err}"),
                );
            }
        };

        if approval_verified || (policy.tier == PolicyTier::Allow && policy.allow_unapproved_writes)
        {
            return match save_to_path(&self.config.maker_config_path, &validated) {
                Ok(saved) => ok_json_result(json!({
                    "status": if approval_verified { "approved_and_applied" } else { "applied" },
                    "config_path": saved.display().to_string(),
                    "message": "Validated and applied ~/.config/owo/maker.toml",
                })),
                Err(err) => domain_error_result(
                    "CONFIG_WRITE_FAILED",
                    format!("failed committing maker.toml: {err}"),
                ),
            };
        }

        let target = self.config.maker_config_path.display().to_string();
        match self.stage_approval(
            "owo_maker_config_propose",
            &format!("Overwrite maker.toml: {reason}"),
            vec![target.clone()],
            &canonical_toml,
            ApprovalAction::OverwriteMakerConfig {
                config_path: target,
                proposed_toml: canonical_toml.clone(),
            },
        ) {
            Ok(card) => {
                self.log_approval_staged(&card.approval_id, "owo_maker_config_propose", 1);
                ok_json_result(json!({
                    "status": "pending_approval",
                    "approval_id": card.approval_id,
                    "message": "Pillar 5 Micro-Approval Card staged; confirm in OwO Control -> Approvals to apply ~/.config/owo/maker.toml",
                    "card": card,
                }))
            }
            Err(err) => domain_error_result("APPROVAL_STAGE_FAILED", err.to_string()),
        }
    }

    fn handle_approvals_list(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        match self.list_approvals() {
            Ok(cards) => {
                let pending = cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count();
                ok_json_result(json!({
                    "pending_count": pending,
                    "approvals": cards,
                }))
            }
            Err(err) => domain_error_result("APPROVAL_LIST_FAILED", err.to_string()),
        }
    }

    fn handle_dfm_check(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &dfm_check_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }

        let maker_cfg = match self.effective_maker_config() {
            Ok((cfg, _)) => cfg,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_INVALID",
                    format!("failed loading maker.toml fail-closed: {err}"),
                );
            }
        };
        if !maker_cfg.local_only || maker_cfg.dfm.allow_cloud_upload {
            return domain_error_result(
                "DFM_POLICY_VIOLATION",
                "ADR-0014 invariant requires local_only = true and dfm.allow_cloud_upload = false",
            );
        }
        if !maker_cfg.dfm.enabled {
            return domain_error_result(
                "DFM_DISABLED",
                "offline DFM checks are disabled in ~/.config/owo/maker.toml (dfm.enabled = false)",
            );
        }

        let Some(profile_str) = arguments.get("profile").and_then(Value::as_str) else {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                "owo_maker_dfm_check requires string field 'profile'",
            );
        };
        let profile = match DfmProfile::from_profile_str(profile_str) {
            Ok(p) => p,
            Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err.to_string()),
        };

        let target_dir = match resolve_dfm_path(
            &self.config.workspace_root,
            arguments.get("dir").and_then(Value::as_str),
            true,
        ) {
            Ok(path) => path,
            Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err),
        };

        let metrics_path = match arguments.get("metrics_path").and_then(Value::as_str) {
            Some(raw) => match resolve_dfm_path(&self.config.workspace_root, Some(raw), false) {
                Ok(path) => Some(path),
                Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err),
            },
            None => None,
        };

        let metrics: Option<DfmMetrics> = match arguments.get("metrics") {
            Some(val) => match serde_json::from_value::<DfmMetrics>(val.clone()) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    return domain_error_result(
                        ERROR_CODE_INVALID_PARAMS,
                        format!("invalid 'metrics' object: {err}"),
                    );
                }
            },
            None => None,
        };

        let mut request = DfmCheckRequest::new(profile, target_dir);
        request.metrics_path = metrics_path;
        request.metrics = metrics;

        let _job = self.active_jobs.begin("maker.dfm_check");
        self.emit_run_event(
            "owo_maker_dfm_check",
            "running",
            "running offline DFM check",
        );
        match run_dfm_check(&request) {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(payload) => {
                    self.record_run(
                        "owo_maker_dfm_check",
                        if report.passed { "ok" } else { "error" },
                        format!("dfm check ({}) passed={}", report.profile, report.passed),
                    );
                    ok_json_result(payload)
                }
                Err(err) => domain_error_result("DFM_SERIALIZATION_FAILED", err.to_string()),
            },
            Err(err) => {
                self.record_run("owo_maker_dfm_check", "error", err.to_string());
                domain_error_result("DFM_CHECK_FAILED", err.to_string())
            }
        }
    }

    fn handle_runs_list(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        // shortcut: in-memory per-process ring buffer; persist run history on disk once cross-CLI history is needed.
        let guard = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let runs: Vec<RunRecord> = guard.iter().cloned().collect();
        drop(guard);
        ok_json_result(json!({
            "count": runs.len(),
            "runs": runs,
        }))
    }

    fn log_policy_denied(&self, wire_tool: &str, error_code: &str) {
        let mut fields = Map::new();
        fields.insert("wire_tool".into(), Value::String(wire_tool.to_owned()));
        fields.insert("error_code".into(), Value::String(error_code.to_owned()));
        self.emit_log(LogLevel::Warn, "maker::policy", "policy.denied", fields);
    }

    fn log_approval_staged(&self, approval_id: &str, wire_tool: &str, target_count: usize) {
        let mut fields = Map::new();
        fields.insert("approval_id".into(), Value::String(approval_id.to_owned()));
        fields.insert("wire_tool".into(), Value::String(wire_tool.to_owned()));
        fields.insert("target_count".into(), Value::from(target_count));
        self.emit_log(
            LogLevel::Info,
            "maker::approvals",
            "approval.staged",
            fields,
        );
    }

    fn log_approval_resolved(&self, approval_id: &str, decision: &str, status: &str) {
        let mut fields = Map::new();
        fields.insert("approval_id".into(), Value::String(approval_id.to_owned()));
        fields.insert("decision".into(), Value::String(decision.to_owned()));
        fields.insert("status".into(), Value::String(status.to_owned()));
        self.emit_log(
            LogLevel::Info,
            "maker::approvals",
            "approval.resolved",
            fields,
        );
    }

    fn emit_run_event(&self, wire_name: &str, state: &str, summary: impl Into<String>) {
        let Some(category) = run_category_for_tool(wire_name) else {
            return;
        };
        let summary_str = summary.into();
        let command = wire_to_command_name(wire_name)
            .unwrap_or("maker.status")
            .to_owned();
        if state == "running" {
            let mut fields = Map::new();
            fields.insert("category".into(), Value::String(category.to_owned()));
            fields.insert("wire_tool".into(), Value::String(wire_name.to_owned()));
            fields.insert("command".into(), Value::String(command.clone()));
            self.emit_log(
                LogLevel::Debug,
                "maker::pipeline",
                "pipeline.run_started",
                fields,
            );
        }
        let sink = self
            .run_event_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(sink) = sink else {
            return;
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        sink(MakerRunStateEvent {
            wire_tool: wire_name.to_owned(),
            command,
            category: category.to_owned(),
            state: state.to_owned(),
            summary: summary_str,
            timestamp_unix,
        });
    }

    fn record_run(&self, wire_name: &str, status: &str, summary: String) {
        self.record_run_with_artifact(wire_name, status, summary, None);
    }

    fn record_run_with_artifact(
        &self,
        wire_name: &str,
        status: &str,
        summary: String,
        artifact_path: Option<String>,
    ) {
        let Some(category) = run_category_for_tool(wire_name) else {
            return;
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while guard.len() >= MAX_RECENT_RUNS {
            guard.pop_back();
        }
        guard.push_front(RunRecord {
            wire_tool: wire_name.to_owned(),
            category: category.to_owned(),
            status: status.to_owned(),
            summary: summary.clone(),
            artifact_path,
            timestamp_unix,
        });
        drop(guard);
        let (log_level, log_event) = match status {
            "ok" => (LogLevel::Info, "pipeline.run_completed"),
            "error" => (LogLevel::Warn, "pipeline.run_failed"),
            _ => (LogLevel::Debug, "pipeline.run_recorded"),
        };
        let mut fields = Map::new();
        fields.insert("category".into(), Value::String(category.to_owned()));
        fields.insert("wire_tool".into(), Value::String(wire_name.to_owned()));
        fields.insert(
            "command".into(),
            Value::String(
                wire_to_command_name(wire_name)
                    .unwrap_or("maker.status")
                    .to_owned(),
            ),
        );
        fields.insert("status".into(), Value::String(status.to_owned()));
        fields.insert("summary".into(), Value::String(summary.clone()));
        self.emit_log(log_level, "maker::pipeline", log_event, fields);
        self.bump_state_revision();
        self.emit_run_event(wire_name, status, summary);
    }

    fn handle_cad_tool(
        &self,
        wire_name: &str,
        arguments: &Value,
        policy: &LoadedPolicy,
        approval_verified: bool,
    ) -> ToolCallResult {
        let Some(internal_name) = wire_to_internal_tool(wire_name) else {
            return domain_error_result(
                ERROR_CODE_UNKNOWN_TOOL,
                format!("unknown OwO Maker tool '{wire_name}'"),
            );
        };

        let is_write = tool_invocation_requires_write(wire_name, arguments);

        if is_write && policy.tier == PolicyTier::ReadOnly {
            self.log_policy_denied(wire_name, ERROR_CODE_READ_ONLY_MODE);
            return domain_error_result(
                ERROR_CODE_READ_ONLY_MODE,
                format!(
                    "tool '{wire_name}' requires write access and is blocked under services.maker.mode = read-only"
                ),
            );
        }

        if is_write {
            // Validate schema before staging a Micro-Approval Card so invalid payloads fail closed immediately.
            if let Some(def) = all_service_tool_defs(false)
                .into_iter()
                .find(|d| d.name == wire_name)
                && let Err(err) = validate_against_schema(arguments, &def.input_schema)
            {
                return domain_error_result(
                    ERROR_CODE_INVALID_PARAMS,
                    format!("invalid arguments for tool '{wire_name}': {err}"),
                );
            }

            let approval_reason = if approval_verified {
                None
            } else {
                self.write_approval_reason(wire_name, arguments, policy)
            };
            if let Some((reason, targets)) = approval_reason {
                let preview =
                    serde_json::to_string_pretty(arguments).unwrap_or_else(|_| "{}".to_owned());
                let target_count = targets.len();
                return match self.stage_approval(
                    wire_name,
                    &format!("{wire_name}: {reason}"),
                    targets,
                    &preview,
                    ApprovalAction::ToolWrite {
                        wire_tool: wire_name.to_owned(),
                        internal_tool: internal_name.to_owned(),
                        arguments: arguments.clone(),
                        reason,
                    },
                ) {
                    Ok(card) => {
                        self.log_approval_staged(&card.approval_id, wire_name, target_count);
                        self.record_run(
                            wire_name,
                            "pending_approval",
                            format!("Staged Micro-Approval Card {}", card.approval_id),
                        );
                        ok_json_result(json!({
                            "status": "pending_approval",
                            "approval_id": card.approval_id,
                            "message": format!(
                                "Pillar 5 Micro-Approval Card staged for '{wire_name}'; confirm in OwO Control -> Approvals to apply"
                            ),
                            "card": card,
                        }))
                    }
                    Err(err) => domain_error_result("APPROVAL_STAGE_FAILED", err.to_string()),
                };
            }
        }

        let _job = is_long_running_tool(wire_name).then(|| {
            let label = wire_to_command_name(wire_name).unwrap_or(wire_name);
            self.active_jobs.begin(label)
        });
        self.emit_run_event(wire_name, "running", format!("{wire_name} started"));

        let server_cfg = ServerConfig::new(
            self.config.workspace_root.clone(),
            policy.tier == PolicyTier::ReadOnly,
        );
        match dispatch_tool_call(&self.backend, &server_cfg, internal_name, arguments) {
            DispatchOutcome::Success(payload) => {
                self.maybe_record_print_handoff(wire_name, arguments, &payload);
                let artifact_path = extract_run_artifact_path(arguments, &payload);
                self.record_run_with_artifact(
                    wire_name,
                    "ok",
                    format!("{wire_name} succeeded"),
                    artifact_path,
                );
                ok_json_result(payload)
            }
            DispatchOutcome::DomainError(err) => {
                self.record_run(
                    wire_name,
                    "error",
                    format!("{}: {}", err.error_code, err.message),
                );
                domain_error_result(&err.error_code, err.message)
            }
            DispatchOutcome::InvalidParams(msg) => {
                self.record_run(wire_name, "error", format!("invalid params: {msg}"));
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    /// Determines whether a write tool call must stage a Pillar 5 Micro-Approval Card.
    ///
    /// - `PolicyTier::Allow` with `allow_unapproved_writes = true` executes directly (`None`).
    /// - `PolicyTier::PromptUser` ALWAYS stages a Micro-Approval Card for write tools.
    /// - `allow_unapproved_writes = false` stages a Micro-Approval Card for `save_board = true`
    ///   and for target paths containing existing frozen baseline CAD/ECAD source files.
    fn write_approval_reason(
        &self,
        wire_name: &str,
        arguments: &Value,
        policy: &LoadedPolicy,
    ) -> Option<(String, Vec<String>)> {
        if policy.tier == PolicyTier::Allow && policy.allow_unapproved_writes {
            return None;
        }
        let targets = extract_target_paths(wire_name, arguments);
        if wire_name == "owo_maker_ecad_check_drc"
            && arguments
                .get("save_board")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return Some((
                "overwrites baseline KiCad .kicad_pcb file in place (save_board = true)".to_owned(),
                targets,
            ));
        }

        // A KiCad .kicad_jobset defines its own output paths inside the project directory, so
        // escalate fail-closed when allow_unapproved_writes = false.
        if wire_name == "owo_maker_ecad_jobset" {
            return Some((
                "executes KiCad .kicad_jobset pipeline against project baselines (allow_unapproved_writes = false)"
                    .to_owned(),
                targets,
            ));
        }

        if policy.tier == PolicyTier::PromptUser {
            return Some((
                "services.maker.mode = prompt-user requires human Micro-Approval Card confirmation"
                    .to_owned(),
                targets,
            ));
        }

        let baseline_hits = self.find_existing_baseline_targets(&targets);
        if !baseline_hits.is_empty() {
            return Some((
                "target path contains existing frozen baseline CAD/ECAD source files (allow_unapproved_writes = false)"
                    .to_owned(),
                baseline_hits,
            ));
        }

        None
    }

    fn find_existing_baseline_targets(&self, targets: &[String]) -> Vec<String> {
        let mut hits = Vec::new();
        for raw in targets {
            let candidate = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                self.config.workspace_root.join(raw)
            };
            if is_existing_baseline_path(&candidate) {
                hits.push(raw.clone());
            }
        }
        hits
    }
    /// Builds the structured health snapshot shared by `ServiceHandler::health` and `maker.health`.
    #[must_use]
    pub fn build_health_result(&self) -> HealthResult {
        let policy = self.effective_policy();
        let pending_approvals = self
            .list_approvals()
            .map(|cards| {
                cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count()
            })
            .unwrap_or(0);
        let recent_runs_count = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let active_jobs = self.active_jobs.active_count();
        let busy_reason = self.active_jobs.busy_reason();
        let status = if policy.tier == PolicyTier::Off {
            HealthStatus::Degraded
        } else {
            HealthStatus::Ok
        };
        let mut details = json!({
            "policy_tier": policy.tier.as_str(),
            "fail_closed_reason": policy.fail_closed_reason,
            "pending_approvals": pending_approvals,
            "recent_runs_count": recent_runs_count,
            "active_jobs": active_jobs,
            "busy_reason": busy_reason,
            "local_only": true,
            "allow_cloud_upload": false,
            "allow_unapproved_writes": policy.allow_unapproved_writes,
            "owo_ctl_protocol_semver": owo_ctl::PROTOCOL_VERSION_STR,
        });
        let negotiated = self
            .negotiated_protocol_semver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(negotiated) = negotiated
            && let Some(obj) = details.as_object_mut()
        {
            obj.insert(
                "negotiated_protocol_semver".to_owned(),
                Value::String(negotiated),
            );
        }
        HealthResult {
            status,
            service: SERVICE_NAME.to_owned(),
            version: self.config.service_version.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            details,
        }
    }
}

const MAX_RUN_ARTIFACT_PATH_BYTES: usize = 1024;

fn extract_run_artifact_path(arguments: &Value, payload: &Value) -> Option<String> {
    const KEYS: [&str; 6] = [
        "output_3mf",
        "output_step",
        "output_stl",
        "output_glb",
        "output_path",
        "step_path",
    ];
    fn non_empty(val: Option<&Value>) -> Option<&str> {
        val.and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_RUN_ARTIFACT_PATH_BYTES)
    }
    for key in KEYS {
        if let Some(found) = non_empty(payload.get(key))
            .or_else(|| non_empty(payload.get("plate").and_then(|p| p.get(key))))
            .or_else(|| non_empty(arguments.get(key)))
        {
            return Some(found.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_run_artifact_path_honors_precedence_skips_blank_and_caps_length() {
        let args = json!({ "step_path": "args/part.step" });
        let payload = json!({
            "output_step": "   ",
            "plate": { "output_step": "plate/part.step" }
        });
        assert_eq!(
            extract_run_artifact_path(&args, &payload),
            Some("plate/part.step".to_owned())
        );

        let direct = json!({ "output_3mf": "dist/enclosure.3mf" });
        assert_eq!(
            extract_run_artifact_path(&args, &direct),
            Some("dist/enclosure.3mf".to_owned())
        );

        let oversize = "a".repeat(MAX_RUN_ARTIFACT_PATH_BYTES + 1);
        assert_eq!(
            extract_run_artifact_path(&json!({}), &json!({ "output_step": oversize })),
            None
        );
    }
}
