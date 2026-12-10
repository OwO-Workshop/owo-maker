//! Outbound `owo-ctl/v1` telemetry and lifecycle envelope builders.

use owo_cad_mcp::CadToolBackend;
use owo_ctl::{
    Envelope, HealthReportParams, MAX_EVENT_PAYLOAD_BYTES, ReadinessState, ServiceHealthStatus,
    SubsystemHealth, UpdateReadinessParams,
};
use serde_json::{Map, Value};

use crate::policy::PolicyTier;
use crate::security::scan_json_for_secrets;
use crate::service::{MakerRunStateEvent, MakerService, SERVICE_NAME};

use super::{now_unix_ms, struct_to_map};

pub(super) fn build_state_publish_envelope<B: CadToolBackend>(
    service: &MakerService<B>,
    sleeping: bool,
) -> Option<Envelope> {
    let snapshot = service.build_live_state_snapshot(sleeping);
    let params = snapshot.to_state_publish_params();
    if params.validate().is_err() {
        return None;
    }
    let map = struct_to_map(&params).ok()?;
    Some(Envelope::Notify {
        method: "state.publish".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    })
}

pub(super) fn build_health_report_envelope<B: CadToolBackend>(
    service: &MakerService<B>,
) -> Envelope {
    let policy = service.effective_policy();
    let status = if policy.tier == PolicyTier::Off {
        ServiceHealthStatus::Degraded
    } else {
        ServiceHealthStatus::Healthy
    };
    let busy_detail = service.active_jobs().busy_reason();
    let params = HealthReportParams {
        service_id: SERVICE_NAME.to_owned(),
        status,
        version: service.config().service_version.clone(),
        uptime_secs: service.uptime_secs(),
        heartbeat_age_ms: Some(0),
        ui_hang_count: Some(0),
        subsystems: vec![
            SubsystemHealth {
                name: "policy".to_owned(),
                status,
                detail: Some(policy.tier.as_str().to_owned()),
            },
            SubsystemHealth {
                name: "jobs".to_owned(),
                status: ServiceHealthStatus::Healthy,
                detail: busy_detail.or_else(|| Some("idle".to_owned())),
            },
        ],
        last_error: None,
    };
    let map = struct_to_map(&params).unwrap_or_default();
    Envelope::Notify {
        method: "health.report".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    }
}

pub(super) fn build_readiness_envelope<B: CadToolBackend>(
    service: &MakerService<B>,
    draining: bool,
) -> Envelope {
    let busy_reason = service.active_jobs().busy_reason();
    let readiness = if draining {
        ReadinessState::Draining
    } else if busy_reason.is_some() {
        ReadinessState::Busy
    } else {
        ReadinessState::Ready
    };
    let params = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness,
        busy_reason: if draining { None } else { busy_reason },
    };
    let map = struct_to_map(&params).unwrap_or_default();
    Envelope::Notify {
        method: "update.readiness".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    }
}

pub(super) fn build_run_state_event_envelope(ev: &MakerRunStateEvent) -> Option<Envelope> {
    let payload = ev.to_bounded_payload();
    let payload_val = Value::Object(payload.clone());
    if scan_json_for_secrets(&payload_val).is_err() {
        return None;
    }
    let encoded = serde_json::to_vec(&payload).ok()?;
    if encoded.len() > MAX_EVENT_PAYLOAD_BYTES {
        return None;
    }
    let mut params = Map::new();
    params.insert(
        "topic".to_owned(),
        Value::String("maker.run.state".to_owned()),
    );
    params.insert(
        "source_service".to_owned(),
        Value::String(SERVICE_NAME.to_owned()),
    );
    params.insert("payload".to_owned(), Value::Object(payload));
    Some(Envelope::Notify {
        method: "event.emit".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params,
    })
}
