//! Offline toolchain diagnostics (`owo-maker doctor`), delegated to the shared
//! `owo-maker-ipc` implementation so CLI `doctor` and `maker.doctor` cannot drift.

pub use owo_maker_ipc::{
    BINARY_NAME, DEFAULT_MACOS_FREECAD_BIN, DEFAULT_MACOS_FREECAD_CMD, ENV_OWO_FREECAD_BIN,
    FREECAD_PATH_NAMES, FREECAD_PROBE_MAX_OUTPUT_BYTES, FREECAD_PROBE_TIMEOUT, FreecadStatus,
    build_doctor_payload, probe_freecad, resolve_freecad_binary, resolve_freecad_binary_with_seams,
    write_human_doctor,
};
