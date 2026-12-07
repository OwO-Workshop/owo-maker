//! Zero-network compile-time embedded local WebView bundle for `owo ui maker` and
//! `OwO Mux --surface maker`.
//!
//! Styled strictly by `.owo-spec/tokens/`, `.owo-spec/themes/`, and `.owo-spec/ui-kit/`.
//! Served exclusively by `owo-control` (never by a product-private HTTP/TCP transport).

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-ui only supports Apple Silicon macOS (aarch64-apple-darwin)");

/// Canonical surface identifier for `owo ui maker` and `OwO Mux --surface maker`.
pub const SURFACE_ID: &str = "maker";

/// Mandatory strict Content-Security-Policy header emitted by `owo-control` for `owo ui maker`
/// (`.owo-spec/ui-kit/README.md`).
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Maximum byte length of a client-side UI deep-link subpath (`maker/<path>`).
pub const MAX_SUBPATH_BYTES: usize = 128;

/// Maximum combined self-hosted font budget (30 KiB per `.owo-spec/ui-kit/README.md`).
pub const MAX_SELF_HOSTED_FONT_BYTES: usize = 30 * 1024;

/// Canonical 9 shared theme preset identifiers matching `.owo-spec/themes/themes.json`.
pub const CANONICAL_THEME_PRESETS: [&str; 9] = [
    "owo_brass",
    "midnight",
    "nord",
    "gruvbox",
    "catppuccin",
    "tokyo_night",
    "monochrome_dark",
    "slate_light",
    "monochrome_light",
];

/// Valid section subpaths for `owo ui maker/<subpath>`.
pub const CANONICAL_SUBPATHS: [&str; 4] = ["health", "runs", "config", "approvals"];

/// Compile-time embedded static UI asset with MIME content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedAsset {
    /// HTTP `Content-Type` header value.
    pub content_type: &'static str,
    /// Raw static bytes.
    pub bytes: &'static [u8],
}

const INDEX_HTML: &str = include_str!("../../../ui/index.html");
const MAKER_CSS: &str = include_str!("../../../ui/maker.css");
const MAKER_JS: &str = include_str!("../../../ui/maker.js");

const TOKENS_CSS: &str = include_str!("../../../.owo-spec/tokens/tokens.css");
const THEMES_CSS: &str = include_str!("../../../.owo-spec/themes/themes.css");
/// Canonical shared theme catalog synced from `.owo-spec/themes/themes.json`.
pub const THEMES_JSON: &str = include_str!("../../../.owo-spec/themes/themes.json");
const OWO_UI_CSS: &str = include_str!("../../../.owo-spec/ui-kit/owo-ui.css");
const OWO_UI_JS: &str = include_str!("../../../.owo-spec/ui-kit/owo-ui.js");
const FONT_SPACE_GROTESK: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-SpaceGrotesk-700.woff2");
const FONT_JETBRAINS_MONO: &[u8] =
    include_bytes!("../../../.owo-spec/ui-kit/fonts/sub-JetBrainsMono-400.woff2");
// shortcut: uses owo-line.svg until owo-maker.svg lands in .owo-spec/assets/product-icons/svg/.
const ICON_OWO_LINE: &[u8] =
    include_bytes!("../../../.owo-spec/assets/product-icons/svg/owo-line.svg");

/// Normalizes a theme preset or alias into one of the 9 canonical preset IDs.
#[must_use]
pub fn normalize_theme_preset(raw: &str) -> Option<&'static str> {
    let lowered = raw.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "owo_brass" | "owo-brass" | "owobrass" | "default" => Some("owo_brass"),
        "midnight" => Some("midnight"),
        "nord" => Some("nord"),
        "gruvbox" | "gruvbox-dark" | "gruvbox_dark" => Some("gruvbox"),
        "catppuccin" | "catppuccin-mocha" | "catppuccin_mocha" => Some("catppuccin"),
        "tokyo_night" | "tokyo-night" => Some("tokyo_night"),
        "monochrome_dark" | "monochrome-dark" | "mono-dark" | "mono_dark" => {
            Some("monochrome_dark")
        }
        "slate_light" | "slate-light" | "light" => Some("slate_light"),
        "monochrome_light" | "monochrome-light" | "mono-light" | "mono_light" => {
            Some("monochrome_light")
        }
        _ => None,
    }
}

/// Returns `"light"` for light presets and `"dark"` for dark presets.
#[must_use]
pub fn theme_color_scheme(preset: &str) -> &'static str {
    match normalize_theme_preset(preset) {
        Some("slate_light" | "monochrome_light") => "light",
        _ => "dark",
    }
}

/// Validates a client-side UI deep-link subpath (`maker/<path>`): `/`-separated non-empty
/// segments of `[A-Za-z0-9_-]`, at most [`MAX_SUBPATH_BYTES`] bytes (no leading/trailing slash,
/// no `.`/`..`/`%`/`:`/control chars).
pub fn validate_subpath(raw: &str) -> Result<&str, String> {
    if raw.is_empty() {
        return Err("ui subpath must not be empty".to_owned());
    }
    if raw.len() > MAX_SUBPATH_BYTES {
        return Err(format!(
            "ui subpath exceeds maximum length of {MAX_SUBPATH_BYTES} bytes"
        ));
    }
    if raw.split('/').all(is_valid_subpath_segment) {
        Ok(raw)
    } else {
        Err(format!(
            "invalid ui subpath '{raw}' (expected '/'-separated segments of [A-Za-z0-9_-])"
        ))
    }
}

fn is_valid_subpath_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns the compile-time embedded static asset for a normalized relative path, or `None`
/// fail-closed for any unknown path or traversal attempt.
#[must_use]
pub fn embedded_asset(path: &str) -> Option<EmbeddedAsset> {
    match path {
        "/index.html" | "index.html" => Some(EmbeddedAsset {
            content_type: "text/html; charset=utf-8",
            bytes: INDEX_HTML.as_bytes(),
        }),
        "/maker.css" | "maker.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: MAKER_CSS.as_bytes(),
        }),
        "/maker.js" | "maker.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: MAKER_JS.as_bytes(),
        }),
        "/tokens/tokens.css" | "tokens/tokens.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: TOKENS_CSS.as_bytes(),
        }),
        "/themes/themes.css" | "themes/themes.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: THEMES_CSS.as_bytes(),
        }),
        "/themes/themes.json" | "themes/themes.json" => Some(EmbeddedAsset {
            content_type: "application/json; charset=utf-8",
            bytes: THEMES_JSON.as_bytes(),
        }),
        "/ui-kit/owo-ui.css" | "ui-kit/owo-ui.css" => Some(EmbeddedAsset {
            content_type: "text/css; charset=utf-8",
            bytes: OWO_UI_CSS.as_bytes(),
        }),
        "/ui-kit/owo-ui.js" | "ui-kit/owo-ui.js" => Some(EmbeddedAsset {
            content_type: "application/javascript; charset=utf-8",
            bytes: OWO_UI_JS.as_bytes(),
        }),
        "/ui-kit/fonts/sub-SpaceGrotesk-700.woff2" | "ui-kit/fonts/sub-SpaceGrotesk-700.woff2" => {
            Some(EmbeddedAsset {
                content_type: "font/woff2",
                bytes: FONT_SPACE_GROTESK,
            })
        }
        "/ui-kit/fonts/sub-JetBrainsMono-400.woff2"
        | "ui-kit/fonts/sub-JetBrainsMono-400.woff2" => Some(EmbeddedAsset {
            content_type: "font/woff2",
            bytes: FONT_JETBRAINS_MONO,
        }),
        "/icons/owo-line.svg" | "icons/owo-line.svg" => Some(EmbeddedAsset {
            content_type: "image/svg+xml",
            bytes: ICON_OWO_LINE,
        }),
        _ => None,
    }
}

/// Renders the local `owo ui maker` HTML shell with the normalized theme preset, optional
/// validated subpath, and optional loopback hex session token (omitted on `owo-ui://`).
pub fn render_index_html(
    theme_preset: &str,
    subpath: Option<&str>,
    loopback_token: Option<&str>,
) -> Result<String, String> {
    let theme = normalize_theme_preset(theme_preset).unwrap_or("owo_brass");
    let scheme = theme_color_scheme(theme);
    let active_subpath = match subpath {
        Some(raw) => {
            let valid = validate_subpath(raw)?;
            let lowered = valid.to_ascii_lowercase();
            match lowered.as_str() {
                "health" => "health",
                "runs" => "runs",
                "config" => "config",
                "approvals" => "approvals",
                _ => {
                    return Err(format!(
                        "unknown maker ui subpath '{raw}' (expected one of: health, runs, config, approvals)"
                    ));
                }
            }
        }
        None => "health",
    };

    let token_value = match loopback_token {
        Some(tok)
            if (32..=128).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            tok
        }
        Some(_) => {
            return Err(
                "invalid loopback session token (expected 32..=128 ASCII hex chars)".to_owned(),
            );
        }
        None => "",
    };

    let html = INDEX_HTML
        .replace(
            r#"data-owo-theme="owo_brass""#,
            &format!(r#"data-owo-theme="{theme}""#),
        )
        .replace(
            r#"data-owo-subpath="health""#,
            &format!(r#"data-owo-subpath="{active_subpath}""#),
        )
        .replace(
            r#"<meta name="color-scheme" content="dark">"#,
            &format!(r#"<meta name="color-scheme" content="{scheme}">"#),
        )
        .replace(
            r#"<meta name="owo-token" content="">"#,
            &format!(r#"<meta name="owo-token" content="{token_value}">"#),
        );
    Ok(html)
}

/// Returns the combined byte size of the self-hosted `.owo-spec/ui-kit/fonts/` files.
#[must_use]
pub const fn self_hosted_font_bytes() -> usize {
    FONT_SPACE_GROTESK.len() + FONT_JETBRAINS_MONO.len()
}
