//! Integration tests for `owo-maker-ui` embedded zero-network WebView assets and strict CSP.

use owo_maker_ui::{
    CANONICAL_SUBPATHS, CANONICAL_THEME_PRESETS, MAX_SELF_HOSTED_FONT_BYTES, STRICT_CSP,
    SURFACE_ID, embedded_asset, normalize_theme_preset, render_index_html, self_hosted_font_bytes,
    theme_color_scheme, validate_subpath,
};

#[test]
fn strict_csp_matches_spec_verbatim() {
    assert_eq!(SURFACE_ID, "maker");
    assert_eq!(
        STRICT_CSP,
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    );
}

#[test]
fn embedded_assets_are_non_empty_and_zero_external_urls() {
    let paths = [
        "/index.html",
        "/maker.css",
        "/maker.js",
        "/tokens/tokens.css",
        "/themes/themes.css",
        "/themes/themes.json",
        "/ui-kit/owo-ui.css",
        "/ui-kit/owo-ui.js",
        "/ui-kit/fonts/sub-SpaceGrotesk-700.woff2",
        "/ui-kit/fonts/sub-JetBrainsMono-400.woff2",
        "/icons/owo-maker.svg",
    ];

    for path in paths {
        let asset = embedded_asset(path);
        assert!(asset.is_some(), "missing embedded asset {path}");
        if let Some(a) = asset {
            assert!(!a.bytes.is_empty(), "empty embedded asset {path}");
            if path == "/index.html" {
                let text = String::from_utf8_lossy(a.bytes);
                assert!(
                    text.contains("./icons/owo-maker.svg"),
                    "index.html must reference canonical ./icons/owo-maker.svg"
                );
                assert!(
                    !text.contains("owo-line.svg"),
                    "index.html must not reference placeholder owo-line.svg"
                );
            }
            if matches!(path, "/index.html" | "/maker.css" | "/maker.js") {
                let text = String::from_utf8_lossy(a.bytes);
                assert!(
                    !text.contains("http://") && !text.contains("https://"),
                    "external URL found in {path}"
                );
            } else if path.ends_with(".css") || path.ends_with(".js") {
                let text = String::from_utf8_lossy(a.bytes);
                assert!(
                    !text.contains("url(http")
                        && !text.contains("url(\"http")
                        && !text.contains("url('http")
                        && !text.contains("@import"),
                    "external CSS/JS fetch found in {path}"
                );
            }
        }
    }

    assert!(embedded_asset("/icons/owo-line.svg").is_none());
    assert!(embedded_asset("/../etc/passwd").is_none());
    assert!(embedded_asset("/unknown.js").is_none());
    assert!(self_hosted_font_bytes() <= MAX_SELF_HOSTED_FONT_BYTES);
}

#[test]
fn theme_presets_and_subpaths_validate_fail_closed() {
    for preset in CANONICAL_THEME_PRESETS {
        assert_eq!(normalize_theme_preset(preset), Some(preset));
    }
    assert_eq!(normalize_theme_preset("owo-brass"), Some("owo_brass"));
    assert_eq!(
        normalize_theme_preset("mono-light"),
        Some("monochrome_light")
    );
    assert_eq!(normalize_theme_preset("unknown"), None);
    assert_eq!(theme_color_scheme("slate_light"), "light");
    assert_eq!(theme_color_scheme("owo_brass"), "dark");

    assert_eq!(CANONICAL_SUBPATHS, ["runs", "health", "config"]);
    for sub in CANONICAL_SUBPATHS {
        assert_eq!(validate_subpath(sub), Ok(sub));
    }
    assert!(validate_subpath("").is_err());
    assert!(validate_subpath("../etc").is_err());
    assert!(validate_subpath("health/..").is_err());
    assert!(validate_subpath("-leading-dash").is_err());
    assert!(validate_subpath("a%20b").is_err());
}

#[test]
fn render_index_html_injects_theme_subpath_and_loopback_token_safely() {
    let default_html = render_index_html("nord", None, None);
    assert!(default_html.is_ok());
    if let Ok(html) = default_html {
        assert!(html.contains(r#"data-owo-theme="nord""#));
        assert!(html.contains(r#"data-owo-subpath="runs""#));
        assert!(html.contains(r#"<meta name="color-scheme" content="dark">"#));
        assert!(html.contains(r#"<meta name="owo-token" content="">"#));
    }

    let mux_html = render_index_html("nord", Some("health"), None);
    assert!(mux_html.is_ok());
    if let Ok(html) = mux_html {
        assert!(html.contains(r#"data-owo-theme="nord""#));
        assert!(html.contains(r#"data-owo-subpath="health""#));
        assert!(html.contains(r#"<meta name="color-scheme" content="dark">"#));
        assert!(html.contains(r#"<meta name="owo-token" content="">"#));
    }

    let token = "0123456789abcdef0123456789abcdef";
    let browser_html = render_index_html("slate_light", Some("config"), Some(token));
    assert!(browser_html.is_ok());
    if let Ok(html) = browser_html {
        assert!(html.contains(r#"data-owo-theme="slate_light""#));
        assert!(html.contains(r#"data-owo-subpath="config""#));
        assert!(html.contains(r#"<meta name="color-scheme" content="light">"#));
        assert!(html.contains(&format!(r#"<meta name="owo-token" content="{token}">"#)));
    }

    assert!(render_index_html("owo_brass", Some("approvals"), None).is_err());
    assert!(render_index_html("owo_brass", Some("../escape"), None).is_err());
    assert!(render_index_html("owo_brass", Some("unknown-tab"), None).is_err());
    assert!(render_index_html("owo_brass", None, Some("not-hex!")).is_err());
}

#[test]
fn ui_standardization_assets_have_3tab_embedded_chrome_and_zero_hardcoded_hexes() {
    let html_asset = embedded_asset("/index.html");
    assert!(html_asset.is_some());
    if let Some(asset) = html_asset {
        let html = String::from_utf8_lossy(asset.bytes);
        assert!(
            html.contains(r#"<link rel="icon" href="./icons/owo-maker.svg" type="image/svg+xml">"#),
            "index.html must declare SVG favicon to eliminate /favicon.ico 404s"
        );
        assert!(
            html.contains(r#"class="owo-product-badge""#),
            "index.html must include canonical top-right .owo-product-badge"
        );
        assert!(
            html.contains(r#"data-owo-subpath="runs""#),
            "index.html must default to Runs landing tab"
        );
        let runs_pos = html.find(r#"data-section="runs""#);
        let health_pos = html.find(r#"data-section="health""#);
        let config_pos = html.find(r#"data-section="config""#);
        assert!(
            matches!((runs_pos, health_pos, config_pos), (Some(r), Some(h), Some(c)) if r < h && h < c),
            "index.html must render 3 tabs in Runs / Health / Config order"
        );
        assert!(
            !html.contains(r#"data-section="approvals""#) && !html.contains("nav-approvals-count"),
            "local Approvals tab must be removed (approvals live in OwO Control)"
        );
        assert!(
            !html.contains("maker-theme-select"),
            "redundant theme switcher must be removed (themes live in OwO Control)"
        );
        assert!(
            !html.contains(r#"alt="OwO Maker""#),
            "decorative brand icon must use empty alt to avoid duplicate screen-reader announcement"
        );
        assert!(
            !html.contains("maker-local-pill"),
            "redundant static #maker-local-pill must be removed from topbar"
        );
    }

    let css_asset = embedded_asset("/maker.css");
    assert!(css_asset.is_some());
    if let Some(asset) = css_asset {
        let css = String::from_utf8_lossy(asset.bytes);
        assert!(
            css.contains(r#"html[data-owo-embedded="true"] .owo-topbar"#),
            "maker.css must hide .owo-topbar under [data-owo-embedded=\"true\"]"
        );
        assert!(
            css.contains(r#"html[data-owo-embedded="true"] .owo-sidebar"#),
            "maker.css must collapse .owo-sidebar into 32px inline sub-nav under [data-owo-embedded=\"true\"]"
        );
        // Zero hardcoded hex color literals anywhere in maker.css.
        let has_hex = css.as_bytes().windows(4).any(|w| {
            w[0] == b'#'
                && w[1].is_ascii_hexdigit()
                && w[2].is_ascii_hexdigit()
                && w[3].is_ascii_hexdigit()
        });
        assert!(
            !has_hex,
            "maker.css must contain zero hardcoded hex colors (inherit host theme tokens)"
        );
    }

    let kit_css = embedded_asset("/ui-kit/owo-ui.css");
    assert!(kit_css.is_some());
    if let Some(asset) = kit_css {
        let text = String::from_utf8_lossy(asset.bytes);
        assert!(
            text.contains(".owo-product-badge"),
            "synced owo-ui.css must include UI-KIT-01 .owo-product-badge"
        );
    }

    let kit_js = embedded_asset("/ui-kit/owo-ui.js");
    assert!(kit_js.is_some());
    if let Some(asset) = kit_js {
        let text = String::from_utf8_lossy(asset.bytes);
        assert!(
            text.contains("mountProductBadge"),
            "synced owo-ui.js must include UI-KIT-01 mountProductBadge"
        );
    }
}
