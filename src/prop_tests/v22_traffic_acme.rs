//! v2.2 hardening sprint property tests, bug regressions, and release microbenchmarks
//! for CORS, ACME v2, and distributed UDP gossip rate limiting (`RGL1`).
//!
//! Run benchmarks:
//! `cargo test --release --locked --lib prop_tests::v22_traffic_acme::bench_ -- --ignored --nocapture --test-threads=1`

use crate::{
    acme::{
        AcmeConfig, AcmeState, ChallengeType, build_bootstrap_certificate, cert_needs_renewal_at,
        domain_dir_name, ecdsa_der_to_jws_rs, load_or_create_account_key, validate_acme_domain,
        validate_acme_token, validate_acme_url,
    },
    cors::{CorsPolicy, append_vary_dedup},
    defense::gossip::{derive_canary_key, derive_gossip_key},
    prop_tests::{Rng, cases, forall},
    script::RequestData,
    traffic::{
        Key, Limiter, Policy as TrafficPolicy, Rate, RateScope,
        gossip::{
            PendingRateDeltas, RateDecodeError, RateGossipDelta, decode_rate_packet,
            derive_rate_limit_gossip_key, encode_rate_packet,
        },
    },
};
use http::{HeaderMap, HeaderValue, Method, header};
use std::{
    collections::BTreeMap,
    hint::black_box,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

// ===========================================================================
// Property Tests (one explicit shrinking property test per fixed bug)
// ===========================================================================

#[test]
fn prop_cors_wildcard_no_smuggling() {
    let policy = CorsPolicy {
        allow_origins: vec![
            "https://*.example.com".into(),
            "https://*.port.other.test:8443".into(),
        ],
        allow_methods: vec!["GET".into(), "POST".into()],
        allow_credentials: true,
        ..Default::default()
    };
    let compiled = policy.compile().unwrap();

    // Static invalid wildcard patterns must fail validate().
    for bad in [
        "https://*.",
        "https://*.com",
        "https://*..example.com",
        "https://a.*.example.com",
        "https://*.example.com/path",
        "https://*.example.com?q=1",
        "https://*.example.com#frag",
        "https://u@*.example.com",
        "https://*.example.com:0",
        "https://*.example.com:99999",
    ] {
        let p = CorsPolicy {
            allow_origins: vec![bad.into()],
            ..Default::default()
        };
        assert!(
            p.validate().is_err(),
            "pattern `{bad}` must fail validate()"
        );
    }

    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const SMUGGLE: &[&str] = &[
        "@", "?", "#", "/", "\\", ":", "..", " ", "\r", "\n", "\t", "%2f",
    ];
    forall(
        "cors_wildcard_no_smuggling",
        cases(512),
        |rng: &mut Rng| {
            let lbl1 = rng.ascii_string(ALNUM, 1, 10);
            let lbl2 = rng.ascii_string(ALNUM, 1, 10);
            let tok = (*rng.pick(SMUGGLE)).to_owned();
            (lbl1, lbl2, tok)
        },
        |(l1, l2, tok)| {
            // Valid subdomains (including mixed case) MUST match both policy & compiled.
            let ok = format!("https://{l1}.{l2}.example.com");
            let ok_upper = format!("HTTPS://{}.{}.EXAMPLE.COM", l1.to_uppercase(), l2);
            if policy.match_origin(&ok) != Some(ok.as_str())
                || compiled.match_origin(&ok) != Some(ok.as_str())
                || policy.match_origin(&ok_upper) != Some(ok_upper.as_str())
                || compiled.match_origin(&ok_upper) != Some(ok_upper.as_str())
            {
                return Err(format!("valid subdomain rejected: {ok}"));
            }
            let ok_port = format!("https://{l1}.port.other.test:8443");
            if compiled.match_origin(&ok_port) != Some(ok_port.as_str()) {
                return Err(format!("valid port wildcard rejected: {ok_port}"));
            }

            // Adversarial smuggling payloads MUST ALL be rejected!
            let bad_origins = [
                format!("https://{l1}{tok}{l2}.example.com"),
                format!("https://{l1}.example.com{tok}x"),
                format!("https://{l1}.example.com:8443"),
                format!("https://{l1}.port.other.test"),
                format!("https://{l1}.port.other.test:9443"),
                format!("http://{l1}.example.com"),
                format!("https://-{l1}.example.com"),
                format!("https://{l1}-.example.com"),
                format!("https://.{l1}.example.com"),
                "https://example.com".to_owned(),
                "https://notexample.com".to_owned(),
            ];
            for bad in &bad_origins {
                if policy.match_origin(bad).is_some() || compiled.match_origin(bad).is_some() {
                    return Err(format!("smuggling origin accepted: `{bad}`"));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_cors_credentials_wildcard_safety() {
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    forall(
        "cors_credentials_wildcard_safety",
        cases(256),
        |rng: &mut Rng| {
            let host = format!("{}.evil.test", rng.ascii_string(ALNUM, 1, 12));
            let kind = rng.next_usize(4);
            (host, kind)
        },
        |(host, kind)| {
            let mut p = CorsPolicy {
                allow_origins: vec!["https://trusted.example.com".into()],
                allow_methods: vec!["GET".into()],
                allow_headers: vec!["X-Ok".into()],
                expose_headers: vec!["X-Out".into()],
                allow_credentials: true,
                max_age: Some(60),
                ..Default::default()
            };
            match *kind {
                0 => p.allow_origins = vec!["*".into()],
                1 => p.allow_methods = vec!["*".into()],
                2 => p.allow_headers = vec!["*".into()],
                _ => p.expose_headers = vec!["*".into()],
            }
            if p.validate().is_ok() {
                return Err(format!(
                    "allow_credentials=true with wildcard kind={kind} passed validate()"
                ));
            }
            // Defense-in-depth even when validate() is bypassed!
            let evil = format!("https://{host}");
            if *kind == 0 {
                if p.match_origin(&evil).is_some() {
                    return Err(format!("unvalidated `*`+creds reflected `{evil}`"));
                }
                let resp = p.response_headers(Some(&evil));
                if resp
                    .iter()
                    .any(|(k, _)| k == header::ACCESS_CONTROL_ALLOW_ORIGIN)
                {
                    return Err("emitted ACAO for unlisted origin under `*`+creds".into());
                }
            }
            if *kind == 1 {
                let mut h = HeaderMap::new();
                h.insert(
                    header::ORIGIN,
                    HeaderValue::from_static("https://trusted.example.com"),
                );
                h.insert(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("DELETE"),
                );
                let pre = p.evaluate_preflight(&Method::OPTIONS, &h).unwrap();
                if pre
                    .headers
                    .iter()
                    .any(|(k, _)| k == header::ACCESS_CONTROL_ALLOW_ORIGIN)
                {
                    return Err("unvalidated `*` allow_methods + creds granted DELETE".into());
                }
            }
            if *kind == 2 {
                let mut h = HeaderMap::new();
                h.insert(
                    header::ORIGIN,
                    HeaderValue::from_static("https://trusted.example.com"),
                );
                h.insert(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("GET"),
                );
                h.insert(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    HeaderValue::from_static("Authorization"),
                );
                let pre = p.evaluate_preflight(&Method::OPTIONS, &h).unwrap();
                if pre
                    .headers
                    .iter()
                    .any(|(k, _)| k == header::ACCESS_CONTROL_ALLOW_HEADERS)
                {
                    return Err("unvalidated `*` allow_headers + creds emitted ACAH".into());
                }
            }
            if *kind == 3 {
                let resp = p.response_headers(Some("https://trusted.example.com"));
                if resp
                    .iter()
                    .any(|(k, _)| k == header::ACCESS_CONTROL_EXPOSE_HEADERS)
                {
                    return Err("unvalidated `*` expose_headers + creds emitted ACEH".into());
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_cors_compiled_equivalence_preflight_and_vary_dedup() {
    const ORIGINS: &[&str] = &[
        "https://app.example.com",
        "HTTPS://APP.EXAMPLE.COM",
        "https://sub.corp.test",
        "https://evil.invalid",
        "http://[::1]:8080",
    ];
    forall(
        "cors_compiled_equivalence_and_vary",
        cases(256),
        |rng: &mut Rng| {
            let star_only = rng.bool();
            let creds = !star_only && rng.bool();
            let empty_hdrs = rng.bool();
            let orig_idx = rng.next_usize(ORIGINS.len() + 1);
            let vary_case = rng.next_usize(4);
            let flags = (u8::from(star_only) << 2) | (u8::from(creds) << 1) | u8::from(empty_hdrs);
            (flags, orig_idx, vary_case)
        },
        |&(flags, orig_idx, vary_case)| {
            let star_only = (flags & 4) != 0;
            let creds = (flags & 2) != 0;
            let empty_hdrs = (flags & 1) != 0;
            let p = CorsPolicy {
                allow_origins: if star_only {
                    vec!["*".into()]
                } else {
                    vec![
                        "https://app.example.com".into(),
                        "https://*.corp.test".into(),
                        "http://[::1]:8080".into(),
                    ]
                },
                allow_methods: vec!["GET".into(), "POST".into()],
                allow_headers: if empty_hdrs {
                    vec![]
                } else {
                    vec!["X-Api-Key".into()]
                },
                expose_headers: vec!["X-Trace".into()],
                allow_credentials: creds,
                max_age: Some(120),
                ..Default::default()
            };
            let compiled = p.compile().map_err(|e| format!("{e:#}"))?;
            let origin = ORIGINS.get(orig_idx).copied();

            // 1. Compiled === Policy origin equivalence
            if let Some(o) = origin
                && p.match_origin(o) != compiled.match_origin(o)
            {
                return Err(format!("compiled diverged from policy on `{o}`"));
            }

            // 2. Empty allow_headers NEVER reflects arbitrary Access-Control-Request-Headers
            if empty_hdrs {
                let mut req = HeaderMap::new();
                req.insert(
                    header::ORIGIN,
                    HeaderValue::from_static("https://app.example.com"),
                );
                req.insert(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("POST"),
                );
                req.insert(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    HeaderValue::from_static("Authorization, X-Admin"),
                );
                let mut out = HeaderMap::new();
                assert!(compiled.write_preflight(&Method::OPTIONS, &req, &mut out));
                if out.contains_key(header::ACCESS_CONTROL_ALLOW_HEADERS) {
                    return Err("empty allow_headers blindly reflected ACRH".into());
                }
            }
            // Non-UTF8 or invalid second Access-Control-Request-Headers line must deny preflight!
            {
                let mut bad_req = HeaderMap::new();
                bad_req.insert(
                    header::ORIGIN,
                    HeaderValue::from_static("https://app.example.com"),
                );
                bad_req.insert(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("POST"),
                );
                bad_req.append(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    HeaderValue::from_static("X-Api-Key"),
                );
                bad_req.append(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    HeaderValue::from_bytes(b"X-Bad-\xff").unwrap(),
                );
                let mut out = HeaderMap::new();
                assert!(compiled.write_preflight(&Method::OPTIONS, &bad_req, &mut out));
                if out.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
                    return Err("non-UTF8 second ACRH header was not rejected".into());
                }
                // Duplicate Origin or ACRM header smuggling must be treated as absent (not preflight)
                let mut dup_origin = HeaderMap::new();
                dup_origin.append(
                    header::ORIGIN,
                    HeaderValue::from_static("https://app.example.com"),
                );
                dup_origin.append(
                    header::ORIGIN,
                    HeaderValue::from_static("https://evil.invalid"),
                );
                dup_origin.insert(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("GET"),
                );
                assert!(crate::cors::single_header(&dup_origin, &header::ORIGIN).is_none());
                let mut dup_out = HeaderMap::new();
                if compiled.write_preflight(&Method::OPTIONS, &dup_origin, &mut dup_out) {
                    return Err("duplicate Origin header was accepted as preflight".into());
                }
                let mut dup_acrm = HeaderMap::new();
                dup_acrm.insert(
                    header::ORIGIN,
                    HeaderValue::from_static("https://app.example.com"),
                );
                dup_acrm.append(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("GET"),
                );
                dup_acrm.append(
                    header::ACCESS_CONTROL_REQUEST_METHOD,
                    HeaderValue::from_static("DELETE"),
                );
                let mut dup_m_out = HeaderMap::new();
                if compiled.write_preflight(&Method::OPTIONS, &dup_acrm, &mut dup_m_out) {
                    return Err("duplicate ACRM header was accepted as preflight".into());
                }
            }

            // 3. Vary: Origin completeness on non-static-* AND dedup against upstream Vary
            let mut resp = HeaderMap::new();
            match vary_case {
                1 => {
                    resp.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
                }
                2 => {
                    resp.insert(
                        header::VARY,
                        HeaderValue::from_static("Accept-Encoding, origin"),
                    );
                }
                3 => {
                    resp.insert(header::VARY, HeaderValue::from_static("*"));
                }
                _ => {}
            }
            compiled.apply_response_headers(origin, &mut resp);
            let vary_vals: Vec<&str> = resp
                .get_all(header::VARY)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            let origin_count: usize = vary_vals
                .iter()
                .flat_map(|s| s.split(','))
                .filter(|t| t.trim().eq_ignore_ascii_case("origin"))
                .count();
            let has_star = vary_vals
                .iter()
                .flat_map(|s| s.split(','))
                .any(|t| t.trim() == "*");
            if !star_only && origin_count == 0 && !has_star {
                return Err(format!(
                    "non-star policy omitted Vary: Origin for origin={origin:?}"
                ));
            }
            if origin_count > 1 || (has_star && origin_count > 0 && vary_case == 3) {
                return Err(format!("duplicate/redundant Vary: Origin: {vary_vals:?}"));
            }
            // Repeated dedup call must be idempotent
            append_vary_dedup(&mut resp, "Origin");
            let count2: usize = resp
                .get_all(header::VARY)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .filter(|t| t.trim().eq_ignore_ascii_case("origin"))
                .count();
            append_vary_dedup(&mut resp, "Origin");
            let count3: usize = resp
                .get_all(header::VARY)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .filter(|t| t.trim().eq_ignore_ascii_case("origin"))
                .count();
            if count3 != count2 || (!star_only && count2 != origin_count) {
                return Err("append_vary_dedup not idempotent".into());
            }
            Ok(())
        },
    );
}

#[test]
fn prop_acme_domain_token_path_and_flag_confinement() {
    for bad_dom in [
        "",
        ".",
        "..",
        "../etc",
        "a/b.com",
        "a\\b.com",
        "--help",
        "-flag.com",
        "*.com",
        "*.",
        "*..example.com",
        "a..example.com",
        "bad space.com",
        "evil.com;id",
        "foo\0.example.com",
        "-bad.example.com",
        "bad-.example.com",
    ] {
        assert!(
            validate_acme_domain(bad_dom).is_err(),
            "domain `{bad_dom}` must be rejected"
        );
        assert!(
            domain_dir_name(bad_dom).is_err(),
            "dir name for `{bad_dom}` must fail"
        );
    }
    for bad_tok in [
        "",
        "..",
        "../a",
        "a/b",
        "a\\b",
        "tok with space",
        "tok;id",
        "tok\0x",
        &"a".repeat(257),
    ] {
        assert!(
            validate_acme_token(bad_tok).is_err(),
            "token `{bad_tok}` must be rejected"
        );
    }

    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    forall(
        "acme_domain_dir_confinement",
        cases(256),
        |rng: &mut Rng| {
            let wild = rng.bool();
            let a = rng.ascii_string(ALNUM, 1, 12);
            let b = rng.ascii_string(ALNUM, 2, 8);
            (wild, a, b)
        },
        |(wild, a, b)| {
            let dom = if *wild {
                format!("*.{a}.{b}")
            } else {
                format!("{a}.{b}")
            };
            let dir = domain_dir_name(&dom).map_err(|e| format!("{e:#}"))?;
            if dir.contains("..")
                || dir.contains('/')
                || dir.contains('\\')
                || dir.contains('\0')
                || dir.starts_with('-')
                || dir.starts_with('.')
            {
                return Err(format!("unsafe dir name `{dir}` for `{dom}`"));
            }
            Ok(())
        },
    );
    let st = AcmeState::new();
    st.set_issued(
        "*.example.com",
        crate::acme::build_bootstrap_certificate("example.com").unwrap(),
    );
    assert!(st.lookup_issued("sub.example.com").is_some());
    assert!(
        st.lookup_issued(".example.com").is_none(),
        "empty leading label must not match wildcard issued cert"
    );
    assert!(
        st.lookup_issued("..example.com").is_none(),
        "empty leading label with double dot must not match wildcard issued cert"
    );
}

#[test]
fn prop_acme_url_ssrf_and_scheme_downgrade_blocked() {
    let https_dir = url::Url::parse("https://acme-v02.api.letsencrypt.org/directory").unwrap();
    // Same-origin & public HTTPS URLs allowed
    assert!(
        validate_acme_url(
            &https_dir,
            "https://acme-v02.api.letsencrypt.org/acme/new-order"
        )
        .is_ok()
    );
    assert!(validate_acme_url(&https_dir, "https://cdn.letsencrypt.org/cert/1").is_ok());
    // Local HTTP mock server allows same-origin HTTP
    let local_dir = url::Url::parse("http://127.0.0.1:14000/directory").unwrap();
    assert!(validate_acme_url(&local_dir, "http://127.0.0.1:14000/order/1").is_ok());
    // Local mock server still blocks cross-origin IMDS/private hosts!
    assert!(validate_acme_url(&local_dir, "http://169.254.169.254/latest/meta-data").is_err());

    forall(
        "acme_ssrf_blocked",
        cases(256),
        |rng: &mut Rng| {
            let a = rng.range_u64(0, 255) as u8;
            let b = rng.range_u64(0, 255) as u8;
            let kind = rng.next_usize(11);
            (a, b, kind)
        },
        |&(a, b, kind)| {
            let bad = match kind {
                0 => "http://acme-v02.api.letsencrypt.org/acme/new-nonce".to_owned(), // downgrade
                1 => format!("https://127.0.{a}.{b}/admin"),
                2 => format!("https://169.254.{a}.{b}/latest/meta-data"),
                3 => format!("https://10.{a}.{b}.1/internal"),
                4 => format!("https://192.168.{a}.{b}/internal"),
                5 => format!("https://172.{}.{a}.1/internal", 16 + (b % 16)),
                6 => "https://[::1]:9090/admin".to_owned(),
                7 => "https://[::ffff:169.254.169.254]/meta".to_owned(),
                8 => "https://[fe80::1]/link".to_owned(),
                9 => "https://metadata.google.internal/computeMetadata/v1/".to_owned(),
                _ => "https://user:pass@acme-v02.api.letsencrypt.org/order".to_owned(),
            };
            if validate_acme_url(&https_dir, &bad).is_ok() {
                return Err(format!("SSRF/downgrade URL allowed: `{bad}`"));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_acme_fast_skip_linearizable_concurrent() {
    let state = AcmeState::new();
    let stop = Arc::new(AtomicBool::new(false));
    let cert = build_bootstrap_certificate("pin.example.test").unwrap();

    // Pin token A & domain A active for the entire duration while another thread churns token B & domain B.
    state.set_http01("pinned-token-a".into(), "ka-a".into());
    state.set_tls_alpn01("PIN.EXAMPLE.TEST.", cert.clone());

    std::thread::scope(|s| {
        let st_w = state.clone();
        let stop_w = stop.clone();
        let cert_w = cert.clone();
        let writer = s.spawn(move || {
            for i in 0..2_000usize {
                let tok = format!("ephemeral-tok-{i}");
                let dom = format!("tmp-{i}.example.test");
                st_w.set_http01(tok.clone(), "ka-tmp".into());
                st_w.set_tls_alpn01(&dom, cert_w.clone());
                st_w.clear_http01(&tok);
                st_w.clear_tls_alpn01(&dom);
            }
            stop_w.store(true, Ordering::Release);
        });
        for _ in 0..4 {
            let st_r = state.clone();
            let stop_r = stop.clone();
            s.spawn(move || {
                while !stop_r.load(Ordering::Acquire) {
                    assert_eq!(
                        st_r.lookup_http01("pinned-token-a").as_deref(),
                        Some("ka-a")
                    );
                    assert!(st_r.lookup_tls_alpn01("pin.example.test").is_some());
                }
            });
        }
        writer.join().unwrap();
    });

    // After clearing pinned entries, fast-skip counters MUST return to 0!
    state.clear_http01("pinned-token-a");
    state.clear_tls_alpn01("pin.example.test");
    assert!(!state.has_active_http01());
    assert!(!state.has_active_alpn01());
    assert!(state.lookup_http01("pinned-token-a").is_none());
    assert!(state.lookup_tls_alpn01("pin.example.test").is_none());
}

#[test]
fn prop_acme_es256_jws_fixed_64b_padding() {
    use openssl::{bn::BigNum, ecdsa::EcdsaSig};
    forall(
        "acme_es256_jws_rs_64b",
        cases(256),
        |rng: &mut Rng| {
            // Test leading zero bytes (len 1..=32) AND high MSB (>= 0x80 -> 33-byte DER int!)
            let r_len = rng.range_usize(1, 32);
            let s_len = rng.range_usize(1, 32);
            let mut r = rng.bytes(r_len, r_len);
            let mut s = rng.bytes(s_len, s_len);
            r[0] |= if rng.bool() { 0x80 } else { 0x01 };
            s[0] |= if rng.bool() { 0x80 } else { 0x01 };
            (r, s)
        },
        |(r_bytes, s_bytes)| {
            let r_bn = BigNum::from_slice(r_bytes).unwrap();
            let s_bn = BigNum::from_slice(s_bytes).unwrap();
            let der = EcdsaSig::from_private_components(r_bn, s_bn)
                .unwrap()
                .to_der()
                .unwrap();
            let raw = ecdsa_der_to_jws_rs(&der).map_err(|e| format!("{e:#}"))?;
            let mut expected = [0u8; 64];
            expected[32 - r_bytes.len()..32].copy_from_slice(r_bytes);
            expected[64 - s_bytes.len()..64].copy_from_slice(s_bytes);
            if raw != expected {
                return Err(format!(
                    "JWS r||s mismatch: r_len={}, s_len={}",
                    r_bytes.len(),
                    s_bytes.len()
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_acme_renewal_threshold_and_private_key_mode() {
    forall(
        "acme_adaptive_renewal_window",
        cases(512),
        |rng: &mut Rng| {
            let nb = rng.range_u64(1_700_000_000, 1_800_000_000);
            let life_secs = rng.range_u64(60, 365 * 86_400);
            let offset = rng.range_u64(0, life_secs + 3600);
            (nb, life_secs, offset)
        },
        |&(nb_u, life_u, offset_u)| {
            let (nb, life, offset) = (nb_u as i64, life_u as i64, offset_u as i64);
            let na = nb + life;
            // Freshly issued cert (now == nb) must NEVER trigger immediate renewal (fixes 7d cert loop!)
            if cert_needs_renewal_at(nb, na, nb) {
                return Err(format!(
                    "fresh cert (life={life}s) immediately triggered renewal"
                ));
            }
            // Expired cert (now >= na) must ALWAYS renew
            if !cert_needs_renewal_at(nb, na, na) {
                return Err("expired cert did not trigger renewal".into());
            }
            // Threshold check: min(30d, life/3)
            let now = nb + offset;
            let want = now >= na || (na - now) < (30 * 86_400i64).min(life / 3);
            if cert_needs_renewal_at(nb, na, now) != want {
                return Err(format!("mismatch at life={life}, offset={offset}"));
            }
            Ok(())
        },
    );

    // Private account key permissions (0600) & non-P256 key rejection + dns_webhook validation
    let dir = tempfile::tempdir().unwrap();
    let key = load_or_create_account_key(dir.path()).unwrap();
    assert!(key.ec_key().is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("account.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "account.pem must be created atomically with 0600"
        );
    }
    let bad_cfg = AcmeConfig {
        challenge: ChallengeType::Dns01,
        dns_webhook: Some("ftp://evil.test/hook".into()),
        ..Default::default()
    };
    assert!(bad_cfg.validate().is_err());
}

#[test]
fn prop_rgl1_packet_framing_seq_nonzero_domain_separation_and_bounds() {
    #[derive(Clone, Debug)]
    struct PktCase {
        master: Vec<u8>,
        origin: u64,
        seq: u64,
        entries: Vec<RateGossipDelta>,
    }
    impl crate::prop_tests::Shrink for PktCase {
        fn shrink(&self) -> Vec<Self> {
            let mut out = Vec::new();
            if self.entries.len() > 1 {
                let mut c = self.clone();
                c.entries.truncate(1);
                out.push(c);
            }
            out
        }
    }
    forall(
        "rgl1_packet_invariants",
        cases(256),
        |rng: &mut Rng| {
            let mut master = vec![0u8; 32];
            for b in &mut master {
                *b = rng.next_u64() as u8;
            }
            let n = rng.range_usize(1, 32);
            let entries: Vec<RateGossipDelta> = (0..n)
                .map(|_| RateGossipDelta {
                    key: (rng.next_u64(), rng.next_u64()),
                    hits: rng.range_u64(1, 1_000_000) as u32,
                    per_second: rng.range_u64(1, 1_000_000) as u32,
                    burst: rng.range_u64(1, 1_000_000) as u32,
                })
                .collect();
            let origin = rng.range_u64(1, u64::MAX - 1);
            let seq = rng.range_u64(1, u64::MAX);
            PktCase {
                master,
                origin,
                seq,
                entries,
            }
        },
        |case| {
            let (master_vec, origin, seq, entries) =
                (&case.master, &case.origin, &case.seq, &case.entries);
            let master: [u8; 32] = master_vec.as_slice().try_into().unwrap();
            let rate_k = derive_rate_limit_gossip_key(&master);
            let taint_k = derive_gossip_key(&master);
            let canary_k = derive_canary_key(&master);
            if rate_k == taint_k || rate_k == canary_k || taint_k == canary_k {
                return Err("HMAC domain separation failed".into());
            }
            let now = 1_750_000_000u64;
            let pkt = encode_rate_packet(&rate_k, *origin, *seq, now, entries);
            if pkt.len() != 30 + entries.len() * 28 + 32 || pkt.len() > 958 {
                return Err(format!("unexpected packet len {}", pkt.len()));
            }
            let dec = decode_rate_packet(&rate_k, origin.wrapping_add(1), now + 60, &pkt)
                .map_err(|e| format!("valid decode failed: {e:?}"))?;
            if dec.entries != *entries || dec.seq != *seq || dec.origin_id != *origin {
                return Err("roundtrip mismatch".into());
            }
            // Cross-protocol key must fail MAC
            if decode_rate_packet(&taint_k, origin.wrapping_add(1), now, &pkt)
                != Err(RateDecodeError::InvalidMac)
            {
                return Err("taint key validated RGL1 packet".into());
            }
            // Stale timestamp (>60s) rejected
            if decode_rate_packet(&rate_k, origin.wrapping_add(1), now + 61, &pkt)
                != Err(RateDecodeError::StaleTimestamp)
            {
                return Err("stale timestamp accepted".into());
            }
            // seq == 0 must not encode and must decode as Malformed even with valid MAC!
            if !encode_rate_packet(&rate_k, *origin, 0, now, entries).is_empty() {
                return Err("encode accepted seq==0".into());
            }
            if !encode_rate_packet(&rate_k, *origin, 1, now, &[]).is_empty() {
                return Err("encode accepted empty entries".into());
            }
            let mut zero_seq = pkt.clone();
            zero_seq[20..28].copy_from_slice(&0u64.to_be_bytes());
            let body_len = zero_seq.len() - 32;
            let mac = crate::defense::gossip::hmac_sha256(&rate_k, &zero_seq[..body_len]);
            zero_seq[body_len..].copy_from_slice(&mac);
            if decode_rate_packet(&rate_k, origin.wrapping_add(1), now, &zero_seq)
                != Err(RateDecodeError::Malformed)
            {
                return Err("decode accepted seq==0".into());
            }
            // Out-of-bounds burst (>1_000_000) with valid MAC must be rejected as Malformed!
            let mut poison = pkt;
            poison[30 + 24..30 + 28].copy_from_slice(&u32::MAX.to_be_bytes());
            let mac2 = crate::defense::gossip::hmac_sha256(&rate_k, &poison[..body_len]);
            poison[body_len..].copy_from_slice(&mac2);
            if decode_rate_packet(&rate_k, origin.wrapping_add(1), now, &poison)
                != Err(RateDecodeError::Malformed)
            {
                return Err("decode accepted out-of-bounds burst=u32::MAX".into());
            }
            Ok(())
        },
    );
}

#[test]
fn prop_rgl1_remote_hits_no_parameter_poisoning_and_conservation() {
    forall(
        "rgl1_no_parameter_poisoning",
        cases(256),
        |rng: &mut Rng| {
            let local_rps = rng.range_u64(1, 5) as u32;
            let local_burst = rng.range_u64(1, 5) as u32;
            let remote_rps = if rng.bool() {
                u32::MAX
            } else {
                rng.range_u64(1, 5_000_000) as u32
            };
            let remote_burst = if rng.bool() {
                u32::MAX
            } else {
                rng.range_u64(1, 5_000_000) as u32
            };
            let remote_hits = rng.range_u64(1, 100) as u32;
            (
                (local_rps, local_burst),
                (remote_rps, remote_burst, remote_hits),
            )
        },
        |&((local_rps, local_burst), (remote_rps, remote_burst, remote_hits))| {
            let limiter = Arc::new(Limiter::default());
            limiter.set_capacity(64);
            let rate = Rate {
                per_second: local_rps,
                burst: local_burst,
                key: Key::Ip,
                scope: RateScope::Gossip,
            };
            let policy = TrafficPolicy {
                rate: Some(rate.clone()),
                concurrency: None,
                external_rate: None,
            };
            let claims = BTreeMap::new();
            let req = RequestData {
                remote_addr: "198.51.100.9".into(),
                ..Default::default()
            };
            // Exhaust local bucket completely
            for _ in 0..local_burst {
                limiter
                    .acquire("r", &policy, &req, &claims)
                    .map_err(|s| format!("unexpected {s}"))?;
            }
            if limiter.acquire("r", &policy, &req, &claims).err() != Some(429) {
                return Err("bucket not exhausted before remote hit".into());
            }
            // Rogue remote peer sends inflated per_second=u32::MAX, burst=u32::MAX!
            let key = limiter.gossip_bucket_key("r", &rate, "198.51.100.9");
            limiter.apply_remote_hits(key, remote_hits, remote_rps, remote_burst);
            // Bucket MUST STILL reject with 429 (remote hit must NEVER inflate/refill local bucket!)
            if limiter.acquire("r", &policy, &req, &claims).err() != Some(429) {
                return Err(format!(
                    "remote poisoning refilled exhausted bucket (rem_rps={remote_rps}, rem_burst={remote_burst})"
                ));
            }
            let (total, cap) = limiter.observation();
            if total > cap {
                return Err(format!("capacity exceeded: {total} > {cap}"));
            }
            Ok(())
        },
    );

    // Regression (#28.1 / INV-08): drained & partially-drained buckets + elapsed time +
    // apply_remote_hits must refill using authoritative local (rps, burst) and advance `touched`
    // so remote hits are NOT swallowed on the subsequent local acquire().
    for pre_consume in [10u32, 8u32] {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(64);
        let rate = Rate {
            per_second: 100,
            burst: 10,
            key: Key::Ip,
            scope: RateScope::Gossip,
        };
        let policy = TrafficPolicy {
            rate: Some(rate.clone()),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let req = RequestData {
            remote_addr: "198.51.100.44".into(),
            ..Default::default()
        };
        for _ in 0..pre_consume {
            limiter.acquire("r", &policy, &req, &claims).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(70));
        let key = limiter.gossip_bucket_key("r", &rate, "198.51.100.44");
        // 10 remote hits >= (2 remaining + ~7 refilled) => bucket must be at 0 with touched=now!
        limiter.apply_remote_hits(key, 10, u32::MAX, u32::MAX);
        assert_eq!(
            limiter.acquire("r", &policy, &req, &claims).err(),
            Some(429),
            "apply_remote_hits must advance touched so remote hits are not erased by stale refill (pre_consume={pre_consume})"
        );
    }
}

#[test]
fn prop_rgl1_sharded_pending_conservation_bounded_and_deterministic_key() {
    // 1. Concurrent 8-thread conservation across shared hot keys + concurrent drain_batches
    let pending = Arc::new(PendingRateDeltas::default());
    let done = Arc::new(AtomicBool::new(false));
    let threads = 8usize;
    let hits_per_thread = 10_000usize;
    let drained_sum = std::thread::scope(|s| {
        let p_d = pending.clone();
        let done_d = done.clone();
        let drainer = s.spawn(move || {
            let mut sum = 0u64;
            while !done_d.load(Ordering::Acquire) {
                for b in p_d.drain_batches() {
                    for d in b {
                        sum += u64::from(d.hits);
                    }
                }
                std::thread::yield_now();
            }
            for b in p_d.drain_batches() {
                for d in b {
                    sum += u64::from(d.hits);
                }
            }
            sum
        });
        let producers: Vec<_> = (0..threads)
            .map(|tid| {
                let p = pending.clone();
                s.spawn(move || {
                    for i in 0..hits_per_thread {
                        let k = if i & 1 == 0 {
                            (0xAAAA, 0xBBBB)
                        } else {
                            (tid as u64, (i & 7) as u64)
                        };
                        p.record_hit(k, 1000, 1000);
                    }
                })
            })
            .collect();
        for h in producers {
            h.join().unwrap();
        }
        done.store(true, Ordering::Release);
        drainer.join().unwrap()
    });
    // Final drain after all producers joined
    let mut total = drained_sum;
    for b in pending.drain_batches() {
        for d in b {
            total += u64::from(d.hits);
        }
    }
    assert_eq!(
        total,
        (threads * hits_per_thread) as u64,
        "zero lost deltas on sharded drain"
    );

    // 2. Bounded cap under 10,000-key cardinality flood (<= 4096 keys!)
    let flood = PendingRateDeltas::default();
    for i in 0..10_000u64 {
        flood.record_hit((i, i ^ 0x5555), 100, 100);
    }
    let key_count: usize = flood.drain_batches().iter().map(Vec::len).sum();
    assert_eq!(
        key_count, 4096,
        "PendingRateDeltas must strictly cap at 4096 keys"
    );

    // 3. Deterministic cross-replica & injective bucket key (no NUL ambiguity)
    let lim_a = Limiter::default();
    let lim_b = Limiter::default();
    let secret = [0x77u8; 16];
    lim_a.set_gossip_key(secret);
    lim_b.set_gossip_key(secret);
    let r1 = Rate {
        per_second: 100,
        burst: 200,
        key: Key::Header("x-id".into()),
        scope: RateScope::Gossip,
    };
    let r2 = Rate {
        per_second: 100,
        burst: 200,
        key: Key::Header("x-id\0v".into()),
        scope: RateScope::Gossip,
    };
    assert_eq!(
        lim_a.gossip_bucket_key("route", &r1, "val"),
        lim_b.gossip_bucket_key("route", &r1, "val")
    );
    assert_ne!(
        lim_a.gossip_bucket_key("route\0a", &r1, "b"),
        lim_a.gossip_bucket_key("route", &r1, "a\0b")
    );
    assert_ne!(
        lim_a.gossip_bucket_key("route", &r1, "v"),
        lim_a.gossip_bucket_key("route", &r2, "")
    );
    // 4. Multi-tenant K8s gossip key isolation (`tenant:{name}\0{route}` never collides across tenants)
    assert_ne!(
        lim_a.gossip_bucket_key("tenant:alpha\0api", &r1, "1.2.3.4"),
        lim_a.gossip_bucket_key("tenant:beta\0api", &r1, "1.2.3.4")
    );
    assert_eq!(
        lim_a.gossip_bucket_key("tenant:alpha\0api", &r1, "1.2.3.4"),
        lim_b.gossip_bucket_key("tenant:alpha\0api", &r1, "1.2.3.4")
    );
}

// ===========================================================================
// Round-2 Deep Hardening Property & Regression Tests
// ===========================================================================

#[test]
fn prop_r2_cors_ipv6_default_port_and_tchar_acrh_hardening() {
    // 1. IPv6 canonicalization & zone-id rejection
    let v6_policy = CorsPolicy {
        allow_origins: vec![
            "http://[::1]:8080".into(),
            "https://[2001:db8::1]".into(),
            "http://[::1]:80".into(),
        ],
        allow_methods: vec!["GET".into(), "POST".into()],
        allow_credentials: true,
        ..Default::default()
    };
    let v6_compiled = v6_policy.compile().unwrap();
    for (orig, want) in [
        ("http://[0:0::1]:8080", true),
        (
            "http://[0000:0000:0000:0000:0000:0000:0000:0001]:8080",
            true,
        ),
        ("https://[2001:0db8:0000:0000::1]:443", true),
        ("https://[2001:0DB8::1]", true),
        ("http://[0::1]", true),
        ("http://[::1]:80", true),
        ("http://[fe80::1%25eth0]:8080", false),
        ("http://[fe80::1%eth0]:8080", false),
        ("https://[2001:db8::1]:80", false),
        ("http://[::1]:443", false),
        ("http://[::1]:080", false),
        ("http://[::1]:0", false),
    ] {
        let got = v6_compiled.match_origin(orig);
        assert_eq!(got, want.then_some(orig), "IPv6 origin `{orig}`");
        assert_eq!(v6_policy.match_origin(orig), got);
    }
    for bad_zone in [
        "http://[fe80::1%25eth0]:8080",
        "http://[fe80::1%eth0]:8080",
        "https://example.com:0443",
        "http://example.com:080",
        "http://example.com:0",
    ] {
        let p = CorsPolicy {
            allow_origins: vec![bad_zone.into()],
            ..Default::default()
        };
        assert!(p.validate().is_err(), "must reject `{bad_zone}`");
    }

    // 2. Default-port normalization both directions (exact + wildcard) & leading-zero rejection
    let dp_policy = CorsPolicy {
        allow_origins: vec![
            "https://exact-nodp.example.com".into(),
            "https://exact-dp.example.com:443".into(),
            "http://plain-nodp.example.com".into(),
            "http://plain-dp.example.com:80".into(),
            "https://*.wild-nodp.example.com".into(),
            "https://*.wild-dp.example.com:443".into(),
        ],
        allow_methods: vec!["GET".into(), "POST".into()],
        allow_credentials: true,
        ..Default::default()
    };
    let dp_compiled = dp_policy.compile().unwrap();
    let star_compiled = CorsPolicy {
        allow_origins: vec!["*".into()],
        ..Default::default()
    }
    .compile()
    .unwrap();
    for (orig, want) in [
        ("https://exact-nodp.example.com:443", true),
        ("https://exact-dp.example.com", true),
        ("http://plain-nodp.example.com:80", true),
        ("http://plain-dp.example.com", true),
        ("https://api.wild-nodp.example.com:443", true),
        ("https://api.wild-dp.example.com", true),
        ("HTTPS://EXACT-NODP.EXAMPLE.COM:443", true),
        ("https://exact-nodp.example.com:80", false),
        ("http://plain-nodp.example.com:443", false),
        ("https://exact-nodp.example.com:0443", false),
        ("http://plain-nodp.example.com:080", false),
        ("https://api.wild-nodp.example.com:0443", false),
    ] {
        assert_eq!(
            dp_compiled.match_origin(orig),
            want.then_some(orig),
            "default-port origin `{orig}`"
        );
    }
    for bad_port in [
        "https://any.example.com:0443",
        "http://any.example.com:080",
        "https://any.example.com:0",
    ] {
        assert_eq!(
            star_compiled.match_origin(bad_port),
            None,
            "wildcard `*` must reject leading-zero/zero port `{bad_port}`"
        );
    }

    // 3. Exhaustive 256-byte RFC 9110 `tchar` bitmap check via preflight ACRH validation
    let p_hdr = CorsPolicy {
        allow_origins: vec!["https://ok.example.com".into()],
        allow_methods: vec!["POST".into()],
        allow_headers: vec!["X-Test".into()],
        ..Default::default()
    }
    .compile()
    .unwrap();
    for b in 0u8..=255u8 {
        let is_rfc9110_tchar = b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if b < 128 {
            let pol = CorsPolicy {
                allow_origins: vec!["https://ok.example.com".into()],
                allow_headers: vec![format!("x{}y", b as char)],
                ..Default::default()
            };
            assert_eq!(
                pol.validate().is_ok(),
                is_rfc9110_tchar,
                "validate() tchar mismatch at ASCII byte {b:#04x}"
            );
        }
        if b == b',' {
            continue;
        }
        let raw = [b'x', b, b'y'];
        let Ok(hv) = HeaderValue::from_bytes(&raw) else {
            assert!(!is_rfc9110_tchar, "tchar byte {b:#x} failed HeaderValue");
            continue;
        };
        let mut req = HeaderMap::new();
        req.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://ok.example.com"),
        );
        req.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        req.insert(header::ACCESS_CONTROL_REQUEST_HEADERS, hv);
        let mut out = HeaderMap::new();
        assert!(p_hdr.write_preflight(&Method::OPTIONS, &req, &mut out));
        assert_eq!(
            out.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            is_rfc9110_tchar,
            "tchar mismatch at byte {b:#04x}"
        );
    }

    // 4. ACRH empty/whitespace/duplicate items accepted; interior space, >64 segs, >4096 bytes rejected
    let check_acrh = |vals: &[&str]| -> bool {
        let mut req = HeaderMap::new();
        req.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://ok.example.com"),
        );
        req.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        for v in vals {
            req.append(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                HeaderValue::from_str(v).unwrap(),
            );
        }
        let mut out = HeaderMap::new();
        assert!(p_hdr.write_preflight(&Method::OPTIONS, &req, &mut out));
        out.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    };
    assert!(check_acrh(&[
        " , Authorization , , Content-Type , Authorization , "
    ]));
    assert!(check_acrh(&["   ", "X-One, , X-Two"]));
    assert!(!check_acrh(&["X Bad"]));
    let segs_64 = vec!["x"; 64].join(",");
    let segs_65 = vec!["x"; 65].join(",");
    assert!(check_acrh(&[&segs_64]));
    assert!(!check_acrh(&[&segs_65]));
    let chunk_2050 = "a".repeat(2050);
    assert!(check_acrh(&[&chunk_2050]));
    assert!(!check_acrh(&[&chunk_2050, &chunk_2050]));
}

#[tokio::test]
async fn prop_r2_cors_standalone_errors_gateway_vary_and_preflight_security() {
    use crate::{
        defense::{DefenseMode, DefensePolicy},
        model::{Action, Listener as ListenerCfg, PathMatch, Route, RuntimeSnapshot, VirtualHost},
        proxy::hyper::{Listener, body::Payload, io::Connection, request::serve, responses},
        runtime::Shared,
        security::jwt::{Jwt, Spec as JwtSpec},
    };
    use bytes::Bytes;
    use http_body_util::Full;
    use std::net::SocketAddr;

    // Build an in-memory ES256 JWKS so JWT auth requires a valid Bearer token without disk/network I/O.
    let jwt_key = crate::acme::generate_p256_key().unwrap();
    let ec = jwt_key.ec_key().unwrap();
    let (mut bn_ctx, mut bx, mut by) = (
        openssl::bn::BigNumContext::new().unwrap(),
        openssl::bn::BigNum::new().unwrap(),
        openssl::bn::BigNum::new().unwrap(),
    );
    ec.public_key()
        .affine_coordinates_gfp(ec.group(), &mut bx, &mut by, &mut bn_ctx)
        .unwrap();
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": "k1",
            "x": crate::acme::base64url(&bx.to_vec_padded(32).unwrap()),
            "y": crate::acme::base64url(&by.to_vec_padded(32).unwrap()),
        }]
    });
    let jwt = Jwt::from_bytes(
        JwtSpec {
            source: "test-jwks".into(),
            issuer: "iss".into(),
            audience: "aud".into(),
            algorithm: "ES256".into(),
        },
        &serde_json::to_vec(&jwks).unwrap(),
    )
    .unwrap();

    let cors = CorsPolicy {
        allow_origins: vec!["https://app.example.com".into()],
        allow_methods: vec!["GET".into(), "POST".into()],
        allow_headers: vec!["Authorization".into()],
        expose_headers: vec!["X-Trace".into()],
        allow_credentials: true,
        max_age: Some(3600),
        ..Default::default()
    };
    let mut def_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    def_pol.waf.rulesets = vec!["sqli".into()];
    def_pol.waf.thresholds.block = 1;
    let compiled_def = def_pol.compile(None, None).unwrap();

    let listen_addr: SocketAddr = "127.0.0.1:18881".parse().unwrap();
    let peer: SocketAddr = "198.51.100.77:55555".parse().unwrap();
    let listener_cfg = ListenerCfg::for_test("127.0.0.1:18881", false);

    // Route 1: Standalone CORS + JWT + pre-auth rate limit (burst=2) + active WAF Block
    let mut s1 = crate::model::Settings {
        cors: Some(cors.clone()),
        defense: Some(compiled_def),
        ..Default::default()
    };
    s1.security.jwt = Some(jwt);
    s1.traffic.rate = Some(Rate {
        per_second: 1,
        burst: 2,
        key: Key::Ip,
        scope: RateScope::Local,
    });
    let r1 = Arc::new(Route {
        id: "r-standalone".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/api".into()),
        action: Action::Return {
            status: 200,
            text: "ok".into(),
        },
        settings: s1,
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });

    // Route 2: Gateway route with ResponseHeaderModifier overwriting Vary + CORS (#50.1(d))
    let mut gw_pol = crate::gateway::Policy::default();
    gw_pol
        .response_headers
        .set
        .push(crate::gateway::spec::Header {
            name: "Vary".into(),
            value: "Accept-Encoding".into(),
        });
    let s2 = crate::model::Settings {
        cors: Some(cors),
        gateway: Some(gw_pol),
        ..Default::default()
    };
    let r2 = Arc::new(Route {
        id: "r-gw".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/gw".into()),
        action: Action::Return {
            status: 200,
            text: "ok".into(),
        },
        settings: s2,
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });

    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        default: true,
        ingress: false,
        routes: vec![r1.clone(), r2],
        rewrites: vec![],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared.clone(), listener_cfg);
    let conn = Arc::new(Connection::default());

    let send = |method: Method, uri: &str, acrm: Option<&str>| {
        let listener = listener.clone();
        let conn = conn.clone();
        let uri = uri.to_owned();
        let acrm = acrm.map(str::to_owned);
        async move {
            let mut b = hyper::Request::builder()
                .method(method)
                .uri(&uri)
                .header(header::HOST, "example.test")
                .header(header::ORIGIN, "https://app.example.com");
            if let Some(m) = acrm {
                b = b.header(header::ACCESS_CONTROL_REQUEST_METHOD, m);
            }
            let req = b.body(Payload::Full(Full::new(Bytes::new()))).unwrap();
            serve(&listener, req, peer, conn).await.unwrap()
        }
    };

    let vary_tokens = |hdrs: &HeaderMap| -> Vec<String> {
        hdrs.get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .collect()
    };

    // 1. Valid OPTIONS preflight bypasses JWT -> 204 with CORS headers and single Vary tokens.
    let resp_ok = send(Method::OPTIONS, "/api/items", Some("POST")).await;
    assert_eq!(resp_ok.status(), 204);
    assert_eq!(
        resp_ok
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        resp_ok
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );
    let vt = vary_tokens(resp_ok.headers());
    assert_eq!(vt.iter().filter(|t| t.as_str() == "origin").count(), 1);
    assert!(vt.contains(&"access-control-request-method".to_owned()));
    assert!(vt.contains(&"access-control-request-headers".to_owned()));

    // 2. OPTIONS preflight with SQLi payload hits active WAF Block BEFORE 204 -> 403 WITH CORS!
    let resp_waf = send(
        Method::OPTIONS,
        "/api/items?id=1'%20OR%20'1'='1",
        Some("POST"),
    )
    .await;
    assert_eq!(resp_waf.status(), 403);
    assert_eq!(
        resp_waf
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert!(vary_tokens(resp_waf.headers()).contains(&"origin".to_owned()));

    // 3. Burst=2 is now exhausted -> 3rd OPTIONS preflight hits pre-auth rate limit -> 429 WITH CORS!
    let resp_rl = send(Method::OPTIONS, "/api/items", Some("POST")).await;
    assert_eq!(resp_rl.status(), 429);
    assert_eq!(
        resp_rl
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );

    // 4. Non-OPTIONS GET from a fresh IP without JWT -> 401 WITH CORS!
    let req_401 = hyper::Request::builder()
        .method(Method::GET)
        .uri("/api/items")
        .header(header::HOST, "example.test")
        .header(header::ORIGIN, "https://app.example.com")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let resp_401 = serve(
        &listener,
        req_401,
        "198.51.100.88:55555".parse().unwrap(),
        conn.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp_401.status(), 401);
    assert_eq!(
        resp_401
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        resp_401
            .headers()
            .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
            .unwrap(),
        "X-Trace"
    );

    // 5. Gateway route with ResponseHeaderModifier setting Vary: Accept-Encoding MUST preserve
    //    all 3 preflight Vary tokens on 204 OPTIONS (#50.1(d)).
    let resp_gw = send(Method::OPTIONS, "/gw/test", Some("POST")).await;
    assert_eq!(resp_gw.status(), 204);
    let gvt = vary_tokens(resp_gw.headers());
    assert!(gvt.contains(&"accept-encoding".to_owned()));
    assert!(gvt.contains(&"origin".to_owned()));
    assert!(gvt.contains(&"access-control-request-method".to_owned()));
    assert!(gvt.contains(&"access-control-request-headers".to_owned()));

    // 6. Direct `responses::prepare` on every standalone error status emits CORS + deduped Vary.
    let proxy = crate::proxy::Proxy {
        shared: shared.clone(),
        listener: listen_addr,
        tls: false,
    };
    for st in [200u16, 401, 403, 404, 429, 502, 503, 504] {
        let mut ctx = proxy.new_ctx();
        ctx.snapshot = Some(shared.snapshot.load_full());
        ctx.route = Some(r1.clone());
        ctx.cors_origin = Some("https://app.example.com".into());
        let mut resp = hyper::Response::new(Payload::Full(Full::new(Bytes::new())));
        *resp.status_mut() = http::StatusCode::from_u16(st).unwrap();
        responses::prepare(&proxy, &mut ctx, &mut resp).unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com",
            "missing ACAO on standalone status {st}"
        );
        assert_eq!(
            vary_tokens(resp.headers())
                .iter()
                .filter(|t| t.as_str() == "origin")
                .count(),
            1,
            "duplicate or missing Vary: Origin on status {st}"
        );
    }
}

#[tokio::test]
async fn prop_r2_acme_http01_host_scoping_hydration_and_fail_closed_race() {
    use crate::{
        model::{Listener as ListenerCfg, RuntimeSnapshot, TlsHost},
        proxy::hyper::{
            Listener,
            body::Payload,
            io::Connection,
            request::{normalize_http01_host, serve},
        },
        runtime::Shared,
    };
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use std::net::SocketAddr;

    // 1. Property test on `normalize_http01_host` + host-scoped HTTP-01 challenge lookup
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    forall(
        "acme_http01_host_scoping",
        cases(256),
        |rng: &mut Rng| {
            let a = rng.ascii_string(ALNUM, 1, 10);
            let b = rng.ascii_string(ALNUM, 2, 8);
            let port = rng.range_u64(1, 65535) as u16;
            let flags = u8::from(rng.bool()) | (u8::from(rng.bool()) << 1);
            ((a, b), (port, flags))
        },
        |((a, b), (port, flags))| {
            let (trail, with_port) = ((flags & 1) != 0, (flags & 2) != 0);
            let dom = format!("{a}.{b}");
            let mut raw = dom.to_ascii_uppercase();
            if trail {
                raw.push('.');
            }
            if with_port {
                raw.push_str(&format!(":{port}"));
            }
            let norm = normalize_http01_host(&raw)
                .ok_or_else(|| format!("valid host rejected: `{raw}`"))?;
            if !norm.eq_ignore_ascii_case(&dom) {
                return Err(format!("normalized `{raw}` -> `{norm}`, want `{dom}`"));
            }
            let st = AcmeState::new();
            st.set_http01_for_domain("tok-123".into(), Some(&dom), "ka-val".into());
            if st.lookup_http01_for_host("tok-123", Some(norm)).as_deref() != Some("ka-val") {
                return Err(format!("matching host `{norm}` missed challenge"));
            }
            if st
                .lookup_http01_for_host("tok-123", Some("other.invalid"))
                .is_some()
            {
                return Err("cross-host HTTP-01 leak".into());
            }
            Ok(())
        },
    );
    for bad in [
        "",
        "[2001:db8::1]",
        "[::1]:80",
        "example.com:080",
        "example.com:0",
        "example.com:99999",
        "example.com:abc",
        "bad host.com",
        "-bad.example.com",
    ] {
        assert!(
            normalize_http01_host(bad).is_none(),
            "malformed Host `{bad}` must be rejected"
        );
    }

    // 2. Live HTTP-01 response test: host match + Cache-Control: no-store + wrong/dup Host rejection
    let acme = AcmeState::new();
    acme.set_http01_for_domain("tok-live".into(), Some("example.test"), "ka-live".into());
    let listen_addr: SocketAddr = "127.0.0.1:18882".parse().unwrap();
    let listener_cfg = ListenerCfg::for_test("127.0.0.1:18882", false);
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.acme_state = Some(acme.clone());
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared.clone(), listener_cfg);
    let conn = Arc::new(Connection::default());
    let peer: SocketAddr = "198.51.100.10:40000".parse().unwrap();

    let req_ok = hyper::Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-live")
        .header(header::HOST, "EXAMPLE.TEST.:80")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let resp_ok = serve(&listener, req_ok, peer, conn.clone()).await.unwrap();
    assert_eq!(resp_ok.status(), 200);
    assert_eq!(
        resp_ok.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        resp_ok.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body = resp_ok.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"ka-live");

    let req_wrong = hyper::Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-live")
        .header(header::HOST, "other.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let resp_wrong = serve(&listener, req_wrong, peer, conn.clone())
        .await
        .unwrap();
    assert_ne!(resp_wrong.status(), 200);

    let req_dup = hyper::Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-live")
        .header(header::HOST, "example.test")
        .header(header::HOST, "evil.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let resp_dup = serve(&listener, req_dup, peer, conn).await.unwrap();
    assert_ne!(resp_dup.status(), 200);

    // 3. `hydrate_hosts` installs valid cert, is idempotent, skips wrong-domain/expired certs
    let boot = build_bootstrap_certificate("hyd.example.test").unwrap();
    let issued = build_bootstrap_certificate("hyd.example.test").unwrap();
    let wrong_dom = build_bootstrap_certificate("other.example.test").unwrap();
    let st = AcmeState::new();
    st.set_issued("hyd.example.test", wrong_dom);
    let mut hosts = vec![TlsHost {
        listener: listen_addr,
        name: "hyd.example.test".into(),
        ingress: false,
        default: true,
        certificate: Some(boot.clone()),
        client_auth: Default::default(),
    }];
    assert!(
        !st.hydrate_hosts(&mut hosts),
        "wrong-domain cert must be skipped"
    );
    st.set_issued("hyd.example.test", issued.clone());
    assert!(st.hydrate_hosts(&mut hosts), "valid cert must hydrate");
    assert!(Arc::ptr_eq(hosts[0].certificate.as_ref().unwrap(), &issued));
    assert!(
        !st.hydrate_hosts(&mut hosts),
        "hydration must be idempotent"
    );

    // 4. `refresh_acme_certificates` must NOT clear fail-closed `publication_failed` state!
    let tls_addr: SocketAddr = "127.0.0.1:18883".parse().unwrap();
    let tls_cfg = ListenerCfg::for_test("127.0.0.1:18883", true);
    let mut tls_snap = RuntimeSnapshot::empty(vec![tls_cfg]);
    tls_snap.acme_state = Some(st.clone());
    tls_snap.certificates.push(TlsHost {
        listener: tls_addr,
        name: "hyd.example.test".into(),
        ingress: false,
        default: true,
        certificate: Some(boot),
        client_auth: Default::default(),
    });
    let tls_shared = Shared::for_test(tls_snap);
    let v_before = tls_shared.snapshot.load().version;
    tls_shared.reject_controller_publication("gateway", &anyhow::anyhow!("bad candidate"));
    assert!(tls_shared.publication_failed());
    tls_shared.refresh_acme_certificates(&st);
    assert!(
        tls_shared.publication_failed(),
        "refresh_acme_certificates must never clear publication_failed"
    );
    assert_eq!(tls_shared.snapshot.load().version, v_before);
}

#[tokio::test]
async fn prop_r2_acme_dns01_webhook_retry_redaction_and_p256_jwk_validation() {
    use crate::acme::{AcmeClient, base64url, generate_p256_key, key_authorization};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Local mock webhook: 503 on 1st call, 200 on 2nd -> dns_hook succeeds on retry!
    let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = sock.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = sock.accept().await.unwrap();
            let n = calls_srv.fetch_add(1, Ordering::AcqRel);
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let resp: &[u8] = if n == 0 {
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            let _ = s.write_all(resp).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let cfg = AcmeConfig {
        directory: "http://127.0.0.1:14000/directory".into(),
        storage_dir: dir.path().to_path_buf(),
        challenge: ChallengeType::Dns01,
        dns_webhook: Some(format!("http://{hook_addr}/dns?token=HOOK_OK")),
        ..Default::default()
    };
    let cli = AcmeClient::new(cfg, AcmeState::new()).unwrap();
    cli.dns_hook("present", "sub.example.test", "txt_val_123")
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Acquire), 2);
    srv.await.unwrap();

    // 2. Unreachable webhook with secret query token must NEVER leak token in error string!
    let dead_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_sock.local_addr().unwrap().port();
    drop(dead_sock);
    let cfg_err = AcmeConfig {
        directory: "http://127.0.0.1:14000/directory".into(),
        storage_dir: dir.path().to_path_buf(),
        challenge: ChallengeType::Dns01,
        dns_webhook: Some(format!(
            "http://127.0.0.1:{dead_port}/dns?token=TOP_SECRET_999"
        )),
        ..Default::default()
    };
    let cli_err = AcmeClient::new(cfg_err, AcmeState::new()).unwrap();
    let err = cli_err
        .dns_hook("present", "sub.example.test", "txt_val_123")
        .await
        .unwrap_err();
    assert!(
        !format!("{err:#}").contains("TOP_SECRET_999"),
        "webhook error leaked secret query token: {err:#}"
    );

    // 3. RFC 7638 JWK thumbprint verification & non-P-256 key rejection
    for _ in 0..8 {
        let k = generate_p256_key().unwrap();
        let ec = k.ec_key().unwrap();
        let (mut ctx, mut x, mut y) = (
            openssl::bn::BigNumContext::new().unwrap(),
            openssl::bn::BigNum::new().unwrap(),
            openssl::bn::BigNum::new().unwrap(),
        );
        ec.public_key()
            .affine_coordinates_gfp(ec.group(), &mut x, &mut y, &mut ctx)
            .unwrap();
        let jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            base64url(&x.to_vec_padded(32).unwrap()),
            base64url(&y.to_vec_padded(32).unwrap())
        );
        let want = format!("tok_abc.{}", base64url(&Sha256::digest(jwk.as_bytes())));
        assert_eq!(key_authorization("tok_abc", &k).unwrap(), want);
    }
    let rsa = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    assert!(key_authorization("tok_abc", &rsa).is_err());
    let g384 = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
    let p384 =
        openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&g384).unwrap()).unwrap();
    assert!(key_authorization("tok_abc", &p384).is_err());
    let bad_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        bad_dir.path().join("account.pem"),
        p384.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    assert!(
        load_or_create_account_key(bad_dir.path()).is_err(),
        "non-P-256 account.pem must be rejected"
    );
}

#[test]
fn prop_r2_rgl1_concurrency_safety_zero_hot_key_amp_and_namespace_isolation() {
    use crate::traffic::Concurrency;

    // 1. `#50.4`: `apply_remote_hits` must skip active AND idle concurrency buckets without
    //    corrupting `active` or leaking capacity slots!
    let lim = Arc::new(Limiter::default());
    lim.set_capacity(8);
    let conc_pol = TrafficPolicy {
        rate: None,
        concurrency: Some(Concurrency {
            limit: 1,
            key: Key::Ip,
        }),
        external_rate: None,
    };
    let req = RequestData {
        remote_addr: "198.51.100.55".into(),
        ..Default::default()
    };
    let claims = BTreeMap::new();
    let permit = lim
        .acquire("c-route", &conc_pol, &req, &claims)
        .unwrap()
        .expect("concurrency permit");
    let ckey = permit.bucket_key();
    assert_eq!(lim.observation().0, 1);
    lim.apply_remote_hits(ckey, 50, 100, 100);
    assert_eq!(
        lim.observation().0,
        1,
        "apply_remote_hits must not leak slots on active concurrency bucket"
    );
    assert_eq!(
        lim.acquire("c-route", &conc_pol, &req, &claims).err(),
        Some(503),
        "active concurrency limit must remain intact after apply_remote_hits"
    );
    drop(permit);
    // Idle concurrency bucket (active == 0, per_second == 0, burst == 0) must also be skipped!
    lim.apply_remote_hits(ckey, 50, 100, 100);
    assert_eq!(lim.observation().0, 1);
    assert!(lim.acquire("c-route", &conc_pol, &req, &claims).is_ok());

    // 2. `#50.6`: Lock-free `PendingRateDeltas` has ZERO hot-key amplification (64 hot keys
    //    hammered across 8 threads occupy strictly 64/4096 slots, leaving 4032 slots for cold keys)
    //    AND chunks > 1_000_000 hits cleanly.
    let pending = Arc::new(PendingRateDeltas::default());
    std::thread::scope(|s| {
        for _ in 0..8 {
            let p = pending.clone();
            s.spawn(move || {
                for i in 0..10_000u64 {
                    let k = i & 63;
                    p.record_hit((k, k), 500, 500);
                }
            });
        }
    });
    for cold in 64..4096u64 {
        pending.record_hit((cold, cold), 500, 500);
    }
    let batches = pending.drain_batches();
    let total_entries: usize = batches.iter().map(Vec::len).sum();
    let total_hits: u64 = batches.iter().flatten().map(|d| u64::from(d.hits)).sum();
    assert_eq!(
        total_entries, 4096,
        "64 hot keys + 4032 cold keys must all fit without hot-key slot amplification"
    );
    assert_eq!(total_hits, 8 * 10_000 + 4032);

    let big = PendingRateDeltas::default();
    for _ in 0..1_000_005usize {
        big.record_hit((0x1234, 0x5678), 1000, 1000);
    }
    let big_deltas: Vec<_> = big.drain_batches().into_iter().flatten().collect();
    assert_eq!(big_deltas.len(), 2);
    assert_eq!(big_deltas[0].hits, 1_000_000);
    assert_eq!(big_deltas[1].hits, 5);

    // 3. `#50.5`: Namespace isolation in `acquire_scoped` & `gossip_bucket_key_scoped`, plus
    //    hit conservation across bucket eviction under tight capacity.
    let lim_ns = Arc::new(Limiter::default());
    lim_ns.set_capacity(2);
    let rate = Rate {
        per_second: 10,
        burst: 2,
        key: Key::Ip,
        scope: RateScope::Gossip,
    };
    let pol = TrafficPolicy {
        rate: Some(rate.clone()),
        concurrency: None,
        external_rate: None,
    };
    assert_ne!(
        lim_ns.gossip_bucket_key_scoped(Some("ns-a"), "api", &rate, "198.51.100.55"),
        lim_ns.gossip_bucket_key_scoped(Some("ns-b"), "api", &rate, "198.51.100.55")
    );
    assert_ne!(
        lim_ns.gossip_bucket_key_scoped(Some("ns-a"), "api", &rate, "198.51.100.55"),
        lim_ns.gossip_bucket_key_scoped(None, "api", &rate, "198.51.100.55")
    );
    for _ in 0..2 {
        lim_ns
            .acquire_scoped(Some("ns-a"), "api", &pol, &req, &claims)
            .unwrap();
    }
    assert_eq!(
        lim_ns
            .acquire_scoped(Some("ns-a"), "api", &pol, &req, &claims)
            .err(),
        Some(429)
    );
    // Distinct namespace `"ns-b"` MUST NOT be affected by `"ns-a"` exhaustion!
    assert!(
        lim_ns
            .acquire_scoped(Some("ns-b"), "api", &pol, &req, &claims)
            .is_ok()
    );
    let drained_hits: u64 = lim_ns
        .drain_gossip_batches()
        .into_iter()
        .flatten()
        .map(|d| u64::from(d.hits))
        .sum();
    assert_eq!(
        drained_hits, 3,
        "gossip drain must conserve all 3 allowed hits"
    );
}

// ===========================================================================
// Release Microbenchmarks (BEFORE vs AFTER)
// ===========================================================================

#[ignore]
#[test]
fn bench_v22_cors_hot_path() {
    let policy = CorsPolicy {
        allow_origins: vec![
            "https://a1.example.com".into(),
            "https://a2.example.com".into(),
            "https://a3.example.com".into(),
            "https://a4.example.com".into(),
            "https://a5.example.com".into(),
            "https://a6.example.com".into(),
            "https://a7.example.com".into(),
            "https://a8.example.com".into(),
            "https://*.dev.example.com".into(),
            "https://*.staging.example.com".into(),
            "https://*.eu.example.com".into(),
            "https://*.corp.example.com".into(),
        ],
        allow_methods: vec![
            "GET".into(),
            "HEAD".into(),
            "POST".into(),
            "PUT".into(),
            "PATCH".into(),
            "DELETE".into(),
            "OPTIONS".into(),
        ],
        allow_headers: vec![
            "Authorization".into(),
            "Content-Type".into(),
            "X-Request-Id".into(),
            "X-Tenant-Id".into(),
            "X-Trace-Id".into(),
            "X-Csrf-Token".into(),
        ],
        expose_headers: vec![
            "X-Request-Id".into(),
            "X-RateLimit-Remaining".into(),
            "X-Trace-Id".into(),
            "ETag".into(),
        ],
        allow_credentials: true,
        max_age: Some(3600),
        ..Default::default()
    };
    let compiled = policy.compile().unwrap();

    let mut req_headers = HeaderMap::new();
    req_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://api.corp.example.com"),
    );
    req_headers.insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("POST"),
    );
    req_headers.insert(
        header::ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );

    let n = 200_000usize;

    let t0 = Instant::now();
    for i in 0..n {
        let orig = if i & 1 == 0 {
            "https://api.corp.example.com"
        } else {
            "https://evil.attacker.invalid"
        };
        black_box(compiled.match_origin(black_box(orig)));
    }
    let dt_match = t0.elapsed();

    let mut out = HeaderMap::with_capacity(8);
    let t1 = Instant::now();
    for _ in 0..n {
        out.clear();
        black_box(compiled.write_preflight(&Method::OPTIONS, black_box(&req_headers), &mut out));
    }
    let dt_pre = t1.elapsed();

    let t2 = Instant::now();
    for _ in 0..n {
        out.clear();
        compiled.apply_response_headers(black_box(Some("https://api.corp.example.com")), &mut out);
        black_box(&out);
    }
    let dt_resp = t2.elapsed();

    let t3 = Instant::now();
    for i in 0..n {
        let orig = if i & 1 == 0 {
            "https://api.corp.example.com"
        } else {
            "https://evil.attacker.invalid"
        };
        black_box(policy.match_origin(black_box(orig)));
    }
    let dt_raw_match = t3.elapsed();

    println!(
        "BENCH V22_CORS compiled_match_origin ({n}): {:.2} ns/op ({:.2} Mops/s)",
        dt_match.as_nanos() as f64 / n as f64,
        n as f64 / dt_match.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_CORS compiled_write_preflight ({n}): {:.2} ns/op ({:.2} Mops/s)",
        dt_pre.as_nanos() as f64 / n as f64,
        n as f64 / dt_pre.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_CORS compiled_apply_response_headers ({n}): {:.2} ns/op ({:.2} Mops/s)",
        dt_resp.as_nanos() as f64 / n as f64,
        n as f64 / dt_resp.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_CORS raw_policy_match_origin ({n}): {:.2} ns/op ({:.2} Mops/s)",
        dt_raw_match.as_nanos() as f64 / n as f64,
        n as f64 / dt_raw_match.as_secs_f64() / 1e6
    );
}

#[ignore]
#[test]
fn bench_v22_acme_idle_lookup() {
    let state = AcmeState::new();
    let n_st = 2_000_000usize;

    let t0 = Instant::now();
    for _ in 0..n_st {
        black_box(state.lookup_http01(black_box("nonexistent-token-1234567890")));
    }
    let dt_http_st = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..n_st {
        black_box(state.lookup_tls_alpn01(black_box("APP.EXAMPLE.COM")));
    }
    let dt_alpn_st = t1.elapsed();

    let threads = 8usize;
    let per_thread = 1_000_000usize;
    let t2 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let st = state.clone();
            s.spawn(move || {
                for _ in 0..per_thread {
                    black_box(st.lookup_http01(black_box("nonexistent-token-1234567890")));
                }
            });
        }
    });
    let dt_http_mt = t2.elapsed();

    let t3 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let st = state.clone();
            s.spawn(move || {
                for _ in 0..per_thread {
                    black_box(st.lookup_tls_alpn01(black_box("APP.EXAMPLE.COM")));
                }
            });
        }
    });
    let dt_alpn_mt = t3.elapsed();

    let total_mt = (threads * per_thread) as f64;
    println!(
        "BENCH V22_ACME lookup_http01_1t ({n_st}): {:.2} ns/op ({:.2} Mops/s)",
        dt_http_st.as_nanos() as f64 / n_st as f64,
        n_st as f64 / dt_http_st.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_ACME lookup_tls_alpn01_1t ({n_st}): {:.2} ns/op ({:.2} Mops/s)",
        dt_alpn_st.as_nanos() as f64 / n_st as f64,
        n_st as f64 / dt_alpn_st.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_ACME lookup_http01_8t ({}M): {:.2} ns/op-agg ({:.2} Mops/s)",
        threads * per_thread / 1_000_000,
        dt_http_mt.as_nanos() as f64 / total_mt,
        total_mt / dt_http_mt.as_secs_f64() / 1e6
    );
    println!(
        "BENCH V22_ACME lookup_tls_alpn01_8t ({}M): {:.2} ns/op-agg ({:.2} Mops/s)",
        threads * per_thread / 1_000_000,
        dt_alpn_mt.as_nanos() as f64 / total_mt,
        total_mt / dt_alpn_mt.as_secs_f64() / 1e6
    );
}

#[ignore]
#[test]
fn bench_v22_gossip_ratelimit_hot_path() {
    let pending = Arc::new(PendingRateDeltas::default());
    let threads = 8usize;
    let per_thread = 500_000usize;
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for tid in 0..threads {
            let p = pending.clone();
            s.spawn(move || {
                for i in 0..per_thread {
                    let k = ((tid as u64) << 32) | ((i & 63) as u64);
                    p.record_hit((k, k.wrapping_mul(0x9e37_79b9_7f4a_7c15)), 10_000, 10_000);
                }
            });
        }
    });
    let dt_pending_mt = t0.elapsed();
    let total_mt = (threads * per_thread) as f64;
    println!(
        "BENCH V22_GOSSIP pending_record_hit_8t ({}M): {:.2} ns/op-agg ({:.2} Mops/s)",
        threads * per_thread / 1_000_000,
        dt_pending_mt.as_nanos() as f64 / total_mt,
        total_mt / dt_pending_mt.as_secs_f64() / 1e6
    );

    let limiter = Arc::new(Limiter::default());
    let policy = TrafficPolicy {
        rate: Some(Rate {
            per_second: 1_000_000,
            burst: 1_000_000,
            key: Key::Ip,
            scope: RateScope::Gossip,
        }),
        concurrency: None,
        external_rate: None,
    };
    let claims = BTreeMap::new();
    let req = RequestData {
        remote_addr: "198.51.100.42".into(),
        ..Default::default()
    };
    let n_st = 200_000usize;
    let t1 = Instant::now();
    for _ in 0..n_st {
        black_box(limiter.acquire("api-v2-orders", &policy, &req, &claims)).unwrap();
    }
    let dt_lim_1t = t1.elapsed();
    println!(
        "BENCH V22_GOSSIP limiter_acquire_1t ({n_st}): {:.2} ns/op ({:.2} Mops/s)",
        dt_lim_1t.as_nanos() as f64 / n_st as f64,
        n_st as f64 / dt_lim_1t.as_secs_f64() / 1e6
    );

    let per_t = 200_000usize;
    let t2 = Instant::now();
    std::thread::scope(|s| {
        for tid in 0..threads {
            let lim = limiter.clone();
            let pol = policy.clone();
            let cl = claims.clone();
            s.spawn(move || {
                let ips: Vec<RequestData> = (0..16)
                    .map(|i| RequestData {
                        remote_addr: format!("10.{tid}.0.{i}"),
                        ..Default::default()
                    })
                    .collect();
                for i in 0..per_t {
                    black_box(lim.acquire("api-v2-orders", &pol, &ips[i & 15], &cl)).unwrap();
                }
            });
        }
    });
    let dt_lim_8t = t2.elapsed();
    let total_lim = (threads * per_t) as f64;
    println!(
        "BENCH V22_GOSSIP limiter_acquire_8t ({:.1}M): {:.2} ns/op-agg ({:.2} Mops/s)",
        total_lim / 1e6,
        dt_lim_8t.as_nanos() as f64 / total_lim,
        total_lim / dt_lim_8t.as_secs_f64() / 1e6
    );
}

#[tokio::test]
async fn test_e2e_regression_acme_sends_user_agent_and_cors_preflight_emits_expose_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Live Pebble ACME regression: directory/ACME requests MUST include a non-empty User-Agent header.
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lis.local_addr().unwrap();
    let seen_ua = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen_ua_srv = seen_ua.clone();
    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = lis.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let ua = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("user-agent")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            *seen_ua_srv.lock().unwrap() = ua.clone();
            let resp = if ua.starts_with("rgnix/") {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            } else {
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nContent-Length: 43\r\nConnection: close\r\n\r\n{\"detail\":\"All requests MUST include a UA\"}"
            };
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let cfg = crate::acme::AcmeConfig {
        directory: format!("http://{addr}/dir"),
        storage_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let cli = crate::acme::AcmeClient::new(cfg, crate::acme::AcmeState::new()).unwrap();
    let Err(err) = cli.obtain_certificate("ua.example.com").await else {
        panic!("expected empty directory JSON error after User-Agent check");
    };
    let _ = srv.await;
    let ua = seen_ua.lock().unwrap().clone();
    assert!(
        ua.starts_with("rgnix/"),
        "ACME client must send rgnix/<ver> User-Agent header (RFC 8555 / Pebble), got {ua:?} (err={err:#})"
    );
    assert!(
        !format!("{err:#}").contains("ACME directory HTTP 400"),
        "Pebble-style User-Agent gate rejected ACME directory request: {err:#}"
    );

    // 2. Live Gateway API v1.6.1 HTTPRouteCORS regression: preflight must include Access-Control-Expose-Headers.
    let policy = CorsPolicy {
        allow_origins: vec!["https://www.foo.com".into()],
        allow_methods: vec!["GET".into(), "OPTIONS".into()],
        allow_headers: vec!["x-header-1".into(), "x-header-2".into()],
        expose_headers: vec!["x-header-3".into(), "x-header-4".into()],
        allow_credentials: true,
        max_age: Some(3600),
        ..Default::default()
    };
    let compiled = policy.compile().unwrap();
    let mut req_h = HeaderMap::new();
    req_h.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://www.foo.com"),
    );
    req_h.insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("GET"),
    );
    req_h.insert(
        header::ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("x-header-1, x-header-2"),
    );
    let mut out = HeaderMap::new();
    assert!(compiled.write_preflight(&Method::OPTIONS, &req_h, &mut out));
    assert_eq!(
        out.get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
            .and_then(|v| v.to_str().ok()),
        Some("x-header-3, x-header-4")
    );
    assert_eq!(
        out.get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
}
