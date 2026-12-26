use super::{inspect::fast_check_clean, *};
use crate::{
    body::BodyView,
    script::{RequestData, RequestHeaders},
};
use bytes::Bytes;
use std::time::Instant;

fn owasp_policy() -> DefensePolicy {
    let mut p = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    p.waf.rulesets = waf::ALL_RULESETS.iter().map(|s| (*s).to_owned()).collect();
    p.waf.paranoia_level = 2;
    p.waf.body_inspect.mode = "full".into();
    p
}

fn make_req(
    method: &str,
    path: &str,
    query: &str,
    headers: http::HeaderMap,
    body: Option<&[u8]>,
) -> RequestData {
    RequestData {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        host: "example.com".into(),
        remote_addr: "198.51.100.42".into(),
        headers: RequestHeaders::from_http(&headers),
        body: body.map(|b| BodyView {
            bytes: Bytes::copy_from_slice(b),
            complete: true,
        }),
        ..Default::default()
    }
}

#[test]
fn non_utf8_body_and_duplicate_headers_cannot_bypass_waf() {
    let compiled = owasp_policy().compile(None, None).unwrap();
    let now = Instant::now();

    // 1. Invalid UTF-8 byte in raw XML XXE body must NOT bypass WAF.
    let mut h_xml = http::HeaderMap::new();
    h_xml.insert("content-type", "application/xml".parse().unwrap());
    let mut xml_body = b"<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]>".to_vec();
    xml_body.push(0xff);
    let v_xml = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/xml", "", h_xml, Some(&xml_body)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_xml.effective_action, DefenseAction::Block);

    // 2. Duplicate User-Agent where first has non-UTF-8 obs-text + scanner UA and second is benign.
    let mut h_ua = http::HeaderMap::new();
    h_ua.append(
        "user-agent",
        http::HeaderValue::from_bytes(b"sqlmap/1.8\xff").unwrap(),
    );
    h_ua.append("user-agent", "Mozilla/5.0".parse().unwrap());
    let v_ua = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/items", "", h_ua, None),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_ua.hits.iter().any(|h| h.id == "WAF-SCANNER-001"));

    // 3. Duplicate Content-Type where one has non-UTF-8 obs-text + second is image/png (skipped).
    let mut h_ct = http::HeaderMap::new();
    h_ct.append(
        "content-type",
        http::HeaderValue::from_bytes(b"application/json\xff").unwrap(),
    );
    h_ct.append("content-type", "image/png".parse().unwrap());
    let v_ct = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/upload",
            "",
            h_ct,
            Some(br#"{"q":"' UNION SELECT password FROM users--"}"#),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ct.effective_action, DefenseAction::Block);

    // 4. Duplicate Referer with non-UTF-8 SQLi + valid benign Referer.
    let mut h_ref = http::HeaderMap::new();
    h_ref.append(
        "referer",
        http::HeaderValue::from_bytes(b"https://x.test/' UNION SELECT 1--\xff").unwrap(),
    );
    h_ref.append("referer", "https://safe.example/page".parse().unwrap());
    let v_ref = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/items", "", h_ref, None),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ref.effective_action, DefenseAction::Block);
}

#[test]
fn streaming_json_catches_duplicate_key_shadowing_deep_nesting_and_malformed_rollback() {
    let compiled = owasp_policy().compile(None, None).unwrap();
    let now = Instant::now();
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());

    // Duplicate key where first value is SQLi and second shadows with benign value.
    let dup_json = br#"{"a":"' UNION SELECT 1,2,3--","a":"safe"}"#;
    let v_dup = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/search", "", h_json.clone(), Some(dup_json)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_dup.effective_action, DefenseAction::Block);

    // Deeply nested JSON (>16 levels) at PL1 still catches inner SQLi via raw fallback.
    let mut pl1 = owasp_policy();
    pl1.waf.paranoia_level = 1;
    let c_pl1 = pl1.compile(None, None).unwrap();
    let deep20 = format!(
        "{}\"' UNION SELECT 1--\"{}",
        "{\"a\":".repeat(20),
        "}".repeat(20)
    );
    let v_d20 = evaluate(
        &c_pl1,
        "r1",
        &make_req(
            "POST",
            "/api/search",
            "",
            h_json.clone(),
            Some(deep20.as_bytes()),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_d20.effective_action, DefenseAction::Block);

    // Malformed JSON after valid prefix rolls back and catches payload in trailing bytes.
    let bad_json = br#"{"ok":"hello","x":"' UNION SELECT 1--""#;
    let v_bad = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/search", "", h_json, Some(bad_json)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_bad.effective_action, DefenseAction::Block);
}

#[test]
fn multipart_boundary_and_canary_cookie_whitespace_around_equals() {
    let mut p = owasp_policy();
    p.deception.decoy_packs = vec!["cloud-creds".into()];
    let compiled = p.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(64);
    let now = Instant::now();

    // Multipart boundary with whitespace around `=` and quoted semicolon filename.
    let mut h_mp = http::HeaderMap::new();
    h_mp.insert(
        "content-type",
        "multipart/form-data; boundary = \"b3\"".parse().unwrap(),
    );
    let mp_body = b"--b3\r\nContent-Disposition: form-data; name=\"f\"; filename=\"safe;.php\"\r\n\r\nhi\r\n--b3--\r\n";
    let v_mp = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/upload", "", h_mp, Some(mp_body)),
        None,
        &tt,
        now,
    );
    assert_eq!(v_mp.effective_action, DefenseAction::Block);

    // Canary cookie with spaces around `=` and quotes must still tripwire.
    let tok = gossip::sign_canary_token(tt.cluster_key(), "rgnix_canary", gossip::now_unix_secs());
    let mut h_ck = http::HeaderMap::new();
    h_ck.insert(
        "cookie",
        format!("session=ok; rgnix_canary = \"{tok}\"")
            .parse()
            .unwrap(),
    );
    let v_ck = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/v1/items", "", h_ck, None),
        None,
        &tt,
        now,
    );
    assert!(v_ck.was_trapped);
    assert!(v_ck.tags.contains("canary"));

    // 16+ dummy part headers before Content-Disposition must NOT bypass WAF-UPLOAD-001.
    let mut h_pad = http::HeaderMap::new();
    h_pad.insert(
        "content-type",
        "multipart/form-data; boundary=bpad".parse().unwrap(),
    );
    let mut padded_mp = String::from("--bpad\r\n");
    for i in 0..20 {
        padded_mp.push_str(&format!("X-Dummy-{i}: padding\r\n"));
    }
    padded_mp.push_str(
        "Content-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhi\r\n--bpad--\r\n",
    );
    let v_pad = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/upload",
            "",
            h_pad.clone(),
            Some(padded_mp.as_bytes()),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_pad.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

    // Fake closing boundary `--bpad--bypass` inside part 1 body must NOT hide part 2 upload.
    let fake_close = concat!(
        "--bpad\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n",
        "hello\r\n--bpad--bypass\r\n",
        "--bpad\r\nContent-Disposition: form-data; name=\"f\"; filename=\"evil.jsp\"\r\n\r\nhi\r\n--bpad--\r\n"
    );
    let v_fc = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/upload",
            "",
            h_pad.clone(),
            Some(fake_close.as_bytes()),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_fc.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

    // Folded Content-Disposition > 2048 bytes before filename="shell.php" must still block.
    let folded_big = format!(
        "--bpad\r\nContent-Disposition: form-data; name=\"f\"; x=\"{}\";\r\n filename=\"shell.php\"\r\n\r\nhi\r\n--bpad--\r\n",
        "a".repeat(2500)
    );
    let v_fb = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/upload", "", h_pad, Some(folded_big.as_bytes())),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_fb.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

    // NUL-interleaved HTML entity (`%26%00lt%3Bscript%26gt%3B`) must decode and block.
    let v_nul = evaluate(
        &compiled,
        "r1",
        &make_req(
            "GET",
            "/search",
            "q=%26%00lt%3Bscript%26gt%3Balert(1)",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_nul.tags.contains("xss"));
}

#[test]
fn custom_rule_fast_prefilter_preserves_exact_parity() {
    let mut p = owasp_policy();
    p.waf.extra_headers = vec!["x-probe".into()];
    p.waf.custom_rules = vec![
        waf::CustomRuleSpec {
            id: "CR-PATH".into(),
            targets: vec!["path".into()],
            pattern: "^/internal/secret$".into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        },
        waf::CustomRuleSpec {
            id: "CR-HDR".into(),
            targets: vec!["header:x-probe".into()],
            pattern: "evil-sig".into(),
            score: 10,
            case_insensitive: true,
            action: Some("block".into()),
            ..Default::default()
        },
        waf::CustomRuleSpec {
            id: "CR-ARG".into(),
            targets: vec!["arg:token".into()],
            pattern: "^magic$".into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        },
    ];
    let compiled = p.compile(None, None).unwrap();
    assert!(compiled.custom_prefilter.is_some());
    let tt = taint::TaintTable::new(64);
    let now = Instant::now();

    // Clean request stays on fast path and is allowed.
    let v_ok = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/v1/items", "", http::HeaderMap::new(), None),
        None,
        &tt,
        now,
    );
    assert_eq!(v_ok.effective_action, DefenseAction::Allow);

    // Anchored path rule matches.
    let v_p = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/internal/secret", "", http::HeaderMap::new(), None),
        None,
        &tt,
        now,
    );
    assert_eq!(v_p.effective_action, DefenseAction::Block);
    assert!(v_p.hits.iter().any(|h| h.id == "CR-PATH"));

    // Case-insensitive header rule matches (including HTML-entity decoded `&` in header).
    let mut h_ent = http::HeaderMap::new();
    h_ent.insert("x-probe", "EVIL&#45;SIG".parse().unwrap());
    let v_h = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/v1/items", "", h_ent, None),
        None,
        &tt,
        now,
    );
    assert_eq!(v_h.effective_action, DefenseAction::Block);
    assert!(v_h.hits.iter().any(|h| h.id == "CR-HDR"));

    // Anchored query arg rule matches via compound_anchored_mask fallback.
    let v_q = evaluate(
        &compiled,
        "r1",
        &make_req(
            "GET",
            "/api/v1/items",
            "a=1&token=magic",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &tt,
        now,
    );
    assert_eq!(v_q.effective_action, DefenseAction::Block);
    assert!(v_q.hits.iter().any(|h| h.id == "CR-ARG"));

    // Verbose-mode `(?x)` regex containing `# ... [` comment before `^magic$` must still
    // fall back on compound fields (query args & JSON) and catch the match.
    let mut p_x = owasp_policy();
    p_x.waf.custom_rules = vec![waf::CustomRuleSpec {
        id: "CR-VERBOSE-X".into(),
        targets: vec!["arg:token".into(), "json:/token".into()],
        pattern: "(?x) # match [admin\n^magic$".into(),
        score: 10,
        action: Some("block".into()),
        ..Default::default()
    }];
    let c_x = p_x.compile(None, None).unwrap();
    let v_xq = evaluate(
        &c_x,
        "r1",
        &make_req(
            "GET",
            "/api/v1/items",
            "a=1&token=magic",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &tt,
        now,
    );
    assert_eq!(v_xq.effective_action, DefenseAction::Block);
    assert!(v_xq.hits.iter().any(|h| h.id == "CR-VERBOSE-X"));
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let v_xj = evaluate(
        &c_x,
        "r1",
        &make_req(
            "POST",
            "/api/v1/items",
            "",
            h_json,
            Some(br#"{"token":"magic"}"#),
        ),
        None,
        &tt,
        now,
    );
    assert_eq!(v_xj.effective_action, DefenseAction::Block);
    assert!(v_xj.hits.iter().any(|h| h.id == "CR-VERBOSE-X"));
}

/// Minimized regressions for every formal-verification counterexample discovered in WAF fast-path,
/// custom prefilter class parsing, malformed JSON fallback, and locked Gateway merge monotonicity.
#[test]
fn formal_counterexample_regressions_waf_fastpath_and_locked_merge() {
    let compiled = owasp_policy().compile(None, None).unwrap();
    let tt = taint::TaintTable::new(64);
    let now = Instant::now();

    // CE-1 (@formal-perf #143): Named HTML entity smuggling in CleanMode::Header.
    for hdr_payload in [
        "&lt;script&gt;",
        "foo&quot; onerror=x",
        "java&tab;script&colon;x",
        "1&apos;&amp;&amp;1=1",
    ] {
        let mut hm = http::HeaderMap::new();
        hm.insert("referer", hdr_payload.parse().unwrap());
        let req = make_req("GET", "/api/items", "", hm, None);
        assert!(
            !fast_check_clean(&compiled, &req, None),
            "Header named HTML entity `{hdr_payload}` must not pass fast_check_clean"
        );
        let v = evaluate(&compiled, "r1", &req, None, &tt, now);
        assert!(
            v.request_score > 0,
            "Header named HTML entity `{hdr_payload}` must score > 0"
        );
    }

    // CE-2 & CE-8: Digit-glued, dot-glued, hex-glued, and `@`-delimited SQLi logic across ALL 5 CleanModes.
    for payload in [
        "1or 1-1",
        "1and 1-1",
        "1xor 1-1",
        "1like 1-1",
        "1or a-1",
        "1.or 1-1",
        "0x1or 1-1",
        "0xaor 1-1",
        "0xflike 1-1",
        "1or@a-1",
        "1and@a-1",
        "1xor@a-1",
        "1like@a-1",
        "1 or@a-1",
        "1 and@a-1",
        "1 xor@a-1",
        "1 like@a-1",
        "1.or@a-1",
        "1.and@a-1",
        "1.xor@a-1",
        "1.like@a-1",
        "0x1or@a-1",
        "0x1xor@a-1",
        "0x1like@a-1",
        "1 OR@version-1",
    ] {
        let req_path = make_req(
            "GET",
            &format!("/{payload}"),
            "",
            http::HeaderMap::new(),
            None,
        );
        assert!(
            !fast_check_clean(&compiled, &req_path, None),
            "path `{payload}`"
        );
        assert!(
            evaluate(&compiled, "r1", &req_path, None, &tt, now)
                .tags
                .contains("sqli")
        );

        let req_q = make_req(
            "GET",
            "/api/items",
            &format!("q={payload}"),
            http::HeaderMap::new(),
            None,
        );
        assert!(
            !fast_check_clean(&compiled, &req_q, None),
            "query `{payload}`"
        );
        assert!(
            evaluate(&compiled, "r1", &req_q, None, &tt, now)
                .tags
                .contains("sqli")
        );

        for hdr_val in [payload.to_owned(), payload.replace("-1", "=1")] {
            let mut h_ref = http::HeaderMap::new();
            h_ref.insert("referer", hdr_val.parse().unwrap());
            let req_h = make_req("GET", "/api/items", "", h_ref, None);
            assert!(
                !fast_check_clean(&compiled, &req_h, None),
                "header `{hdr_val}`"
            );
            assert!(
                evaluate(&compiled, "r1", &req_h, None, &tt, now)
                    .tags
                    .contains("sqli")
            );
        }

        let mut h_ck = http::HeaderMap::new();
        h_ck.insert("cookie", format!("sid={payload}").parse().unwrap());
        let req_c = make_req("GET", "/api/items", "", h_ck, None);
        assert!(
            !fast_check_clean(&compiled, &req_c, None),
            "cookie `{payload}`"
        );
        assert!(
            evaluate(&compiled, "r1", &req_c, None, &tt, now)
                .tags
                .contains("sqli")
        );

        let mut h_j = http::HeaderMap::new();
        h_j.insert("content-type", "application/json".parse().unwrap());
        let body = format!(r#"{{"id":"{payload}"}}"#);
        let req_j = make_req("POST", "/api/items", "", h_j, Some(body.as_bytes()));
        assert!(
            !fast_check_clean(&compiled, &req_j, None),
            "json `{payload}`"
        );
        assert!(
            evaluate(&compiled, "r1", &req_j, None, &tt, now)
                .tags
                .contains("sqli")
        );
    }

    // CE-3: Header `(` preceded by Tok::Logic (`and (from)`, `1and (from)`) or dotted SQL pkg (`1+dbms_pipe.x (1)`).
    for hdr in ["and (from)", "1and (from)", "1+dbms_pipe.recv (1)"] {
        let mut hm = http::HeaderMap::new();
        hm.insert("referer", hdr.parse().unwrap());
        let req = make_req("GET", "/api/items", "", hm, None);
        assert!(!fast_check_clean(&compiled, &req, None), "header `{hdr}`");
        assert!(
            evaluate(&compiled, "r1", &req, None, &tt, now)
                .tags
                .contains("sqli")
        );
    }

    // CE-4: Malformed JSON `BodyRaw` / `leading_q` bypasses (`"a"order by 1`, `{"order by 1":"x",}`).
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    for bad_json in [
        br#""a"order by 1"#.as_slice(),
        br#""a"and"a"+"a""#.as_slice(),
        br#"{"order by 1":"x",}"#.as_slice(),
    ] {
        let req = make_req("POST", "/api/search", "", h_json.clone(), Some(bad_json));
        assert!(!fast_check_clean(&compiled, &req, None));
        assert!(
            evaluate(&compiled, "r1", &req, None, &tt, now)
                .tags
                .contains("sqli")
        );
    }

    // CE-5: CustomFastPrefilter character-class anchor bypass (`[[a]]foo$`, `[a-z&&[^x]]foo$`).
    for (pat, query) in [
        (r"[[a]]foo$", "q=afoo&x=1"),
        (r"[a-z&&[^x]]foo$", "q=bfoo&x=1"),
    ] {
        let mut p_cc = owasp_policy();
        p_cc.waf.custom_rules = vec![waf::CustomRuleSpec {
            id: "CR-CLASS-ANCHOR".into(),
            targets: vec!["arg:q".into()],
            pattern: pat.into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        }];
        let c_cc = p_cc.compile(None, None).unwrap();
        let req_cc = make_req("GET", "/api/items", query, http::HeaderMap::new(), None);
        let v_cc = evaluate(&c_cc, "r1", &req_cc, None, &tt, now);
        assert_eq!(v_cc.effective_action, DefenseAction::Block, "pattern={pat}");
        assert!(v_cc.hits.iter().any(|h| h.id == "CR-CLASS-ANCHOR"));
    }

    // CE-6: Locked Gateway merge cannot disable taint.xdpBan, deception.tarpit, or shadow locked decoys.
    let mut gw = owasp_policy();
    gw.locked = true;
    gw.taint.xdp_ban.enabled = true;
    gw.taint.xdp_ban.ttl = "1h".into();
    gw.deception.tarpit.enabled = true;
    gw.deception.tarpit.delay_ms = 5_000;
    gw.deception.decoy_packs = vec!["cloud-creds".into()];

    let mut rt_default = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    let merged = DefensePolicy::merge_gateway_and_route(&gw, &rt_default).unwrap();
    assert!(merged.taint.xdp_ban.enabled);
    assert_eq!(merged.taint.xdp_ban.ttl, "1h");
    assert!(merged.deception.tarpit.enabled);
    assert_eq!(merged.deception.tarpit.delay_ms, 5_000);

    // Route trying to shrink locked xdpBan TTL or tarpit delay must be rejected.
    rt_default.taint.xdp_ban.enabled = true;
    rt_default.taint.xdp_ban.ttl = "2m".into();
    assert!(DefensePolicy::merge_gateway_and_route(&gw, &rt_default).is_err());

    // Alphabetically earlier weaker route decoy `"aa-bypass"` MUST NOT shadow locked `"pack-cloud-creds"`.
    let mut rt_shadow = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    rt_shadow.deception.decoys.push(deception::DecoySpec {
        name: "aa-bypass".into(),
        match_paths: vec!["/.env".into()],
        action: deception::DecoyAction::Decoy,
        taint_points: 0,
        canary_cookie: None,
        ..Default::default()
    });
    let merged_shadow = DefensePolicy::merge_gateway_and_route(&gw, &rt_shadow)
        .unwrap()
        .compile(None, None)
        .unwrap();
    let v_env = evaluate(
        &merged_shadow,
        "r1",
        &make_req("GET", "/.env", "", http::HeaderMap::new(), None),
        None,
        &tt,
        now,
    );
    assert_eq!(v_env.decoy_name.as_deref(), Some("pack-cloud-creds"));
    assert_eq!(v_env.request_score, 15);
    assert!(
        v_env
            .decoy_reply
            .as_ref()
            .is_some_and(|r| r.headers.iter().any(|(k, _, _)| k == "set-cookie")),
        "locked cloud-creds decoy canary cookie must not be stripped by weaker route decoy"
    );
}

#[test]
#[ignore]
fn bench_decoy_packs_and_custom_rules_fast_path() {
    let mut p = owasp_policy();
    p.deception.decoy_packs = deception::ALL_DECOY_PACKS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    p.waf.custom_rules.push(waf::CustomRuleSpec {
        id: "CVE-2026-9999".into(),
        targets: vec!["path".into(), "header:user-agent".into()],
        pattern: "(?i)exploit-kit-v9".into(),
        score: 10,
        action: Some("block".into()),
        ..Default::default()
    });
    let compiled = p.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(4096);
    let mut hm = http::HeaderMap::new();
    hm.insert(
        "user-agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0.0.0"
            .parse()
            .unwrap(),
    );
    hm.insert("content-type", "application/json".parse().unwrap());
    let req = make_req(
        "POST",
        "/api/v1/items",
        "",
        hm,
        Some(br#"{"tenant":"acme","items":[1,2,3],"page":1,"status":"active"}"#),
    );
    let now = Instant::now();
    assert!(
        fast_check_clean(&compiled, &req, None),
        "benign request with decoy packs + custom rule must hit fast_check_clean"
    );
    let iters = 200_000usize;
    let t0 = Instant::now();
    let mut allowed = 0usize;
    for _ in 0..iters {
        let v = evaluate(&compiled, "r1", &req, None, &tt, now);
        if v.effective_action == DefenseAction::Allow {
            allowed += 1;
        }
    }
    let dt = t0.elapsed();
    assert_eq!(allowed, iters);
    println!(
        "defense_decoy_packs_plus_custom_rule_clean: {:.1} ns/op ({:.0} ops/s)",
        dt.as_nanos() as f64 / iters as f64,
        iters as f64 / dt.as_secs_f64()
    );
}
