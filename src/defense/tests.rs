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
fn waf_sliding_windows_catch_payloads_past_8kib_across_all_fields() {
    let mut pol = owasp_policy();
    pol.waf.custom_rules.push(waf::CustomRuleSpec {
        id: "VP-JSON-BIG".into(),
        targets: vec!["json:/payload".into()],
        pattern: "evil_gadget_marker".into(),
        score: 20,
        action: Some("block".into()),
        ..Default::default()
    });
    let compiled = pol.compile(None, None).unwrap();
    let now = Instant::now();
    let pad9k = "a".repeat(9_000);
    let pad_boundary = "a".repeat(8_185);

    // 1. Valid JSON string value > 8 KiB (and straddling 8,192 B boundary) + custom rule > 8 KiB.
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    for body in [
        format!(r#"{{"q":"{pad9k}' UNION SELECT password FROM users--"}}"#),
        format!(r#"{{"q":"{pad_boundary}' UNION SELECT password FROM users--"}}"#),
        format!(r#"{{"{pad9k}' UNION SELECT password FROM users--":"ok"}}"#),
    ] {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/api/json",
                "",
                h_json.clone(),
                Some(body.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "JSON payload past 8 KiB bypassed WAF: {v:?}"
        );
        assert!(v.tags.contains("sqli"));
    }

    let custom_json = format!(r#"{{"payload":"{pad9k}evil_gadget_marker"}}"#);
    let v_cr = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/json",
            "",
            h_json,
            Some(custom_json.as_bytes()),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_cr.effective_action, DefenseAction::Block);
    assert!(v_cr.hits.iter().any(|h| h.id == "VP-JSON-BIG"));

    // 2. Form-urlencoded single value & single key > 8 KiB.
    let mut h_form = http::HeaderMap::new();
    h_form.insert(
        "content-type",
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    for form_body in [
        format!("q={pad9k}%27+UNION+SELECT+password+FROM+users--"),
        format!("{pad9k}%27+UNION+SELECT+password+FROM+users--=1"),
    ] {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/api/form",
                "",
                h_form.clone(),
                Some(form_body.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "form field past 8 KiB bypassed WAF: {v:?}"
        );
        assert!(v.tags.contains("sqli"));
    }

    // 3. Multipart non-file body > 8 KiB (single-line, multi-line, and boundary-straddling).
    let mut h_mp = http::HeaderMap::new();
    h_mp.insert(
        "content-type",
        "multipart/form-data; boundary=b8k".parse().unwrap(),
    );
    let mp_single = format!(
        "--b8k\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n{pad9k}' UNION SELECT password FROM users--\r\n--b8k--\r\n"
    );
    let mut mp_multi =
        String::from("--b8k\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n");
    for _ in 0..200 {
        mp_multi.push_str(&"b".repeat(50));
        mp_multi.push_str("\r\n");
    }
    mp_multi.push_str("' UNION SELECT password FROM users--\r\n--b8k--\r\n");
    let mp_straddle = format!(
        "--b8k\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n{pad_boundary}\r\n' UNION SELECT password FROM users--\r\n--b8k--\r\n"
    );
    for mp_body in [mp_single, mp_multi, mp_straddle] {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/api/mp",
                "",
                h_mp.clone(),
                Some(mp_body.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "multipart field past 8 KiB bypassed WAF: {v:?}"
        );
        assert!(v.tags.contains("sqli"));
    }

    // 4. Multipart Content-Disposition padded > 8 KiB (single-line and folded) before filename="shell.php".
    let mp_cd_single = format!(
        "--b8k\r\nContent-Disposition: form-data; name=\"f\"; x=\"{pad9k}\"; filename=\"shell.php\"\r\n\r\nhi\r\n--b8k--\r\n"
    );
    let mp_cd_folded = format!(
        "--b8k\r\nContent-Disposition: form-data; name=\"f\"; x=\"{pad9k}\";\r\n filename=\"shell.php\"\r\n\r\nhi\r\n--b8k--\r\n"
    );
    for mp_cd in [mp_cd_single, mp_cd_folded] {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/upload", "", h_mp.clone(), Some(mp_cd.as_bytes())),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(
            v.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
            "multipart >8 KiB Content-Disposition bypassed WAF-UPLOAD-001: {v:?}"
        );
    }

    // 5. Large HTTP header (>8 KiB) and large single Cookie (>8 KiB).
    let mut h_big_ref = http::HeaderMap::new();
    h_big_ref.insert(
        "referer",
        format!("https://example.com/{pad9k}/' UNION SELECT password FROM users--")
            .parse()
            .unwrap(),
    );
    let v_ref = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/items", "", h_big_ref, None),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ref.effective_action, DefenseAction::Block);
    assert!(v_ref.tags.contains("sqli"));

    let mut h_big_ck = http::HeaderMap::new();
    h_big_ck.insert(
        "cookie",
        format!("sid={pad9k}' UNION SELECT password FROM users--")
            .parse()
            .unwrap(),
    );
    let v_ck = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/api/items", "", h_big_ck, None),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ck.effective_action, DefenseAction::Block);
    assert!(v_ck.tags.contains("sqli"));
}

#[test]
fn multipart_non_file_binary_ct_and_header_flood_cannot_bypass_waf() {
    let compiled = owasp_policy().compile(None, None).unwrap();
    let now = Instant::now();
    let mut h_mp = http::HeaderMap::new();
    h_mp.insert(
        "content-type",
        "multipart/form-data; boundary=bsec".parse().unwrap(),
    );

    // 1. Non-file form field with spoofed binary Content-Type must STILL be inspected.
    for ct in ["image/png", "application/octet-stream", "application/pdf"] {
        let body = format!(
            "--bsec\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: {ct}\r\n\r\n1' UNION SELECT password FROM users--\r\n--bsec--\r\n"
        );
        let v = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/api/form", "", h_mp.clone(), Some(body.as_bytes())),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "non-file multipart field with Content-Type: {ct} bypassed WAF: {v:?}"
        );
        assert!(v.tags.contains("sqli"));
    }

    // 2. Genuine binary file upload (with filename=) remains zero-FP allowed.
    let legit_img = b"--bsec\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"pic.png\"\r\nContent-Type: image/png\r\n\r\nPNG_BIN_1' UNION SELECT 1--\r\n--bsec--\r\n";
    let v_ok = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/upload", "", h_mp.clone(), Some(legit_img)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ok.effective_action, DefenseAction::Allow);

    // 3. Duplicate Content-Disposition smuggling (file + non-file) fails safe and inspects body.
    let dup_cd = b"--bsec\r\nContent-Disposition: form-data; name=\"f\"; filename=\"pic.png\"\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--bsec--\r\n";
    let v_dup = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/form", "", h_mp.clone(), Some(dup_cd)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_dup.effective_action, DefenseAction::Block);

    // 4. 80 dummy Content-Type headers before Content-Disposition must NOT evict WAF-UPLOAD-001.
    let mut ct_flood = String::from("--bsec\r\n");
    for _ in 0..80 {
        ct_flood.push_str("Content-Type: text/plain\r\n");
    }
    ct_flood.push_str(
        "Content-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhi\r\n--bsec--\r\n",
    );
    let v_flood = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/upload", "", h_mp, Some(ct_flood.as_bytes())),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(
        v_flood.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
        "80 dummy Content-Type headers evicted Content-Disposition: {v_flood:?}"
    );
}

#[test]
fn locked_policy_forbids_route_scope_xdp_bypass_and_canonicalizes_v4_mapped_cidrs() {
    // 1. Locked Gateway with xdpBan=true rejects Route switching to taint.scope=route even when allowRouteTaintIsolation=true.
    let mut gw = owasp_policy();
    gw.locked = true;
    gw.allow_route_taint_isolation = true;
    gw.taint.scope = taint::TaintScope::Gateway;
    gw.taint.xdp_ban.enabled = true;
    gw.taint.xdp_ban.ttl = "30m".into();

    let mut rt_escape = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    rt_escape.taint.scope = taint::TaintScope::Route;
    rt_escape.taint.xdp_ban.enabled = false;
    let err = DefensePolicy::merge_gateway_and_route(&gw, &rt_escape).unwrap_err();
    assert!(
        err.to_string().contains("PolicyLocked"),
        "expected PolicyLocked rejecting route-scope XDP ban bypass, got: {err:#}"
    );

    // 2. When xdpBan=false and allowRouteTaintIsolation=true, route isolation succeeds BUT forces inherit_gateway_taint=true.
    gw.taint.xdp_ban.enabled = false;
    rt_escape.taint.inherit_gateway_taint = false;
    let merged = DefensePolicy::merge_gateway_and_route(&gw, &rt_escape).unwrap();
    assert_eq!(merged.taint.scope, taint::TaintScope::Route);
    assert!(
        merged.taint.inherit_gateway_taint,
        "locked Gateway taint enforcement must remain inherited on route-isolated child"
    );

    // Verify runtime: attacker banned on Gateway-scoped route is still blocked on route-isolated child.
    let tt = taint::TaintTable::new(64);
    let now = Instant::now();
    let gw_compiled = gw.compile(None, None).unwrap();
    let rt_compiled = merged.compile(None, None).unwrap();
    let v_atk = evaluate(
        &gw_compiled,
        "gw-route",
        &make_req(
            "GET",
            "/search",
            "q=1'+UNION+SELECT+password+FROM+users--",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &tt,
        now,
    );
    assert_eq!(v_atk.effective_action, DefenseAction::Block);
    let v_child = evaluate(
        &rt_compiled,
        "child-route",
        &make_req("GET", "/clean", "", http::HeaderMap::new(), None),
        None,
        &tt,
        now,
    );
    assert_eq!(
        v_child.effective_action,
        DefenseAction::Block,
        "gateway-banned IP must remain blocked on locked route-isolated child"
    );

    // 3. IPv4-mapped IPv6 CIDRs in bypassCidrs & noXdpBanCidrs match canonicalized IPv4 clients.
    let mut p_cidr = owasp_policy();
    p_cidr.taint.xdp_ban.enabled = true;
    p_cidr.taint.no_xdp_ban_cidrs = vec!["::ffff:198.51.100.0/120".into()];
    let c_no_xdp = p_cidr.compile(None, None).unwrap();
    assert!(c_no_xdp.is_no_xdp_ban_ip("198.51.100.42".parse().unwrap()));
    assert!(c_no_xdp.is_no_xdp_ban_ip("::ffff:198.51.100.42".parse().unwrap()));
    let v_no_xdp = evaluate(
        &c_no_xdp,
        "r1",
        &make_req(
            "GET",
            "/search",
            "q=1'+UNION+SELECT+password+FROM+users--",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_no_xdp.effective_action, DefenseAction::Block);
    assert!(
        !v_no_xdp.should_emit_xdp_ban,
        "IPv4-mapped IPv6 noXdpBanCidr must protect canonicalized IPv4 client"
    );

    let mut p_byp = owasp_policy();
    p_byp.bypass_cidrs = vec!["::ffff:198.51.100.0/120".into()];
    let c_byp = p_byp.compile(None, None).unwrap();
    assert!(c_byp.is_bypass_ip("198.51.100.42".parse().unwrap()));

    // Catch-all IPv4-mapped IPv6 CIDR (::ffff:0.0.0.0/96 -> 0.0.0.0/0) must be rejected.
    let mut p_catchall = owasp_policy();
    p_catchall.bypass_cidrs = vec!["::ffff:0.0.0.0/96".into()];
    assert!(p_catchall.validate().is_err());
}

#[test]
fn forensic_defaults_and_redaction_prevent_credential_leakage() {
    use crate::defense::forensic::{ForensicPolicy, build_forensic_event, build_forensic_log};

    // 1. Default ForensicPolicy disables body preview (opt-in = 0).
    let def_fp = ForensicPolicy::default();
    assert_eq!(def_fp.max_body_preview_bytes, 0);

    let mut pol = owasp_policy();
    pol.waf.custom_rules.push(waf::CustomRuleSpec {
        id: "VP-AUTH-LEAK".into(),
        targets: vec!["header:authorization".into()],
        pattern: "bad_tok".into(),
        score: 20,
        action: Some("block".into()),
        ..Default::default()
    });
    let compiled = pol.compile(None, None).unwrap();
    let now = Instant::now();

    // 2. Default policy omits body_preview; explicit max_body_preview_bytes redacts JSON/form/raw secrets.
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let json_secret = br#"{"user":"alice","password":"super_secret_pw","api_key":"sk_live_999","q":"' UNION SELECT password FROM users--"}"#;
    let req_json = make_req("POST", "/login", "", h_json.clone(), Some(json_secret));
    let v_json = evaluate(
        &compiled,
        "r1",
        &req_json,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_json.effective_action, DefenseAction::Block);

    let ev_def = build_forensic_event("r1", &req_json, &v_json, &def_fp);
    assert!(ev_def.body_preview.is_none());
    assert_eq!(ev_def.sample.as_deref(), Some("[REDACTED]"));

    let log_def = build_forensic_log("r1", &req_json, &v_json, &def_fp, None);
    assert!(
        !log_def
            .attributes
            .iter()
            .any(|a| a.key == "rgnix.defense.body_preview")
    );
    let sample_attr = log_def
        .attributes
        .iter()
        .find(|a| a.key == "rgnix.defense.sample");
    assert!(format!("{sample_attr:?}").contains("[REDACTED]"));

    let opt_in_fp = ForensicPolicy {
        max_body_preview_bytes: 2048,
        ..Default::default()
    };
    let ev_opt = build_forensic_event("r1", &req_json, &v_json, &opt_in_fp);
    let prev = ev_opt.body_preview.as_deref().unwrap();
    assert!(!prev.contains("super_secret_pw"));
    assert!(!prev.contains("sk_live_999"));
    assert!(prev.contains("[REDACTED]"));
    assert!(prev.contains("alice"));

    // Form body with percent-encoded sensitive keys also redacted in opt-in preview.
    let mut h_form = http::HeaderMap::new();
    h_form.insert(
        "content-type",
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    let form_req = make_req(
        "POST",
        "/login",
        "",
        h_form,
        Some(b"user=alice&pass%77ord=hunter2&access%5Ftoken=tok_form_1&q=1'+UNION+SELECT+1--"),
    );
    let v_form = evaluate(
        &compiled,
        "r1",
        &form_req,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    let ev_form = build_forensic_event("r1", &form_req, &v_form, &opt_in_fp);
    let fprev = ev_form.body_preview.as_deref().unwrap();
    assert!(!fprev.contains("hunter2"));
    assert!(!fprev.contains("tok_form_1"));
    assert!(fprev.contains("user=alice"));
    assert_eq!(ev_form.sample.as_deref(), Some("[REDACTED]"));

    // Malformed JSON still scrubs password via text scrubber.
    let bad_json_req = make_req(
        "POST",
        "/login",
        "",
        h_json,
        Some(br#"{"password":"trunc_secret_pw","q":"' UNION SELECT 1--"#),
    );
    let v_bad = evaluate(
        &compiled,
        "r1",
        &bad_json_req,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    let ev_bad = build_forensic_event("r1", &bad_json_req, &v_bad, &opt_in_fp);
    let bprev = ev_bad.body_preview.as_deref().unwrap();
    assert!(!bprev.contains("trunc_secret_pw"));
    assert!(bprev.contains("[REDACTED]"));

    // 3. Percent-encoded sensitive query keys redacted in event & OTLP log.
    let req_enc_q = make_req(
        "GET",
        "/oauth",
        "access%5Ftoken=secret_q_1&api%5fkey=secret_q_2&%70assword=secret_q_3&id=1'+UNION+SELECT+1--",
        http::HeaderMap::new(),
        None,
    );
    let v_enc_q = evaluate(
        &compiled,
        "r1",
        &req_enc_q,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    let ev_q = build_forensic_event("r1", &req_enc_q, &v_enc_q, &def_fp);
    for secret in ["secret_q_1", "secret_q_2", "secret_q_3"] {
        assert!(
            !ev_q.query.contains(secret),
            "query leaked {secret}: {}",
            ev_q.query
        );
        assert!(
            !ev_q.sample.as_deref().unwrap_or("").contains(secret),
            "sample leaked {secret}: {:?}",
            ev_q.sample
        );
    }
    let log_q = build_forensic_log("r1", &req_enc_q, &v_enc_q, &def_fp, None);
    let log_q_dbg = format!("{:?}", log_q.attributes);
    for secret in ["secret_q_1", "secret_q_2", "secret_q_3"] {
        assert!(!log_q_dbg.contains(secret), "OTLP log leaked {secret}");
    }

    // 4. Cookie & Authorization header matches redact primary_sample in verdict, event, and OTLP log.
    let mut h_ck = http::HeaderMap::new();
    h_ck.insert(
        "cookie",
        "session=sess_secret_xyz' UNION SELECT password FROM users--"
            .parse()
            .unwrap(),
    );
    let req_ck = make_req("GET", "/api", "", h_ck, None);
    let v_ck = evaluate(
        &compiled,
        "r1",
        &req_ck,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_ck.effective_action, DefenseAction::Block);
    assert_eq!(v_ck.primary_sample.as_deref(), Some("[REDACTED]"));
    let ev_ck = build_forensic_event("r1", &req_ck, &v_ck, &def_fp);
    assert_eq!(ev_ck.sample.as_deref(), Some("[REDACTED]"));
    assert!(!format!("{ev_ck:?}").contains("sess_secret_xyz"));

    let mut h_auth = http::HeaderMap::new();
    h_auth.insert(
        "authorization",
        "Bearer bad_tok_secret_777".parse().unwrap(),
    );
    let req_auth = make_req("GET", "/api", "", h_auth, None);
    let v_auth = evaluate(
        &compiled,
        "r1",
        &req_auth,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_auth.effective_action, DefenseAction::Block);
    assert_eq!(v_auth.primary_sample.as_deref(), Some("[REDACTED]"));
    let ev_auth = build_forensic_event("r1", &req_auth, &v_auth, &def_fp);
    assert_eq!(ev_auth.sample.as_deref(), Some("[REDACTED]"));
    assert!(!format!("{ev_auth:?}").contains("bad_tok_secret_777"));
}

#[test]
fn compressed_request_bodies_inspected_and_anomalies_flagged() {
    use std::io::Write;

    let compiled = owasp_policy().compile(None, None).unwrap();
    let now = Instant::now();

    let gzip_bytes = |data: &[u8]| {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    };
    let zlib_bytes = |data: &[u8]| {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    };
    let raw_deflate_bytes = |data: &[u8]| {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    };
    let brotli_bytes = |data: &[u8]| {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 18);
            enc.write_all(data).unwrap();
        }
        out
    };

    // 1. Gzip-compressed JSON SQLi (including concatenated multi-member gzip) is caught.
    let mut h_gz_json = http::HeaderMap::new();
    h_gz_json.insert("content-type", "application/json".parse().unwrap());
    h_gz_json.insert("content-encoding", "gzip".parse().unwrap());
    let gz_sqli = gzip_bytes(br#"{"q":"1' UNION SELECT password FROM users--"}"#);
    let v_gz = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/search", "", h_gz_json.clone(), Some(&gz_sqli)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_gz.effective_action, DefenseAction::Block);
    assert!(v_gz.tags.contains("sqli"));

    let mut multi_gz = gzip_bytes(b"{\"a\":\"ok\",");
    multi_gz.extend_from_slice(&gzip_bytes(
        br#""q":"1' UNION SELECT password FROM users--"}"#,
    ));
    let v_mgz = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/search",
            "",
            h_gz_json.clone(),
            Some(&multi_gz),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_mgz.effective_action, DefenseAction::Block);
    assert!(v_mgz.tags.contains("sqli"));

    // 2. Benign gzip-compressed JSON stays Allowed at score 0 (zero FP).
    let gz_clean = gzip_bytes(br#"{"user":"alice","page":1,"active":true}"#);
    let v_clean = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/search",
            "",
            h_gz_json.clone(),
            Some(&gz_clean),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert_eq!(v_clean.effective_action, DefenseAction::Allow);
    assert_eq!(v_clean.request_score, 0);

    // 3. Deflate (both RFC 1950 zlib and RFC 1951 raw deflate) form SQLi/XSS caught.
    let mut h_def_form = http::HeaderMap::new();
    h_def_form.insert(
        "content-type",
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    h_def_form.insert("content-encoding", "deflate".parse().unwrap());
    for payload in [
        zlib_bytes(b"q=1%27+UNION+SELECT+password+FROM+users--"),
        raw_deflate_bytes(b"q=%3Cscript%3Ealert(1)%3C/script%3E"),
    ] {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/api/form", "", h_def_form.clone(), Some(&payload)),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v.effective_action, DefenseAction::Block);
    }

    // 4. Brotli-compressed multipart upload catches WAF-UPLOAD-001.
    let mut h_br_mp = http::HeaderMap::new();
    h_br_mp.insert(
        "content-type",
        "multipart/form-data; boundary=bbr".parse().unwrap(),
    );
    h_br_mp.insert("content-encoding", "br".parse().unwrap());
    let br_mp = brotli_bytes(
        b"--bbr\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhi\r\n--bbr--\r\n",
    );
    let v_br = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/upload", "", h_br_mp, Some(&br_mp)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_br.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

    // 5. Gzip zip-bomb triggers WAF-PROTO-001 (ratio exceeded) without OOM.
    let bomb = gzip_bytes(&vec![b'A'; 200_000]);
    assert!(bomb.len() < 2048);
    let v_bomb = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/search", "", h_gz_json.clone(), Some(&bomb)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_bomb.hits.iter().any(|h| h.id == "WAF-PROTO-001"));
    assert!(v_bomb.request_score >= 10);

    // 6. Corrupted gzip, stacked encodings, and unsupported encoding (zstd) emit WAF-PROTO-001 (never score 0).
    let v_corrupt = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/search",
            "",
            h_gz_json,
            Some(b"not-valid-gzip"),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_corrupt.hits.iter().any(|h| h.id == "WAF-PROTO-001"));
    assert!(v_corrupt.request_score >= 6);

    let mut h_stacked = http::HeaderMap::new();
    h_stacked.insert("content-type", "application/json".parse().unwrap());
    h_stacked.insert("content-encoding", "gzip, br".parse().unwrap());
    let v_stacked = evaluate(
        &compiled,
        "r1",
        &make_req("POST", "/api/search", "", h_stacked, Some(&gz_clean)),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_stacked.hits.iter().any(|h| h.id == "WAF-PROTO-001"));
    assert!(v_stacked.request_score >= 6);

    let mut h_zstd = http::HeaderMap::new();
    h_zstd.insert("content-type", "application/json".parse().unwrap());
    h_zstd.insert("content-encoding", "zstd".parse().unwrap());
    let v_zstd = evaluate(
        &compiled,
        "r1",
        &make_req(
            "POST",
            "/api/search",
            "",
            h_zstd,
            Some(b"\x28\xb5\x2f\xfd\x00\x58\x00\x00"),
        ),
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(v_zstd.hits.iter().any(|h| h.id == "WAF-PROTO-001"));
    assert!(v_zstd.request_score >= 6);

    // 7. Truncated prefix gzip (body.complete = false) inspects prefix cleanly without false malformed hit.
    let mut prefix_pol = owasp_policy();
    prefix_pol.waf.body_inspect.mode = "prefix".into();
    let c_prefix = prefix_pol.compile(None, None).unwrap();
    let long_clean = format!(
        r#"{{"items":[{}]}}"#,
        (0..500)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let gz_long = gzip_bytes(long_clean.as_bytes());
    let trunc_len = (gz_long.len() / 2).max(32);
    let mut h_p = http::HeaderMap::new();
    h_p.insert("content-type", "application/json".parse().unwrap());
    h_p.insert("content-encoding", "gzip".parse().unwrap());
    let mut req_trunc = make_req("POST", "/api/items", "", h_p, Some(&gz_long[..trunc_len]));
    req_trunc.body.as_mut().unwrap().complete = false;
    let v_trunc = evaluate(
        &c_prefix,
        "r1",
        &req_trunc,
        None,
        &taint::TaintTable::new(64),
        now,
    );
    assert!(
        !v_trunc.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "prefix-truncated valid gzip must not false-positive WAF-PROTO-001: {v_trunc:?}"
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

#[test]
fn differential_http_fast_allow_never_has_false_negatives_vs_full_evaluate() {
    use crate::defense::{FastDefenseOutcome, HttpDefenseView, try_fast_allow_http};
    use std::net::{IpAddr, Ipv4Addr};

    let mut p = owasp_policy();
    p.waf.body_inspect.mode = "off".into();
    p.waf.extra_headers = vec!["x-custom-id".into(), "host".into()];
    p.waf.custom_rules.push(waf::CustomRuleSpec {
        id: "CUSTOM-001".into(),
        targets: vec!["path".into(), "header:x-custom-id".into()],
        pattern: "(?i)evil-token".into(),
        score: 10,
        action: Some("block".into()),
        ..Default::default()
    });
    p.deception.decoy_packs = vec!["k8s-secrets".into(), "git-devops".into()];
    p.deception.decoys.push(deception::DecoySpec {
        name: "canary-admin".into(),
        match_paths: vec!["/secret-admin".into()],
        canary_cookie: Some("rgnix_c".into()),
        ..Default::default()
    });
    p.bypass_cidrs = vec!["10.99.0.0/16".into()];
    let compiled = p.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(1024);
    let now = Instant::now();
    let tainted_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    tt.record(
        tainted_ip,
        0,
        taint::TaintScope::Gateway,
        25,
        taint::TaintLevel::Banned,
        10,
        25,
        std::time::Duration::from_secs(600),
        "sqli",
        now,
    );

    let paths = [
        "/api/v1/items",
        "/api/v1/users/42",
        "/secret-admin",
        "/.git/config",
        "/api/evil-token/x",
        "/search",
        "/%2e%2e/etc/passwd",
    ];
    let queries = [
        "",
        "page=1&limit=20",
        "id=1' OR '1'='1",
        "q=<script>alert(1)</script>",
    ];
    let header_cases: Vec<Vec<(&str, Vec<u8>)>> = vec![
        vec![("user-agent", b"Mozilla/5.0 Chrome/124".to_vec())],
        vec![("user-agent", b"sqlmap/1.8".to_vec())],
        vec![("cookie", b"session=abc123".to_vec())],
        vec![("cookie", b"rgnix_c=cnry_fake".to_vec())],
        vec![("cookie", b"s=' UNION SELECT 1--".to_vec())],
        vec![("x-custom-id", b"safe-123".to_vec())],
        vec![("x-custom-id", b"prefix-evil-token".to_vec())],
        vec![("x-rgnix-defense-action", b"allow".to_vec())],
        vec![("referer", vec![0xff, 0xfe, b'a'])],
        vec![("content-encoding", b"gzip".to_vec())],
        vec![
            ("user-agent", b"Mozilla/5.0".to_vec()),
            ("user-agent", b"sqlmap".to_vec()),
        ],
    ];
    let ips = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        tainted_ip,
        IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2)),
    ];

    let route_id = "diff-route";
    let rh = taint::route_hash(route_id);
    let mut fast_allows = 0usize;
    let mut fallbacks = 0usize;

    for &ip in &ips {
        for &path in &paths {
            for &query in &queries {
                for hlist in &header_cases {
                    let mut hm = http::HeaderMap::new();
                    for (k, v) in hlist {
                        let name = http::header::HeaderName::from_bytes(k.as_bytes()).unwrap();
                        let val = http::header::HeaderValue::from_bytes(v).unwrap();
                        hm.append(name, val);
                    }
                    let raw_uri = if query.is_empty() {
                        path.to_owned()
                    } else {
                        format!("{path}?{query}")
                    };
                    let mut pre_flags = 0u8;
                    for (k, v) in hm.iter() {
                        pre_flags |= scan_http_header_flag(k, v);
                    }
                    let view = HttpDefenseView {
                        path,
                        raw_uri: Some(&raw_uri),
                        query,
                        host: "example.test",
                        remote_ip: ip,
                        headers: &hm,
                        pre_scan: None,
                    };
                    let view_pre = HttpDefenseView {
                        path,
                        raw_uri: Some(&raw_uri),
                        query,
                        host: "example.test",
                        remote_ip: ip,
                        headers: &hm,
                        pre_scan: Some(pre_flags),
                    };
                    let fast = try_fast_allow_http(&compiled, rh, &view, &tt, now);
                    let fast_pre = try_fast_allow_http(&compiled, rh, &view_pre, &tt, now);
                    assert_eq!(
                        fast, fast_pre,
                        "pre_scan mismatch on path={path:?} query={query:?} headers={hlist:?}"
                    );
                    let req = crate::script::RequestData {
                        method: "GET".into(),
                        path: path.into(),
                        query: query.into(),
                        host: "example.test".into(),
                        remote_addr: ip.to_string(),
                        headers: crate::script::RequestHeaders::from_http(&hm),
                        ..Default::default()
                    };
                    let full = evaluate(&compiled, route_id, &req, Some(&raw_uri), &tt, now);
                    if fast == FastDefenseOutcome::CleanAllow {
                        fast_allows += 1;
                        assert_eq!(
                            full.effective_action,
                            DefenseAction::Allow,
                            "FALSE NEGATIVE: fast_allow returned CleanAllow on path={path:?} query={query:?} ip={ip} headers={hlist:?}, full={full:?}"
                        );
                        assert!(full.hits.is_empty(), "hits on fast allow: {full:?}");
                        assert!(!full.forensic_triggered);
                        assert!(!full.should_emit_xdp_ban);
                        assert!(!full.was_trapped);
                        assert_eq!(full.request_score, 0);
                        assert_eq!(full.taint_boost, 0);
                    } else {
                        fallbacks += 1;
                    }
                }
            }
        }
    }
    assert!(fast_allows > 20, "expected clean requests to hit fast path");
    assert!(
        fallbacks > 50,
        "expected dirty/tainted/decoy requests to fall back"
    );
}

#[test]
fn waf_audit_regression_bypasses_and_locked_exclusions() {
    let pol = owasp_policy();
    let compiled = pol.compile(None, None).unwrap();
    let now = Instant::now();
    let eval_fresh = |req: &crate::script::RequestData| {
        evaluate(&compiled, "r1", req, None, &taint::TaintTable::new(64), now)
    };

    // 1. Content-Type parameters containing "+json" must not misclassify multipart/form bodies.
    let mut h_mp = http::HeaderMap::new();
    h_mp.insert(
        "content-type",
        "multipart/form-data; boundary=abc+json".parse().unwrap(),
    );
    let mp_body = b"--abc+json\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--abc+json--\r\n";
    let v_mp = eval_fresh(&make_req("POST", "/submit", "", h_mp, Some(mp_body)));
    assert_eq!(
        v_mp.effective_action,
        DefenseAction::Block,
        "multipart boundary containing +json must still be inspected as multipart"
    );

    let mut h_form = http::HeaderMap::new();
    h_form.insert(
        "content-type",
        "application/x-www-form-urlencoded; x=+json"
            .parse()
            .unwrap(),
    );
    let v_form = eval_fresh(&make_req(
        "POST",
        "/submit",
        "",
        h_form,
        Some(b"q=1'+UNION+SELECT+password+FROM+users--"),
    ));
    assert_eq!(
        v_form.effective_action,
        DefenseAction::Block,
        "urlencoded Content-Type parameter containing +json must still decode form '+' and inspect"
    );

    // 2. Cookie name SQLi, bare cookie without '=', and empty-value cookie must all be inspected.
    for cookie in [
        "1' UNION SELECT password FROM users--=1",
        "1' UNION SELECT password FROM users--",
        "1' UNION SELECT password FROM users--=",
    ] {
        let mut h = http::HeaderMap::new();
        h.insert("cookie", cookie.parse().unwrap());
        let v = eval_fresh(&make_req("GET", "/app", "", h, None));
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "cookie payload {cookie:?} must be blocked"
        );
    }

    // 3. Deeply nested JSON (>16 levels) using \uXXXX escapes must still be decoded in raw fallback.
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let deep_json = format!(
        "{}\"1\\u0027 UNION SELECT password FROM users--\"{}",
        "[".repeat(20),
        "]".repeat(20)
    );
    let v_deep = eval_fresh(&make_req(
        "POST",
        "/api",
        "",
        h_json,
        Some(deep_json.as_bytes()),
    ));
    assert_eq!(
        v_deep.effective_action,
        DefenseAction::Block,
        "deep JSON raw fallback must decode \\uXXXX escapes"
    );

    // 4. Multipart duplicate boundary= and empty filename="" must not allow body bypass.
    let mut h_dup = http::HeaderMap::new();
    h_dup.insert(
        "content-type",
        "multipart/form-data; boundary=a; boundary=b"
            .parse()
            .unwrap(),
    );
    let dup_body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--b--\r\n";
    let v_dup = eval_fresh(&make_req("POST", "/upload", "", h_dup, Some(dup_body)));
    assert!(
        v_dup.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "duplicate multipart boundary must emit WAF-PROTO-001: {:?}",
        v_dup.hits
    );
    assert_eq!(v_dup.effective_action, DefenseAction::Block);

    let mut h_empty_fn = http::HeaderMap::new();
    h_empty_fn.insert(
        "content-type",
        "multipart/form-data; boundary=bnd".parse().unwrap(),
    );
    let empty_fn_body = b"--bnd\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--bnd--\r\n";
    let v_efn = eval_fresh(&make_req(
        "POST",
        "/upload",
        "",
        h_empty_fn,
        Some(empty_fn_body),
    ));
    assert_eq!(
        v_efn.effective_action,
        DefenseAction::Block,
        "empty filename=\"\" must not skip body scanning"
    );

    // 5. Stacked and unsupported Content-Encoding must fail closed (score >= 20 -> Block).
    for ce in ["gzip, deflate", "br"] {
        let mut h = http::HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        h.insert("content-encoding", ce.parse().unwrap());
        let v = eval_fresh(&make_req("POST", "/api", "", h, Some(b"opaque-payload")));
        assert_eq!(
            v.effective_action,
            DefenseAction::Block,
            "Content-Encoding {ce:?} must fail closed"
        );
    }

    // 6. Locked Gateway rejects catch-all route exclusions while permitting scoped ones.
    let mut gw = owasp_policy();
    gw.locked = true;
    gw.allow_route_exclusions = true;
    for bad in [
        waf::ExclusionSpec {
            path_prefix: Some("/api".into()),
            rulesets: vec!["*".into()],
            ..Default::default()
        },
        waf::ExclusionSpec {
            path_prefix: Some("/".into()),
            skip_body: true,
            ..Default::default()
        },
        waf::ExclusionSpec {
            skip_body: true,
            ..Default::default()
        },
        waf::ExclusionSpec {
            path_prefix: Some("/".into()),
            ..Default::default()
        },
        waf::ExclusionSpec {
            path_prefix: Some("/api".into()),
            ..Default::default()
        },
    ] {
        let mut rt = gw.clone();
        rt.waf.exclusions = vec![bad.clone()];
        assert!(
            DefensePolicy::merge_gateway_and_route(&gw, &rt).is_err(),
            "locked Gateway must reject broad route exclusion {bad:?}"
        );
    }
    for good in [
        waf::ExclusionSpec {
            path_prefix: Some("/api/upload".into()),
            skip_body: true,
            ..Default::default()
        },
        waf::ExclusionSpec {
            path_prefix: Some("/api/webhook".into()),
            target: Some("arg:payload".into()),
            rule_ids: vec!["WAF-XSS-001".into()],
            ..Default::default()
        },
    ] {
        let mut rt = gw.clone();
        rt.waf.exclusions = vec![good.clone()];
        assert!(
            DefensePolicy::merge_gateway_and_route(&gw, &rt).is_ok(),
            "locked Gateway must allow scoped route exclusion {good:?}"
        );
    }
}
