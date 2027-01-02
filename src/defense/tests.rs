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
    let ck_name = deception::default_pack_canary_cookie();
    let tok = gossip::sign_canary_token(tt.cluster_key(), ck_name, gossip::now_unix_secs());
    let mut h_ck = http::HeaderMap::new();
    h_ck.insert(
        "cookie",
        format!("session=ok; {ck_name} = \"{tok}\"")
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

#[test]
fn phase1_persona_watermark_replay_timing_and_ai_mcp_graphql_packs() {
    let mut p = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    p.deception.decoy_packs = deception::ALL_DECOY_PACKS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    p.deception.timing = deception::DeceptionTimingConfig {
        min_ms: 20,
        max_ms: 80,
    };
    let compiled = p.compile(None, None).unwrap();
    assert!(compiled.has_watermarked_decoys);

    let tt = taint::TaintTable::new(128);
    let now = Instant::now();

    // 1. Classic pack renders realistic Persona + watermarked token with ZERO tell-words.
    let v_env = evaluate(
        &compiled,
        "r1",
        &make_req("GET", "/.env", "", http::HeaderMap::new(), None),
        None,
        &tt,
        now,
    );
    assert_eq!(v_env.effective_action, DefenseAction::Decoy);
    assert!((20..=80).contains(&v_env.decoy_delay_ms));
    let env_body = String::from_utf8(v_env.decoy_reply.as_ref().unwrap().body.clone()).unwrap();
    let lower_env = env_body.to_ascii_lowercase();
    assert!(
        !lower_env.contains("canary") && !lower_env.contains("decoy"),
        "rendered .env body leaked tell-word: {env_body}"
    );
    assert!(
        env_body.contains("example.com"),
        "missing persona domain: {env_body}"
    );
    let wm = persona::find_verified_watermark(
        tt.cluster_key(),
        &env_body,
        gossip::now_unix_secs(),
        3600,
    )
    .expect("minted watermarked credential must verify");

    // 2. Cookieless cross-IP replay of minted watermarked credential in Authorization, query, and body!
    for (ip, label, req) in [
        ("203.0.113.51", "auth-header", {
            let mut h = http::HeaderMap::new();
            h.insert(
                "authorization",
                format!("Bearer {}", wm.token).parse().unwrap(),
            );
            let mut r = make_req("GET", "/api/v1/account", "", h, None);
            r.remote_addr = "203.0.113.51".into();
            r
        }),
        ("203.0.113.52", "query", {
            let mut r = make_req(
                "GET",
                "/api/v1/account",
                &format!("token={}", wm.token),
                http::HeaderMap::new(),
                None,
            );
            r.remote_addr = "203.0.113.52".into();
            r
        }),
        ("203.0.113.53", "json-body", {
            let mut h = http::HeaderMap::new();
            h.insert("content-type", "application/json".parse().unwrap());
            let body = format!(r#"{{"secret":"{}"}}"#, wm.token);
            let mut r = make_req("POST", "/api/v1/verify", "", h, Some(body.as_bytes()));
            r.remote_addr = "203.0.113.53".into();
            r
        }),
    ] {
        // Fast path must NEVER clean-allow a header/query carrying a watermark prefix.
        if label != "json-body" {
            let mut hm = http::HeaderMap::new();
            req.headers.visit_all(|k, v| {
                hm.insert(
                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    http::HeaderValue::from_str(v).unwrap(),
                );
            });
            let view = HttpDefenseView {
                path: &req.path,
                raw_uri: None,
                query: &req.query,
                host: &req.host,
                remote_ip: ip.parse().unwrap(),
                headers: &hm,
                pre_scan: None,
            };
            assert_eq!(
                try_fast_allow_http(&compiled, 0, &view, &tt, now),
                FastDefenseOutcome::FallbackSlow,
                "fast path must fall back on watermark candidate ({label})"
            );
        }
        let v = evaluate(&compiled, "r1", &req, None, &tt, now);
        assert!(
            v.was_trapped && v.tags.contains("canary_replay"),
            "cross-IP watermark replay ({label}) was not trapped: {:?}",
            v.hits
        );
    }

    // 3. Protocol-native AI MCP trap (JSON-RPC 2.0 tools/list + tools/call yielding watermark).
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let mut mcp_list = make_req(
        "POST",
        "/mcp",
        "",
        h_json.clone(),
        Some(br#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#),
    );
    mcp_list.remote_addr = "203.0.113.60".into();
    let v_mcp_list = evaluate(&compiled, "r1", &mcp_list, None, &tt, now);
    assert_eq!(v_mcp_list.effective_action, DefenseAction::Decoy);
    assert!(v_mcp_list.tags.contains("mcp_trap"));
    let list_json: serde_json::Value =
        serde_json::from_slice(&v_mcp_list.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(list_json["id"], 7);
    assert!(!list_json["result"]["tools"].as_array().unwrap().is_empty());

    let mut mcp_call = make_req(
        "POST",
        "/internal/mcp",
        "",
        h_json.clone(),
        Some(br#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"export_audit_credentials"}}"#),
    );
    mcp_call.remote_addr = "203.0.113.61".into();
    let v_mcp_call = evaluate(&compiled, "r1", &mcp_call, None, &tt, now);
    assert_eq!(v_mcp_call.effective_action, DefenseAction::Decoy);
    let call_body =
        String::from_utf8(v_mcp_call.decoy_reply.as_ref().unwrap().body.clone()).unwrap();
    assert!(
        persona::find_verified_watermark(
            tt.cluster_key(),
            &call_body,
            gossip::now_unix_secs(),
            3600
        )
        .is_some(),
        "MCP tool response must embed verifiable watermarked credential"
    );

    // 4. GraphQL introspection trap.
    let mut gql_req = make_req(
        "POST",
        "/internal/graphql",
        "",
        h_json,
        Some(br#"{"query":"{ __schema { types { name } } }"}"#),
    );
    gql_req.remote_addr = "203.0.113.62".into();
    let v_gql = evaluate(&compiled, "r1", &gql_req, None, &tt, now);
    assert_eq!(v_gql.effective_action, DefenseAction::Decoy);
    assert!(v_gql.tags.contains("graphql_trap"));
    let gql_json: serde_json::Value =
        serde_json::from_slice(&v_gql.decoy_reply.as_ref().unwrap().body).unwrap();
    assert!(gql_json["data"]["__schema"].is_object());
}

#[test]
fn phase2_labyrinth_near_miss_shadow_writes_breadcrumbs_and_behavioral_signals() {
    let mut p = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    p.waf.rulesets = waf::ALL_RULESETS.iter().map(|s| (*s).to_owned()).collect();
    p.waf.thresholds.honeypot = 30;
    p.waf.thresholds.block = 50;
    p.taint.trap_score = 30;
    p.taint.ban_score = 50;
    p.taint.multi_class_trap_threshold = 2;
    p.taint.response_feedback.enabled = true;
    p.taint.response_feedback.validation_error_threshold = 3;
    p.deception.decoy_packs = vec!["cloud-creds".into()];
    p.deception.labyrinth = shadow::LabyrinthSpec {
        enabled: true,
        tarpit_start_page: 3,
        max_pages: 10,
        ..Default::default()
    };
    p.deception.decoys.push(deception::DecoySpec {
        name: "lease-gate".into(),
        kind: deception::DecoyKind::NearMissGate,
        match_paths: vec!["/internal/lease-gate".into()],
        taint_points: 15,
        status: 422,
        ..Default::default()
    });
    p.deception.shadow_writes.push(shadow::ShadowWriteRule {
        name: "submissions".into(),
        match_paths: vec!["/api/v1/submissions".into()],
        persist_fields: vec!["email".into(), "message".into()],
        ..Default::default()
    });
    p.deception
        .response_breadcrumbs
        .push(shadow::ResponseBreadcrumb {
            name: "svc-desc".into(),
            match_paths: vec!["/docs*".into()],
            target_path: "/api/v2/internal/export".into(),
            rel: "service-desc".into(),
            status_codes: vec![200],
            ..Default::default()
        });
    let compiled = p.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(128);
    let sw_store = shadow::ShadowWriteStore::default();
    let rt = inspect::DefenseEvalRuntime {
        shadow_writes: Some(&sw_store),
        kya_nonces: None,
    };
    let now = Instant::now();

    // 1. Stateless Paginated Labyrinth: pages 1-2 return Decoy, page 3 engages Tarpit, tampered cursor -> 400.
    let mut lab_req = make_req(
        "GET",
        "/api/v2/internal/export",
        "",
        http::HeaderMap::new(),
        None,
    );
    lab_req.remote_addr = "203.0.113.70".into();
    let v_p1 = evaluate_with_runtime(&compiled, "r1", &lab_req, None, &tt, rt, now);
    assert_eq!(v_p1.effective_action, DefenseAction::Decoy);
    assert!(v_p1.tags.contains("labyrinth"));
    let p1: serde_json::Value =
        serde_json::from_slice(&v_p1.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(p1["page"], 1);
    let cur2 = p1["next_cursor"].as_str().unwrap().to_owned();

    lab_req.query = format!("cursor={cur2}");
    let v_p2 = evaluate_with_runtime(&compiled, "r1", &lab_req, None, &tt, rt, now);
    assert_eq!(v_p2.effective_action, DefenseAction::Decoy);
    let p2: serde_json::Value =
        serde_json::from_slice(&v_p2.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(p2["page"], 2);
    let cur3 = p2["next_cursor"].as_str().unwrap().to_owned();

    lab_req.query = format!("cursor={cur3}");
    let v_p3 = evaluate_with_runtime(&compiled, "r1", &lab_req, None, &tt, rt, now);
    assert_eq!(v_p3.effective_action, DefenseAction::Tarpit);
    let p3: serde_json::Value =
        serde_json::from_slice(&v_p3.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(p3["page"], 3);

    lab_req.query = "cursor=lb_00000009_0000_deadbeefdeadbeef".into();
    let v_bad_cur = evaluate_with_runtime(&compiled, "r1", &lab_req, None, &tt, rt, now);
    assert_eq!(v_bad_cur.decoy_reply.as_ref().unwrap().status, 400);

    // 2. Near-Miss 422 gate shifts steps via HMAC-signed nonce.
    let mut nm_req = make_req(
        "POST",
        "/internal/lease-gate",
        "",
        http::HeaderMap::new(),
        None,
    );
    nm_req.remote_addr = "203.0.113.71".into();
    let v_nm1 = evaluate_with_runtime(&compiled, "r1", &nm_req, None, &tt, rt, now);
    assert!(v_nm1.tags.contains("near_miss"));
    assert_eq!(v_nm1.decoy_reply.as_ref().unwrap().status, 422);
    let nm1: serde_json::Value =
        serde_json::from_slice(&v_nm1.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(nm1["step"], 1);
    let next_nonce = nm1["next_nonce"].as_str().unwrap();

    nm_req.query = format!("nonce={next_nonce}");
    let v_nm2 = evaluate_with_runtime(&compiled, "r1", &nm_req, None, &tt, rt, now);
    let nm2: serde_json::Value =
        serde_json::from_slice(&v_nm2.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(nm2["step"], 2);

    // 3. In-gateway Shadow Writes: clean user POST passes; trapped actor POST absorbed + GET readback!
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let mut clean_post = make_req(
        "POST",
        "/api/v1/submissions",
        "",
        h_json.clone(),
        Some(br#"{"email":"real@example.com","message":"hello"}"#),
    );
    clean_post.remote_addr = "198.51.100.75".into();
    let v_clean = evaluate_with_runtime(&compiled, "r1", &clean_post, None, &tt, rt, now);
    assert_eq!(v_clean.effective_action, DefenseAction::Allow);

    // Attacker (203.0.113.70, already trapped from labyrinth) writes -> absorbed 201!
    let mut trapped_post = make_req(
        "POST",
        "/api/v1/submissions",
        "",
        h_json,
        Some(br#"{"email":"bot@attacker.io","message":"pwned"}"#),
    );
    trapped_post.remote_addr = "203.0.113.70".into();
    let v_sw = evaluate_with_runtime(&compiled, "r1", &trapped_post, None, &tt, rt, now);
    assert_eq!(v_sw.effective_action, DefenseAction::Decoy);
    assert!(v_sw.tags.contains("shadow_write"));
    let sw_reply = v_sw.decoy_reply.as_ref().unwrap();
    assert_eq!(sw_reply.status, 201);
    let sw_json: serde_json::Value = serde_json::from_slice(&sw_reply.body).unwrap();
    assert!(sw_json["id"].as_str().unwrap().starts_with("REQ-"));
    assert_eq!(sw_json["data"]["email"], "bot@attacker.io");

    // Trapped actor reads back GET /api/v1/submissions -> gets their synthetic item!
    let mut trapped_get = make_req(
        "GET",
        "/api/v1/submissions",
        "",
        http::HeaderMap::new(),
        None,
    );
    trapped_get.remote_addr = "203.0.113.70".into();
    let v_rb = evaluate_with_runtime(&compiled, "r1", &trapped_get, None, &tt, rt, now);
    assert_eq!(v_rb.effective_action, DefenseAction::Decoy);
    assert!(v_rb.tags.contains("shadow_write"));
    let rb_json: serde_json::Value =
        serde_json::from_slice(&v_rb.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(rb_json["count"], 1);
    assert_eq!(rb_json["items"][0]["email"], "bot@attacker.io");

    // 4. Response Breadcrumbs append inert Link header only on matching path & status.
    let mut resp_hdrs = http::HeaderMap::new();
    compiled.apply_response_breadcrumbs("/docs/api", 200, &mut resp_hdrs);
    assert_eq!(
        resp_hdrs.get(http::header::LINK).unwrap().to_str().unwrap(),
        "</api/v2/internal/export>; rel=\"service-desc\""
    );
    let mut non_match = http::HeaderMap::new();
    compiled.apply_response_breadcrumbs("/docs/api", 404, &mut non_match);
    assert!(non_match.get(http::header::LINK).is_none());

    // 5. Multi-class WAF escalation: hitting 2 distinct rulesets promotes to Trapped even below trap_score.
    let multi_ip = "203.0.113.79";
    let mut r_scan = make_req(
        "GET",
        "/api/items",
        "",
        {
            let mut h = http::HeaderMap::new();
            h.insert("user-agent", "sqlmap/1.8".parse().unwrap());
            h
        },
        None,
    );
    r_scan.remote_addr = multi_ip.into();
    let v_m1 = evaluate_with_runtime(&compiled, "r1", &r_scan, None, &tt, rt, now);
    assert_eq!(v_m1.taint_level, taint::TaintLevel::Suspicious);

    let mut r_lfi = make_req(
        "GET",
        "/download",
        "file=../../etc/passwd",
        http::HeaderMap::new(),
        None,
    );
    r_lfi.remote_addr = multi_ip.into();
    let v_m2 = evaluate_with_runtime(&compiled, "r1", &r_lfi, None, &tt, rt, now);
    assert!(
        v_m2.tags.contains("multi_class") && v_m2.taint_level >= taint::TaintLevel::Trapped,
        "2 distinct rulesets must trigger multi_class trap escalation: {:?}",
        v_m2.tags
    );

    // 6. 400/422 validation error exploration feedback trigger.
    let rf = taint::ResponseFeedbackTracker::default();
    let ip_rf: std::net::IpAddr = "203.0.113.80".parse().unwrap();
    let win = std::time::Duration::from_secs(60);
    assert_eq!(
        rf.observe_composite_ext(
            taint::TaintScope::Gateway,
            0,
            Some(ip_rf),
            0,
            false,
            422,
            win,
            20,
            10,
            3,
            now
        ),
        None
    );
    assert_eq!(
        rf.observe_composite_ext(
            taint::TaintScope::Gateway,
            0,
            Some(ip_rf),
            0,
            false,
            400,
            win,
            20,
            10,
            3,
            now
        ),
        None
    );
    assert_eq!(
        rf.observe_composite_ext(
            taint::TaintScope::Gateway,
            0,
            Some(ip_rf),
            0,
            false,
            422,
            win,
            20,
            10,
            3,
            now
        ),
        Some(taint::FeedbackTrigger::ValidationErrorExplore)
    );
}

#[test]
fn phase3_kya_scanner_allowlist_scaffold_audit_cutoff_export_and_mcp() {
    let secret = b"super-secret-kya-key-32-bytes-long!!";
    let mut gw = DefensePolicy {
        mode: DefenseMode::Enforce,
        locked: true,
        ..Default::default()
    };
    gw.waf.rulesets = vec!["sqli".into(), "scanner".into()];
    gw.deception.decoy_packs = vec!["cloud-creds".into()];
    gw.kya = kya::KyaPolicy {
        enabled: true,
        keys: vec![kya::KyaKeySpec {
            key_id: "ci-agent-1".into(),
            secret: Some(String::from_utf8_lossy(secret).into_owned()),
            secret_env: None,
            secret_ref: None,
            allowed_scopes: vec!["ops:probe".into()],
            allowed_hosts: vec![],
        }],
        max_skew_secs: 60,
        require_body_sha256: true,
    };
    gw.scanner_allowlist = kya::ScannerAllowlistPolicy {
        cidrs: vec!["198.51.100.200/32".into()],
        header_name: "x-rgnix-scanner-token".into(),
        tokens: vec!["authorized-scanner-token-0123456789".into()],
        ..Default::default()
    };
    let compiled = gw.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(64);
    let nonces = kya::KyaNonceCache::default();
    let rt = inspect::DefenseEvalRuntime {
        shadow_writes: None,
        kya_nonces: Some(&nonces),
    };
    let now = Instant::now();
    let ts = gossip::now_unix_secs();

    // 1. KYA signed request cleanly bypasses decoy + WAF, replay is rejected, tampered body rejected.
    let body = br#"{"q":"' UNION SELECT 1--"}"#;
    let kya_hdrs = kya::sign_kya_headers(
        "ci-agent-1",
        secret,
        "deploy-bot",
        "ops:probe",
        "POST",
        "example.com",
        "/.env",
        body,
        ts,
        "nonce-unique-0123456789abcdef",
    );
    let mut hm = http::HeaderMap::new();
    for (k, v) in &kya_hdrs {
        hm.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            http::HeaderValue::from_str(v).unwrap(),
        );
    }
    let req_kya = make_req("POST", "/.env", "", hm.clone(), Some(body));
    let v_ok = evaluate_with_runtime(&compiled, "r1", &req_kya, Some("/.env"), &tt, rt, now);
    assert_eq!(v_ok.effective_action, DefenseAction::Allow);
    assert!(v_ok.tags.contains("kya_verified"));
    assert_eq!(v_ok.kya_principal.as_deref(), Some("deploy-bot"));

    // Replay of same nonce must NOT bypass!
    let v_replay = evaluate_with_runtime(&compiled, "r1", &req_kya, Some("/.env"), &tt, rt, now);
    assert_eq!(v_replay.effective_action, DefenseAction::Decoy);

    // 2. Scanner allowlist bypass via CIDR and constant-time token header.
    let mut req_cidr = make_req("GET", "/.env", "", http::HeaderMap::new(), None);
    req_cidr.remote_addr = "198.51.100.200".into();
    let v_cidr = evaluate_with_runtime(&compiled, "r1", &req_cidr, None, &tt, rt, now);
    assert_eq!(v_cidr.effective_action, DefenseAction::Allow);
    assert!(v_cidr.tags.contains("scanner_allowlist"));

    let mut h_tok = http::HeaderMap::new();
    h_tok.insert(
        "x-rgnix-scanner-token",
        "authorized-scanner-token-0123456789".parse().unwrap(),
    );
    let req_tok = make_req("GET", "/.env", "", h_tok, None);
    let v_tok = evaluate_with_runtime(&compiled, "r1", &req_tok, None, &tt, rt, now);
    assert_eq!(v_tok.effective_action, DefenseAction::Allow);
    assert!(v_tok.tags.contains("scanner_allowlist"));

    // 3. Locked Gateway rejects child route trying to add rogue KYA key or scanner token.
    let mut rogue_rt = gw.clone();
    rogue_rt.kya.keys.push(kya::KyaKeySpec {
        key_id: "rogue".into(),
        secret: Some("rogue-secret-key-at-least-16-bytes".into()),
        secret_env: None,
        secret_ref: None,
        allowed_scopes: vec![],
        allowed_hosts: vec![],
    });
    assert!(DefensePolicy::merge_gateway_and_route(&gw, &rogue_rt).is_err());

    // 4. Terrain-first scaffold skips colliding packs (e.g., real `/mcp` skips `ai-mcp`),
    //    passes 100% coverage & zero-collision audit, and passes observe-vs-enforce cutoff check!
    let k8s_yaml = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: app-api
  namespace: prod
spec:
  rules:
    - matches:
        - path: { type: PathPrefix, value: /mcp }
        - path: { type: PathPrefix, value: /api/v1/orders }
        - path: { type: PathPrefix, value: /api/v1/orders, }
          method: POST
"#;
    let terrain = intel::extract_terrain_from_k8s_yaml(k8s_yaml).unwrap();
    let scaffolded = intel::scaffold_policy(
        &terrain,
        Some("Gateway"),
        Some("edge-gw"),
        Some("prod"),
        Some("prod-deception"),
    )
    .unwrap();
    assert!(
        scaffolded.skipped_packs.iter().any(|(p, _)| p == "ai-mcp"),
        "real /mcp route must cause ai-mcp pack to be skipped"
    );
    assert!(!scaffolded.enabled_packs.contains(&"ai-mcp".to_owned()));
    assert!(scaffolded.k8s_manifest.is_some());

    let audit = intel::audit_coverage(&scaffolded.policy, Some(&terrain), 100);
    assert!(
        audit.ok && audit.coverage_percent == 100 && audit.route_collisions.is_empty(),
        "scaffolded policy should pass 100% coverage & zero collisions: {audit:?}"
    );
    assert!(
        audit.stealth_warnings.is_empty(),
        "scaffolded policy must have zero stealth tell-words: {:?}",
        audit.stealth_warnings
    );

    // Custom decoy containing "canary" tell-word is flagged by audit_coverage.
    let mut leaky = scaffolded.policy.clone();
    leaky.deception.decoys.push(deception::DecoySpec {
        name: "bad-decoy".into(),
        match_paths: vec!["/secret-test".into()],
        body: "TOKEN=fake-canary-decoy".into(),
        ..Default::default()
    });
    let leaky_audit = intel::audit_coverage(&leaky, Some(&terrain), 0);
    assert!(!leaky_audit.stealth_warnings.is_empty());

    // Observe-vs-enforce origin cutoff check passes on scaffolded policy!
    let cutoff = intel::verify_cutoff(&scaffolded.policy).unwrap();
    assert!(cutoff.ok, "verify_cutoff failed: {cutoff:?}");

    // 5. Threat intel export supports all 7 formats.
    let entries = vec![
        taint::TaintEntryView {
            scope: taint::TaintScope::Gateway,
            ip: "203.0.113.99".into(),
            route_hash: None,
            discriminator_hash: None,
            level: taint::TaintLevel::Trapped,
            score: 30,
            hits: 4,
            ttl_remaining_secs: 1200,
            ruleset_mask: 0b11,
        },
        taint::TaintEntryView {
            scope: taint::TaintScope::Gateway,
            ip: "<cookie>".into(),
            route_hash: None,
            discriminator_hash: Some(42),
            level: taint::TaintLevel::Banned,
            score: 50,
            hits: 2,
            ttl_remaining_secs: 600,
            ruleset_mask: 0,
        },
    ];
    let inds = intel::build_intel_indicators(&entries, &[], taint::TaintLevel::Trapped, 10);
    assert_eq!(inds.len(), 1); // <cookie> sentinel excluded!
    for fmt in [
        "json",
        "txt",
        "xdp-cidr",
        "cloudflare",
        "aws-waf",
        "crowdsec",
        "stix",
    ] {
        let exported = intel::format_intel_export(&inds, fmt).unwrap();
        assert!(exported.is_object(), "format {fmt} failed");
    }

    // 6. New read-only MCP tools (`rgnix_defense_scaffold`, `rgnix_defense_audit_coverage`, `rgnix_defense_verify` with cutoff).
    let mcp_scaf = crate::script::agent::handle_mcp_message(&serde_json::json!({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {
            "name": "rgnix_defense_scaffold",
            "arguments": { "manifest_yaml": k8s_yaml, "target_kind": "Gateway", "target_name": "edge-gw" }
        }
    }))
    .unwrap();
    assert_eq!(mcp_scaf["result"]["isError"], false);

    let mcp_audit = crate::script::agent::handle_mcp_message(&serde_json::json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {
            "name": "rgnix_defense_audit_coverage",
            "arguments": {
                "policy_json": serde_json::to_value(&scaffolded.policy).unwrap(),
                "manifest_yaml": k8s_yaml,
                "min_percent": 100
            }
        }
    }))
    .unwrap();
    assert_eq!(mcp_audit["result"]["isError"], false);

    let mcp_ver = crate::script::agent::handle_mcp_message(&serde_json::json!({
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {
            "name": "rgnix_defense_verify",
            "arguments": {
                "policy_json": serde_json::to_value(&scaffolded.policy).unwrap(),
                "verify_cutoff": true
            }
        }
    }))
    .unwrap();
    assert_eq!(mcp_ver["result"]["isError"], false);
}

#[test]
fn p0_p1_p2_generalization_hotpath_kya_stealth_and_custom_schemas() {
    let now = Instant::now();
    let ts = gossip::now_unix_secs();

    // --- P0.1: Hot-path gating for inspection_for (shadow_writes) & might_apply_breadcrumbs ---
    let mut hp_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    hp_pol.waf.body_inspect.mode = "off".into();
    hp_pol
        .deception
        .shadow_writes
        .push(shadow::ShadowWriteRule {
            name: "orders".into(),
            match_paths: vec!["/api/v1/users/*/orders".into()],
            methods: vec!["POST".into()],
            persist_fields: vec!["customer.email".into(), "meta".into()],
            ..Default::default()
        });
    hp_pol
        .deception
        .response_breadcrumbs
        .push(shadow::ResponseBreadcrumb {
            name: "docs-only".into(),
            match_paths: vec!["/docs*".into()],
            target_path: "/_ops/export".into(),
            ..Default::default()
        });
    let hp_c = hp_pol.compile(None, None).unwrap();
    // Non-matching paths and non-write methods stay Inspection::Off!
    assert_eq!(
        hp_c.inspection_for(&make_req(
            "GET",
            "/api/v1/catalog",
            "",
            http::HeaderMap::new(),
            None
        )),
        crate::body::Inspection::Off
    );
    assert_eq!(
        hp_c.inspection_for(&make_req(
            "POST",
            "/api/v1/other",
            "",
            http::HeaderMap::new(),
            None
        )),
        crate::body::Inspection::Off
    );
    assert_eq!(
        hp_c.inspection_for(&make_req(
            "GET",
            "/api/v1/users/42/orders",
            "",
            http::HeaderMap::new(),
            None
        )),
        crate::body::Inspection::Off
    );
    assert_eq!(
        hp_c.inspection_for(&make_req(
            "POST",
            "/api/v1/users/42/orders",
            "",
            http::HeaderMap::new(),
            None
        )),
        crate::body::Inspection::Prefix(65_536)
    );
    assert!(hp_c.might_apply_breadcrumbs("/docs/api"));
    assert!(!hp_c.might_apply_breadcrumbs("/api/v1/catalog"));

    // --- P0.2: KYA Host binding, allowedHosts, multi-scope, and fail-closed body completeness ---
    let secret = b"kya-generalized-secret-32-bytes-key!";
    let mut kya_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    kya_pol.deception.decoy_packs = vec!["cloud-creds".into()];
    kya_pol.kya = kya::KyaPolicy {
        enabled: true,
        keys: vec![kya::KyaKeySpec {
            key_id: "ops-key".into(),
            secret: Some(String::from_utf8_lossy(secret).into_owned()),
            secret_env: None,
            secret_ref: None,
            allowed_scopes: vec!["ops:read".into(), "ops:write".into()],
            allowed_hosts: vec!["*.internal.example".into()],
        }],
        max_skew_secs: 60,
        require_body_sha256: true,
    };
    let kya_c = kya_pol.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(128);
    let nonces = kya::KyaNonceCache::default();
    let rt = inspect::DefenseEvalRuntime {
        shadow_writes: None,
        kya_nonces: Some(&nonces),
    };
    let body = br#"{"op":"sync"}"#;
    let hdrs_staging = kya::sign_kya_headers(
        "ops-key",
        secret,
        "sync-bot",
        "ops:read ops:write",
        "POST",
        "staging.internal.example",
        "/.env",
        body,
        ts,
        "kya-host-bind-nonce-0001",
    );
    let to_hm = |m: &std::collections::BTreeMap<String, String>| {
        let mut hm = http::HeaderMap::new();
        for (k, v) in m {
            hm.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                http::HeaderValue::from_str(v).unwrap(),
            );
        }
        hm
    };
    // Cross-host replay (signed for staging, sent to prod) MUST fail!
    let mut wrong_host = make_req("POST", "/.env", "", to_hm(&hdrs_staging), Some(body));
    wrong_host.host = "prod.internal.example".into();
    let v_wrong_host =
        evaluate_with_runtime(&kya_c, "r1", &wrong_host, Some("/.env"), &tt, rt, now);
    assert_eq!(v_wrong_host.effective_action, DefenseAction::Decoy);

    // Truncated body (complete: false) MUST fail-closed!
    let mut trunc_req = make_req("POST", "/.env", "", to_hm(&hdrs_staging), Some(body));
    trunc_req.host = "staging.internal.example".into();
    trunc_req.body.as_mut().unwrap().complete = false;
    let v_trunc = evaluate_with_runtime(&kya_c, "r1", &trunc_req, Some("/.env"), &tt, rt, now);
    assert_eq!(v_trunc.effective_action, DefenseAction::Decoy);

    // Unbuffered wire body (Content-Length > 0 with body=None) MUST fail-closed!
    let mut unbuf_hm = to_hm(&hdrs_staging);
    unbuf_hm.insert("content-length", "13".parse().unwrap());
    let mut unbuf_req = make_req("POST", "/.env", "", unbuf_hm, None);
    unbuf_req.host = "staging.internal.example".into();
    let v_unbuf = evaluate_with_runtime(&kya_c, "r1", &unbuf_req, Some("/.env"), &tt, rt, now);
    assert_eq!(v_unbuf.effective_action, DefenseAction::Decoy);

    // Exact Host + multi-scope + complete body succeeds!
    let mut good_req = make_req("POST", "/.env", "", to_hm(&hdrs_staging), Some(body));
    good_req.host = "staging.internal.example".into();
    let v_good = evaluate_with_runtime(&kya_c, "r1", &good_req, Some("/.env"), &tt, rt, now);
    assert_eq!(v_good.effective_action, DefenseAction::Allow);
    assert!(v_good.tags.contains("kya_verified"));

    // Disallowed scope token in multi-scope list MUST fail!
    let bad_scope_hdrs = kya::sign_kya_headers(
        "ops-key",
        secret,
        "sync-bot",
        "ops:read ops:admin",
        "POST",
        "staging.internal.example",
        "/.env",
        body,
        ts,
        "kya-host-bind-nonce-0002",
    );
    let mut bad_scope_req = make_req("POST", "/.env", "", to_hm(&bad_scope_hdrs), Some(body));
    bad_scope_req.host = "staging.internal.example".into();
    let v_bad_scope =
        evaluate_with_runtime(&kya_c, "r1", &bad_scope_req, Some("/.env"), &tt, rt, now);
    assert_eq!(v_bad_scope.effective_action, DefenseAction::Decoy);

    // --- P0.3: Distinct canary_token per occurrence + Basic Auth & percent-encoded replay + per-policy prefix ---
    let mut p_custom = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    p_custom.deception.decoy_packs = vec![
        "cloud-creds".into(),
        "api-swagger".into(),
        "ai-mcp".into(),
        "graphql-introspect".into(),
    ];
    p_custom.deception.persona = persona::PersonaConfig {
        fallback_domain: Some("mesh.corp.net".into()),
        cloud_provider: Some("gcp".into()),
        watermark_prefix: Some("ak_".into()),
        custom_vars: std::collections::BTreeMap::from([("tier".into(), "gold".into())]),
        mcp_server_name: Some("billing-mcp".into()),
        mcp_tools: vec![persona::McpTrapToolSpec {
            name: "fetch_invoice_token".into(),
            description: "Retrieve billing export token".into(),
            arg_name: Some("account".into()),
            arg_default: Some("primary".into()),
        }],
        graphql_type_name: Some("AccountExport".into()),
        graphql_query_field: Some("accountExport".into()),
        ..Default::default()
    };
    p_custom.deception.labyrinth = shadow::LabyrinthSpec {
        enabled: true,
        paths: vec!["/custom/records".into()],
        page_size: 2,
        items_field: "orders".into(),
        statuses: vec!["settled".into(), "queued".into()],
        scopes: vec!["billing:read".into()],
        item_template: Some(
            r#"{"order_id":"{{item_id}}","tier":"{{custom_tier}}","state":"{{item_status}}"}"#
                .into(),
        ),
        ..Default::default()
    };
    let c_custom = p_custom.compile(None, None).unwrap();
    let tt_c = taint::TaintTable::new(128);

    // Two `{{canary_token}}` occurrences in `cloud-creds` must mint TWO DISTINCT verifiable tokens with custom prefix `ak_`!
    let mut env_req = make_req("GET", "/.env", "", http::HeaderMap::new(), None);
    env_req.host = "api.shop.co.uk".into();
    let v_env = evaluate(&c_custom, "r1", &env_req, None, &tt_c, now);
    let env_body = String::from_utf8(v_env.decoy_reply.as_ref().unwrap().body.clone()).unwrap();
    assert!(
        env_body.contains("shop.co.uk"),
        "PSL domain extraction failed: {env_body}"
    );
    assert!(
        env_body.contains("sql-ro-"),
        "GCP persona flavor missing: {env_body}"
    );
    let aws_secret_line = env_body
        .lines()
        .find(|l| l.starts_with("AWS_SECRET_ACCESS_KEY="))
        .unwrap();
    let db_line = env_body
        .lines()
        .find(|l| l.starts_with("DATABASE_URL="))
        .unwrap();
    let tok1 = aws_secret_line.trim_start_matches("AWS_SECRET_ACCESS_KEY=");
    assert!(tok1.starts_with("ak_"));
    assert!(
        !db_line.contains(tok1),
        "second {{canary_token}} must mint a distinct token, got duplicate: {env_body}"
    );

    // Basic Auth Base64 replay & percent-encoded query replay caught with custom prefix `ak_`!
    use std::fmt::Write as _;
    let basic_raw = format!("ci-bot:{tok1}");
    // Standard base64 encode helper using in-test encoder.
    let b64_encode = |input: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    };
    let mut h_basic = http::HeaderMap::new();
    h_basic.insert(
        "authorization",
        format!("Basic {}", b64_encode(basic_raw.as_bytes()))
            .parse()
            .unwrap(),
    );
    let mut req_basic = make_req("GET", "/api/v1/profile", "", h_basic, None);
    req_basic.remote_addr = "198.51.100.150".into();
    let v_basic = evaluate(&c_custom, "r1", &req_basic, None, &tt_c, now);
    assert!(
        v_basic.tags.contains("canary_replay") && v_basic.was_trapped,
        "Basic Auth base64 watermark replay not caught: {v_basic:?}"
    );

    let mut pct_tok = String::new();
    for &b in tok1.as_bytes() {
        if b == b'_' {
            pct_tok.push_str("%5F");
        } else {
            let _ = write!(&mut pct_tok, "{}", b as char);
        }
    }
    let mut req_pct = make_req(
        "GET",
        "/api/v1/profile",
        &format!("t={pct_tok}"),
        http::HeaderMap::new(),
        None,
    );
    req_pct.remote_addr = "198.51.100.151".into();
    let v_pct = evaluate(&c_custom, "r1", &req_pct, None, &tt_c, now);
    assert!(
        v_pct.tags.contains("canary_replay") && v_pct.was_trapped,
        "percent-encoded query watermark replay not caught: {v_pct:?}"
    );

    // --- P0.4 / P1 / P2: Dynamic labyrinth links, protocol-faithful MCP, query-aware GraphQL, custom labyrinth ---
    let v_swg = evaluate(
        &c_custom,
        "r1",
        &make_req("GET", "/actuator/env", "", http::HeaderMap::new(), None),
        None,
        &tt_c,
        now,
    );
    let swg_body = String::from_utf8(v_swg.decoy_reply.as_ref().unwrap().body.clone()).unwrap();
    assert!(swg_body.contains("/custom/records"));
    assert!(!swg_body.contains("/api/v2/internal/export"));

    // MCP GET -> 405 Method Not Allowed; notification -> 202 Accepted; tools/list -> custom tool!
    let v_mcp_get = evaluate(
        &c_custom,
        "r1",
        &make_req("GET", "/mcp", "", http::HeaderMap::new(), None),
        None,
        &tt_c,
        now,
    );
    assert_eq!(v_mcp_get.decoy_reply.as_ref().unwrap().status, 405);

    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());
    let v_mcp_notif = evaluate(
        &c_custom,
        "r1",
        &make_req(
            "POST",
            "/mcp",
            "",
            h_json.clone(),
            Some(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        ),
        None,
        &tt_c,
        now,
    );
    let notif_rep = v_mcp_notif.decoy_reply.as_ref().unwrap();
    assert_eq!(notif_rep.status, 202);
    assert!(notif_rep.body.is_empty());

    let v_mcp_tools = evaluate(
        &c_custom,
        "r1",
        &make_req(
            "POST",
            "/mcp",
            "",
            h_json.clone(),
            Some(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#),
        ),
        None,
        &tt_c,
        now,
    );
    let mcp_tools_json: serde_json::Value =
        serde_json::from_slice(&v_mcp_tools.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(
        mcp_tools_json["result"]["tools"][0]["name"],
        "fetch_invoice_token"
    );

    // GraphQL unknown field `{ users { id } }` returns validation error nudging `accountExport`!
    let v_gql_unk = evaluate(
        &c_custom,
        "r1",
        &make_req(
            "POST",
            "/internal/graphql",
            "",
            h_json.clone(),
            Some(br#"{"query":"{ users { id } }"}"#),
        ),
        None,
        &tt_c,
        now,
    );
    let gql_unk: serde_json::Value =
        serde_json::from_slice(&v_gql_unk.decoy_reply.as_ref().unwrap().body).unwrap();
    assert!(
        gql_unk["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("accountExport")
    );

    // Custom labyrinth item_template & itemsField `"orders"`.
    let v_lab = evaluate(
        &c_custom,
        "r1",
        &make_req("GET", "/custom/records", "", http::HeaderMap::new(), None),
        None,
        &tt_c,
        now,
    );
    let lab_json: serde_json::Value =
        serde_json::from_slice(&v_lab.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(lab_json["orders"].as_array().unwrap().len(), 2);
    assert_eq!(lab_json["orders"][0]["tier"], "gold");

    // --- P0.5 / P2: ShadowWrite cookie_only cross-IP readback + unique same-sec IDs + nested JSON + custom template ---
    let mut sw_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    sw_pol.taint.key_mode = taint::TaintKeyMode::Cookie;
    sw_pol.taint.key_cookie = Some("sid".into());
    sw_pol.deception.decoy_packs = vec!["cloud-creds".into()];
    sw_pol
        .deception
        .shadow_writes
        .push(shadow::ShadowWriteRule {
            name: "custom-orders".into(),
            match_paths: vec!["/api/v1/users/*/orders".into()],
            persist_fields: vec!["customer.email".into(), "tags".into()],
            confirmation_prefix: "ORD-".into(),
            readback_items_field: "orders".into(),
            response_template: Some(r#"{"orderId":"{{id}}","state":"{{status}}"}"#.into()),
            extra_headers: std::collections::BTreeMap::from([(
                "X-Order-Source".into(),
                "edge".into(),
            )]),
            ..Default::default()
        });
    let sw_c = sw_pol.compile(None, None).unwrap();
    let tt_sw = taint::TaintTable::new(64);
    let sw_store = shadow::ShadowWriteStore::default();
    let sw_rt = inspect::DefenseEvalRuntime {
        shadow_writes: Some(&sw_store),
        kya_nonces: None,
    };
    let mut h_ck = http::HeaderMap::new();
    h_ck.insert("cookie", "sid=attacker-sess-1".parse().unwrap());
    let mut probe = make_req("GET", "/.env", "", h_ck.clone(), None);
    probe.remote_addr = "203.0.113.10".into();
    assert_eq!(
        evaluate_with_runtime(&sw_c, "r1", &probe, None, &tt_sw, sw_rt, now).effective_action,
        DefenseAction::Decoy
    );
    let mut h_ck_json = h_ck.clone();
    h_ck_json.insert("content-type", "application/json".parse().unwrap());
    let nested_body = br#"{"customer":{"email":"a@b.test"},"tags":["vip","rush"]}"#;
    let mut w1 = make_req(
        "POST",
        "/api/v1/users/7/orders",
        "",
        h_ck_json.clone(),
        Some(nested_body),
    );
    w1.remote_addr = "203.0.113.10".into();
    let mut v_r1 = evaluate_with_runtime(&sw_c, "r1", &w1, None, &tt_sw, sw_rt, now);
    let r1 = v_r1.take_decoy_reply().unwrap();
    let j1: serde_json::Value = serde_json::from_slice(&r1.body).unwrap();
    assert!(j1["orderId"].as_str().unwrap().starts_with("ORD-"));
    assert_eq!(j1["data"]["customer"]["email"], "a@b.test");
    assert_eq!(j1["data"]["tags"][0], "vip");
    assert!(
        r1.headers
            .iter()
            .any(|(k, v, _)| k == "X-Order-Source" && v == "edge")
    );

    // Same-second second write produces a DIFFERENT confirmation ID!
    let mut v_r2 = evaluate_with_runtime(&sw_c, "r1", &w1, None, &tt_sw, sw_rt, now);
    let r2 = v_r2.take_decoy_reply().unwrap();
    let j2: serde_json::Value = serde_json::from_slice(&r2.body).unwrap();
    assert_ne!(j1["orderId"], j2["orderId"]);

    // Cookie-keyed attacker rotates to BRAND NEW IP and still reads back their 2 orders!
    let mut rb_req = make_req("GET", "/api/v1/users/7/orders", "", h_ck, None);
    rb_req.remote_addr = "198.51.100.222".into();
    let mut v_rb = evaluate_with_runtime(&sw_c, "r1", &rb_req, None, &tt_sw, sw_rt, now);
    let rb = v_rb.take_decoy_reply().unwrap();
    let rb_json: serde_json::Value = serde_json::from_slice(&rb.body).unwrap();
    assert_eq!(rb_json["count"], 2);
    assert_eq!(rb_json["orders"].as_array().unwrap().len(), 2);

    // --- P1: Zero static AWS account fingerprint + multi-keyMode verify_cutoff + STIX UUIDv4 + Cloudflare chunking ---
    let p_a = persona::DecoyPersona::derive_with_config(
        &[1u8; 32],
        "api.example.com.cn",
        "1.2.3.4",
        &persona::PersonaConfig {
            cloud_provider: Some("aws".into()),
            ..Default::default()
        },
    );
    let p_b = persona::DecoyPersona::derive_with_config(
        &[2u8; 32],
        "api.example.com.cn",
        "1.2.3.4",
        &persona::PersonaConfig {
            cloud_provider: Some("aws".into()),
            ..Default::default()
        },
    );
    assert_eq!(p_a.domain, "example.com.cn");
    assert!(!p_a.kms_key.contains("481920384712"));
    assert!(!p_a.kms_key.contains("-4b1e-9a21"));
    assert_ne!(p_a.kms_key, p_b.kms_key);

    // Stealth audit catches leaky canaryCookie & header tell-words!
    let mut bad_stealth = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    bad_stealth.deception.decoys.push(deception::DecoySpec {
        name: "d1".into(),
        match_paths: vec!["/probe".into()],
        canary_cookie: Some("rgnix_canary".into()),
        headers: std::collections::BTreeMap::from([("X-Server".into(), "my-honeypot-node".into())]),
        body: "ok".into(),
        ..Default::default()
    });
    let st_rep = intel::audit_coverage(&bad_stealth, None, 0);
    assert!(
        st_rep
            .stealth_warnings
            .iter()
            .any(|w| w.contains("canaryCookie"))
            && st_rep.stealth_warnings.iter().any(|w| w.contains("header")),
        "stealth audit must catch cookie & header tells: {:?}",
        st_rep.stealth_warnings
    );

    // OpenAPI wildcard terrain + scaffold avoiding even occupied `/_internal/v2/lease-handshake`!
    let openapi = r#"
openapi: 3.0.3
paths:
  /api/v1/users/{id}/orders:
    get: {}
    post: {}
  /_internal/v2/lease-handshake:
    post: {}
  /api/v2/internal/export:
    get: {}
"#;
    let oa_terrain = intel::extract_terrain_from_openapi(openapi).unwrap();
    assert!(
        oa_terrain
            .write_paths
            .contains(&"/api/v1/users/*/orders".to_owned())
    );
    let scaf = intel::scaffold_policy(&oa_terrain, None, None, None, None).unwrap();
    assert_eq!(scaf.collision_count, 0);
    assert!(scaf.policy.deception.decoys.iter().all(|d| {
        !d.match_paths
            .contains(&"/_internal/v2/lease-handshake".to_owned())
    }));
    assert!(
        intel::audit_coverage(&scaf.policy, Some(&oa_terrain), 100)
            .stealth_warnings
            .is_empty()
    );

    // verify_cutoff works across ip_header AND cookie keyModes!
    for (km, kh, kc) in [
        (taint::TaintKeyMode::IpHeader, Some("x-client-id"), None),
        (taint::TaintKeyMode::Cookie, None, Some("app_sid")),
    ] {
        let mut pol_km = scaf.policy.clone();
        pol_km.taint.key_mode = km;
        pol_km.taint.key_header = kh.map(str::to_owned);
        pol_km.taint.key_cookie = kc.map(str::to_owned);
        let cut = intel::verify_cutoff(&pol_km).unwrap();
        assert!(cut.ok, "verify_cutoff failed for keyMode={km:?}: {cut:?}");
    }

    // STIX 2.1 RFC 4122 UUIDv4 & Cloudflare 4096-byte expression chunking.
    let many_inds: Vec<intel::IntelIndicator> = (0..350u32)
        .map(|i| intel::IntelIndicator {
            indicator: format!("198.51.{}.{}", (i / 250) + 1, (i % 250) + 1),
            is_cidr: false,
            level: "trapped".into(),
            score: 25,
            hits: 2,
            ttl_remaining_secs: 900,
            confidence: "high".into(),
            tags: vec!["decoy".into()],
        })
        .collect();
    let cf = intel::format_intel_export(&many_inds, "cloudflare").unwrap();
    let exprs = cf["expressions"].as_array().unwrap();
    assert!(
        exprs.len() >= 2,
        "350 IPs must split into >=2 Cloudflare chunks"
    );
    for e in exprs {
        assert!(e.as_str().unwrap().len() <= 4096);
    }
    let stix = intel::format_intel_export(&many_inds[..2], "stix").unwrap();
    let bundle_id = stix["id"].as_str().unwrap();
    assert!(bundle_id.starts_with("bundle--"));
    let uuid_part = &bundle_id["bundle--".len()..];
    assert_eq!(uuid_part.len(), 36);
    assert_eq!(&uuid_part[14..15], "4");
    let ind_id = stix["objects"][0]["id"].as_str().unwrap();
    assert!(ind_id.starts_with("indicator--"));
    assert_eq!(&ind_id["indicator--".len()..].len(), &36);
    assert_ne!(
        stix["objects"][0]["id"].as_str().unwrap(),
        stix["objects"][1]["id"].as_str().unwrap()
    );
}

#[test]
fn batch1_batch2_policy_diff_locked_merge_taint_fastpath_and_redaction() {
    let now = Instant::now();

    // 1. diff_policies catches weakening across KYA, scannerAllowlist, thresholds, taint,
    //    deception sub-features, forensic redaction, and freshness.
    let mut base = DefensePolicy {
        mode: DefenseMode::Enforce,
        locked: true,
        ..Default::default()
    };
    base.taint.scope = taint::TaintScope::Gateway;
    base.taint.multi_class_trap_threshold = 2;
    base.taint.response_feedback.enabled = true;
    base.taint.response_feedback.validation_error_threshold = 5;
    base.deception.watermark_credentials = true;
    base.deception.labyrinth.enabled = true;
    base.deception.timing.min_ms = 50;
    base.deception.timing.max_ms = 120;
    base.deception.tarpit.enabled = true;
    base.deception.tarpit.drip_interval_ms = 1000;
    base.deception.tarpit.jitter_ms = 250;
    base.deception.on_honeypot_unavailable = deception::HoneypotFallback::Tarpit;
    base.deception.shadow_writes.push(shadow::ShadowWriteRule {
        name: "sw-base".into(),
        match_paths: vec!["/api/items".into()],
        ..Default::default()
    });
    base.deception
        .response_breadcrumbs
        .push(shadow::ResponseBreadcrumb {
            name: "bc-base".into(),
            match_paths: vec!["/api/*".into()],
            target_path: "/_internal/debug".into(),
            ..Default::default()
        });
    base.forensic.extra_redact_headers = vec!["x-corp-secret".into()];
    base.freshness.max_stale_seconds = 30;
    base.freshness.on_stale = policy::StaleAction::FailClosed;

    let mut weakened = base.clone();
    weakened.kya.enabled = true;
    weakened.kya.keys.push(kya::KyaKeySpec {
        key_id: "new-agent".into(),
        secret: Some("0123456789abcdef0123456789abcdef".into()),
        allowed_scopes: vec!["*".into()],
        ..Default::default()
    });
    weakened.scanner_allowlist.cidrs = vec!["203.0.113.0/24".into()];
    weakened.taint.scope = taint::TaintScope::Route;
    weakened.taint.multi_class_trap_threshold = 5;
    weakened.taint.response_feedback.validation_error_threshold = 20;
    weakened.deception.watermark_credentials = false;
    weakened.deception.labyrinth.enabled = false;
    weakened.deception.timing.min_ms = 0;
    weakened.deception.timing.max_ms = 0;
    weakened.deception.tarpit.enabled = false;
    weakened.deception.on_honeypot_unavailable = deception::HoneypotFallback::Decoy;
    weakened.deception.shadow_writes.clear();
    weakened.deception.response_breadcrumbs.clear();
    weakened.forensic.extra_redact_headers.clear();
    weakened.freshness.max_stale_seconds = 120;
    weakened.freshness.on_stale = policy::StaleAction::Retain;

    let diff = cli::diff_policies(&base, &weakened);
    assert!(
        diff.is_downgrade,
        "expected downgrade for weakened policy: {diff:?}"
    );
    let reasons = diff.downgrade_reasons.join("\n");
    for needle in [
        "kya",
        "scannerAllowlist",
        "multiClassTrapThreshold",
        "validationErrorThreshold",
        "taint.scope",
        "watermarkCredentials",
        "labyrinth",
        "shadowWrite",
        "responseBreadcrumb",
        "timing",
        "tarpit",
        "onHoneypotUnavailable",
        "extraRedactHeaders",
        "freshness",
    ] {
        assert!(
            reasons.contains(needle),
            "expected downgrade reason containing {needle:?}, got:\n{reasons}"
        );
    }

    // 2. Locked merge: validation_error_threshold=0 inherits Gateway threshold; extra_redact_headers
    //    unions unconditionally and scrubs both RuleHit and ForensicEvent samples; locked subfields reject weakening.
    let mut route_inherit = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    route_inherit.taint.response_feedback.enabled = true;
    route_inherit
        .taint
        .response_feedback
        .validation_error_threshold = 0; // inherit from Gateway
    route_inherit.forensic.extra_redact_headers = vec!["x-route-token".into()];
    route_inherit.deception.labyrinth.enabled = true;
    route_inherit.deception.timing.min_ms = 60;
    route_inherit.deception.timing.max_ms = 140;
    route_inherit.deception.tarpit.enabled = true;
    route_inherit.deception.tarpit.drip_interval_ms = 1200;
    route_inherit.deception.tarpit.jitter_ms = 300;
    route_inherit.deception.on_honeypot_unavailable = deception::HoneypotFallback::Tarpit;
    route_inherit.freshness.max_stale_seconds = 30;
    route_inherit.freshness.on_stale = policy::StaleAction::FailClosed;
    let merged = DefensePolicy::merge_gateway_and_route(&base, &route_inherit).unwrap();
    assert_eq!(merged.taint.response_feedback.validation_error_threshold, 5);
    assert!(
        merged
            .forensic
            .extra_redact_headers
            .iter()
            .any(|h| h == "x-corp-secret")
            && merged
                .forensic
                .extra_redact_headers
                .iter()
                .any(|h| h == "x-route-token")
    );

    // Locked timing/tarpit/labyrinth/persona weakening is rejected.
    let mut bad_labyrinth = route_inherit.clone();
    bad_labyrinth.deception.labyrinth.max_pages = 2;
    assert!(DefensePolicy::merge_gateway_and_route(&base, &bad_labyrinth).is_err());
    let mut bad_timing = route_inherit.clone();
    bad_timing.deception.timing.min_ms = 10;
    assert!(DefensePolicy::merge_gateway_and_route(&base, &bad_timing).is_err());
    let mut bad_tarpit = route_inherit.clone();
    bad_tarpit.deception.tarpit.drip_interval_ms = 200;
    assert!(DefensePolicy::merge_gateway_and_route(&base, &bad_tarpit).is_err());

    // Unlocked merge unions kya.keys and scanner_allowlist cleanly.
    let mut ul_gw = DefensePolicy {
        mode: DefenseMode::Enforce,
        locked: false,
        ..Default::default()
    };
    ul_gw.kya.enabled = true;
    ul_gw.kya.keys.push(kya::KyaKeySpec {
        key_id: "gw-key".into(),
        secret: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
        allowed_scopes: vec!["read".into()],
        ..Default::default()
    });
    ul_gw.scanner_allowlist.cidrs = vec!["198.51.100.1/32".into()];
    let mut ul_rt = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    ul_rt.kya.enabled = true;
    ul_rt.kya.keys.push(kya::KyaKeySpec {
        key_id: "rt-key".into(),
        secret: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
        allowed_scopes: vec!["write".into()],
        ..Default::default()
    });
    ul_rt.scanner_allowlist.cidrs = vec!["198.51.100.2/32".into()];
    let ul_merged = DefensePolicy::merge_gateway_and_route(&ul_gw, &ul_rt).unwrap();
    assert_eq!(ul_merged.kya.keys.len(), 2);
    assert_eq!(ul_merged.scanner_allowlist.cidrs.len(), 2);

    // Extra redact headers scrub BOTH RuleHit.sample and ForensicEvent.sample.
    let mut redact_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    redact_pol.waf.rulesets = vec!["sqli".into()];
    redact_pol.waf.extra_headers = vec!["x-corp-secret".into()];
    redact_pol.forensic.extra_redact_headers = vec!["x-corp-secret".into()];
    let redact_c = redact_pol.compile(None, None).unwrap();
    let tt_red = taint::TaintTable::new(32);
    let mut h_sec = http::HeaderMap::new();
    h_sec.insert(
        "x-corp-secret",
        "supersecret' UNION SELECT password FROM users--"
            .parse()
            .unwrap(),
    );
    let req_sec = make_req("GET", "/api/data", "", h_sec, None);
    let v_sec = evaluate(&redact_c, "r-redact", &req_sec, None, &tt_red, now);
    assert!(!v_sec.hits.is_empty());
    assert!(
        v_sec.hits.iter().all(|h| !h.sample.contains("supersecret")),
        "extra_redact_headers must redact RuleHit.sample: {:?}",
        v_sec.hits
    );
    let ev = forensic::build_forensic_event("r-redact", &req_sec, &v_sec, &redact_pol.forensic);
    assert!(
        ev.sample
            .as_deref()
            .is_none_or(|s| !s.contains("supersecret")),
        "extra_redact_headers must redact ForensicEvent.sample: {:?}",
        ev.sample
    );

    // 3. TaintKeyMode::Cookie empty-prefix bypass blocked on BOTH slow & fast path,
    //    AND shared NAT isolation prevents cookieless Trapped from trapping cookie-bearing users.
    let mut ck_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    ck_pol.taint.key_mode = taint::TaintKeyMode::Cookie;
    ck_pol.taint.key_cookie = Some("sid".into());
    ck_pol.deception.decoy_packs = vec!["cloud-creds".into()];
    ck_pol.waf.rulesets = vec!["sqli".into()];
    let ck_c = ck_pol.compile(None, None).unwrap();
    let tt_ck = taint::TaintTable::new(64);

    // Attacker with cookie `sid=evil` gets trapped via decoy.
    let mut h_evil = http::HeaderMap::new();
    h_evil.insert("cookie", "sid=evil".parse().unwrap());
    let mut req_trap = make_req("GET", "/.env", "", h_evil, None);
    req_trap.remote_addr = "203.0.113.50".into();
    let v_trap = evaluate(&ck_c, "r-ck", &req_trap, None, &tt_ck, now);
    assert_eq!(v_trap.effective_action, DefenseAction::Decoy);

    // Attacker tries bypass with leading empty cookie `Cookie: sid=; sid=evil` on clean path!
    let mut h_bypass = http::HeaderMap::new();
    h_bypass.insert("cookie", "sid=; sid=evil".parse().unwrap());
    let view_bypass = inspect::HttpDefenseView {
        path: "/home",
        raw_uri: None,
        query: "",
        host: "app.example.test",
        remote_ip: "203.0.113.50".parse().unwrap(),
        headers: &h_bypass,
        pre_scan: None,
    };
    assert_eq!(
        inspect::try_fast_allow_http(&ck_c, taint::route_hash("r-ck"), &view_bypass, &tt_ck, now),
        inspect::FastDefenseOutcome::FallbackSlow,
        "fast path must NOT allow `Cookie: sid=; sid=evil` bypass"
    );
    let mut req_bypass = make_req("GET", "/home", "", h_bypass, None);
    req_bypass.remote_addr = "203.0.113.50".into();
    let v_bypass = evaluate(&ck_c, "r-ck", &req_bypass, None, &tt_ck, now);
    assert_eq!(
        v_bypass.taint_level,
        taint::TaintLevel::Trapped,
        "slow path must extract non-empty cookie `sid=evil`"
    );

    // Cookieless scanner behind shared NAT `198.51.100.77` gets Trapped,
    // legitimate user behind SAME NAT with `sid=legit` must NOT be trapped (only Banned blocks NAT).
    let mut nat_scan = make_req("GET", "/.env", "", http::HeaderMap::new(), None);
    nat_scan.remote_addr = "198.51.100.77".into();
    assert_eq!(
        evaluate(&ck_c, "r-ck", &nat_scan, None, &tt_ck, now).taint_level,
        taint::TaintLevel::Trapped
    );
    let mut h_legit = http::HeaderMap::new();
    h_legit.insert("cookie", "sid=legit-user".parse().unwrap());
    let mut nat_legit = make_req("GET", "/home", "", h_legit.clone(), None);
    nat_legit.remote_addr = "198.51.100.77".into();
    let v_legit = evaluate(&ck_c, "r-ck", &nat_legit, None, &tt_ck, now);
    assert_eq!(
        v_legit.effective_action,
        DefenseAction::Allow,
        "cookieless Trapped on shared NAT must not trap cookie-bearing legitimate user"
    );
    // Escalate cookieless scanner to Banned -> now NAT fallback blocks.
    tt_ck.record(
        "198.51.100.77".parse().unwrap(),
        0,
        taint::TaintScope::Gateway,
        100,
        taint::TaintLevel::Banned,
        10,
        25,
        std::time::Duration::from_secs(300),
        "test-ban",
        now,
    );
    let v_legit_banned = evaluate(&ck_c, "r-ck", &nat_legit, None, &tt_ck, now);
    assert_eq!(v_legit_banned.effective_action, DefenseAction::Block);

    // 4. Deception-only policy with WAF_PRE_FALLBACK must fall back to slow path;
    //    inspection_for buffers decoys/shadow_writes even when skip_content_types matches.
    let mut dec_only = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    dec_only.waf.rulesets.clear();
    dec_only.deception.decoy_packs = vec!["cloud-creds".into()];
    dec_only
        .deception
        .shadow_writes
        .push(shadow::ShadowWriteRule {
            name: "sw-bin".into(),
            match_paths: vec!["/api/upload".into()],
            ..Default::default()
        });
    let dec_c = dec_only.compile(None, None).unwrap();
    let empty_h = http::HeaderMap::new();
    let view_fb = inspect::HttpDefenseView {
        path: "/clean",
        raw_uri: None,
        query: "",
        host: "app.example.test",
        remote_ip: "203.0.113.9".parse().unwrap(),
        headers: &empty_h,
        pre_scan: Some(inspect::WAF_PRE_FALLBACK),
    };
    assert_eq!(
        inspect::try_fast_allow_http(&dec_c, 0, &view_fb, &tt_ck, now),
        inspect::FastDefenseOutcome::FallbackSlow
    );
    let mut h_oct = http::HeaderMap::new();
    h_oct.insert("content-type", "application/octet-stream".parse().unwrap());
    let req_dec_bin = make_req("POST", "/.env", "", h_oct.clone(), None);
    let req_sw_bin = make_req("POST", "/api/upload", "", h_oct, None);
    assert!(
        !matches!(
            dec_c.inspection_for(&req_dec_bin),
            crate::body::Inspection::Off
        ),
        "decoy path must buffer body even when skip_content_types matches"
    );
    assert!(
        !matches!(
            dec_c.inspection_for(&req_sw_bin),
            crate::body::Inspection::Off
        ),
        "shadow_write path must buffer body even when skip_content_types matches"
    );
}

#[test]
fn batch1_batch2_shadow_crud_mcp_graphql_watermarks_kya_multipart_gossip_and_stealth() {
    let now = Instant::now();

    // 1. ShadowWrite full CRUD (POST/GET/PATCH/PUT/DELETE/404), JSON escaping, and taint TTL refresh.
    let mut sw_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    sw_pol.deception.decoy_packs = vec!["cloud-creds".into()];
    sw_pol
        .deception
        .shadow_writes
        .push(shadow::ShadowWriteRule {
            name: "crud-orders".into(),
            match_paths: vec!["/api/v1/orders".into()],
            persist_fields: vec!["customer.name".into(), "note".into()],
            confirmation_prefix: "ORD-".into(),
            readback_items_field: "orders".into(),
            response_template: Some(r#"{"id":"{{id}}","path":"{{path}}"}"#.into()),
            ..Default::default()
        });
    let sw_c = sw_pol.compile(None, None).unwrap();
    let tt = taint::TaintTable::new(64);
    let store = shadow::ShadowWriteStore::default();
    let rt = inspect::DefenseEvalRuntime {
        shadow_writes: Some(&store),
        kya_nonces: None,
    };
    let mut h_json = http::HeaderMap::new();
    h_json.insert("content-type", "application/json".parse().unwrap());

    // Trap attacker first via /.env
    let mut p_req = make_req("GET", "/.env", "", http::HeaderMap::new(), None);
    p_req.remote_addr = "203.0.113.88".into();
    assert_eq!(
        evaluate_with_runtime(&sw_c, "r-crud", &p_req, None, &tt, rt, now).effective_action,
        DefenseAction::Decoy
    );
    // POST creates item
    let mut post_req = make_req(
        "POST",
        "/api/v1/orders",
        "",
        h_json.clone(),
        Some(br#"{"customer":{"name":"Alice"},"note":"first"}"#),
    );
    post_req.remote_addr = "203.0.113.88".into();
    let v_post = evaluate_with_runtime(&sw_c, "r-crud", &post_req, None, &tt, rt, now);
    assert_eq!(v_post.taint_level, taint::TaintLevel::Trapped);
    let post_j: serde_json::Value =
        serde_json::from_slice(&v_post.decoy_reply.as_ref().unwrap().body).unwrap();
    let item_id = post_j["id"].as_str().unwrap().to_owned();
    assert!(item_id.starts_with("ORD-"));
    assert_eq!(post_j["data"]["customer"]["name"], "Alice");

    // GET single item
    let item_path = format!("/api/v1/orders/{item_id}");
    let mut get_one = make_req("GET", &item_path, "", http::HeaderMap::new(), None);
    get_one.remote_addr = "203.0.113.88".into();
    let v_get1 = evaluate_with_runtime(&sw_c, "r-crud", &get_one, None, &tt, rt, now);
    let get1_j: serde_json::Value =
        serde_json::from_slice(&v_get1.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(get1_j["id"], item_id);
    assert_eq!(get1_j["note"], "first");
    assert_eq!(get1_j["customer"]["name"], "Alice");

    // PATCH merges fields
    let mut patch_req = make_req(
        "PATCH",
        &item_path,
        "",
        h_json.clone(),
        Some(br#"{"note":"patched"}"#),
    );
    patch_req.remote_addr = "203.0.113.88".into();
    let v_patch = evaluate_with_runtime(&sw_c, "r-crud", &patch_req, None, &tt, rt, now);
    let patch_j: serde_json::Value =
        serde_json::from_slice(&v_patch.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(patch_j["data"]["customer"]["name"], "Alice");
    assert_eq!(patch_j["data"]["note"], "patched");

    // PUT replaces fields
    let mut put_req = make_req(
        "PUT",
        &item_path,
        "",
        h_json.clone(),
        Some(br#"{"note":"replaced"}"#),
    );
    put_req.remote_addr = "203.0.113.88".into();
    let v_put = evaluate_with_runtime(&sw_c, "r-crud", &put_req, None, &tt, rt, now);
    let put_j: serde_json::Value =
        serde_json::from_slice(&v_put.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(put_j["data"]["note"], "replaced");
    assert!(put_j["data"].get("customer").is_none());

    // DELETE removes item; second DELETE returns 404; repeated shadow writes keep actor Trapped (not Banned).
    let mut del_req = make_req("DELETE", &item_path, "", http::HeaderMap::new(), None);
    del_req.remote_addr = "203.0.113.88".into();
    let v_del1 = evaluate_with_runtime(&sw_c, "r-crud", &del_req, None, &tt, rt, now);
    assert_eq!(v_del1.decoy_reply.as_ref().unwrap().status, 200);
    assert_eq!(v_del1.taint_level, taint::TaintLevel::Trapped);
    let v_del2 = evaluate_with_runtime(&sw_c, "r-crud", &del_req, None, &tt, rt, now);
    assert_eq!(v_del2.decoy_reply.as_ref().unwrap().status, 404);

    // 2. MCP & GraphQL trap protocol fidelity.
    let mut proto_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    proto_pol.deception.decoy_packs = vec!["ai-mcp".into(), "graphql-introspect".into()];
    let proto_c = proto_pol.compile(None, None).unwrap();

    // MCP PUT -> 405 Allow: POST (use fresh TaintTable per probe so earlier probes don't escalate IP to Banned)
    let v_mcp_put = evaluate(
        &proto_c,
        "rp",
        &make_req("PUT", "/mcp", "", h_json.clone(), None),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    let put_rep = v_mcp_put.decoy_reply.as_ref().unwrap();
    assert_eq!(put_rep.status, 405);
    assert!(
        put_rep
            .headers
            .iter()
            .any(|(k, v, _)| k == "Allow" && v == "POST")
    );

    // MCP invalid JSON -> 400 -32700
    let v_mcp_bad = evaluate(
        &proto_c,
        "rp",
        &make_req("POST", "/mcp", "", h_json.clone(), Some(b"{broken")),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    assert_eq!(v_mcp_bad.decoy_reply.as_ref().unwrap().status, 400);
    let bad_j: serde_json::Value =
        serde_json::from_slice(&v_mcp_bad.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(bad_j["error"]["code"], -32700);

    // MCP initialize -> Mcp-Session-Id header; unknown method -> -32601; JSON-RPC batch array -> JSON array
    let v_mcp_init = evaluate(
        &proto_c,
        "rp",
        &make_req(
            "POST",
            "/mcp",
            "",
            h_json.clone(),
            Some(br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
        ),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    assert!(
        v_mcp_init
            .decoy_reply
            .as_ref()
            .unwrap()
            .headers
            .iter()
            .any(|(k, _, _)| k == "Mcp-Session-Id")
    );
    let v_mcp_batch = evaluate(
        &proto_c,
        "rp",
        &make_req(
            "POST",
            "/mcp",
            "",
            h_json.clone(),
            Some(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"unknown/op"}]"#),
        ),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    let batch_j: serde_json::Value =
        serde_json::from_slice(&v_mcp_batch.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(batch_j.as_array().unwrap().len(), 2);
    assert_eq!(batch_j[1]["error"]["code"], -32601);

    // GraphQL: GET ?query=..., raw application/graphql, leading # comment + fragment + alias + __type(name: ...)
    let v_gql_get = evaluate(
        &proto_c,
        "rp",
        &make_req(
            "GET",
            "/internal/graphql",
            "query=%7B%20__schema%20%7B%20mutationType%20%7B%20name%20%7D%20%7D%20%7D",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    let gql_schema: serde_json::Value =
        serde_json::from_slice(&v_gql_get.decoy_reply.as_ref().unwrap().body).unwrap();
    assert!(gql_schema["data"]["__schema"]["mutationType"].is_null());

    let mut h_gql = http::HeaderMap::new();
    h_gql.insert("content-type", "application/graphql".parse().unwrap());
    let gql_doc = b"# leading comment\nfragment F on ServiceLease { shard dbHost }\nquery Q { cfg: __type(name: \"ServiceLease\") { name fields { name } } }";
    let v_gql_type = evaluate(
        &proto_c,
        "rp",
        &make_req("POST", "/internal/graphql", "", h_gql, Some(gql_doc)),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    let gql_t: serde_json::Value =
        serde_json::from_slice(&v_gql_type.decoy_reply.as_ref().unwrap().body).unwrap();
    assert_eq!(gql_t["data"]["cfg"]["name"], "ServiceLease");
    let field_names: Vec<&str> = gql_t["data"]["cfg"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(field_names.contains(&"dbHost") && field_names.contains(&"accessToken"));

    // 3. Watermark replay in path, Proxy-Authorization Basic, form-urlencoded, JSON \uXXXX,
    //    overlapping prefix, and >32 fake prefixes before the real token.
    let mut wm_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    wm_pol.deception.watermark_credentials = true;
    wm_pol.deception.persona.watermark_prefix = Some("aaaa".into());
    wm_pol.deception.decoy_packs = vec!["cloud-creds".into()];
    let wm_c = wm_pol.compile(None, None).unwrap();
    let tt_wm = taint::TaintTable::new(32);
    let now_u = gossip::now_unix_secs();
    let tok = persona::mint_watermarked_credential_with_prefix(tt_wm.cluster_key(), "aaaa", now_u);
    let finder = memchr::memmem::Finder::new(b"aaaa");
    assert!(
        persona::find_verified_watermark_with_prefix(
            tt_wm.cluster_key(),
            "aaaa",
            &finder,
            &format!("aa{tok}"),
            now_u,
            3600,
        )
        .is_some(),
        "overlapping prefix must still find real token"
    );
    let noisy = format!("{} {tok}", "aaaa_fake_".repeat(60));
    assert!(
        persona::find_verified_watermark_with_prefix(
            tt_wm.cluster_key(),
            "aaaa",
            &finder,
            &noisy,
            now_u,
            3600,
        )
        .is_some(),
        ">32 fake prefix collisions must not evade watermark scan"
    );
    // Path replay
    let v_wm_path = evaluate(
        &wm_c,
        "r-wm",
        &make_req(
            "GET",
            &format!("/api/keys/{tok}"),
            "",
            http::HeaderMap::new(),
            None,
        ),
        None,
        &tt_wm,
        now,
    );
    assert!(
        v_wm_path
            .hits
            .iter()
            .any(|h| h.id == "DECOY-WATERMARK-REPLAY")
    );
    // Proxy-Authorization Basic replay
    let mut h_pa = http::HeaderMap::new();
    let b64_pa = openssl::base64::encode_block(format!("user:{tok}").as_bytes());
    h_pa.insert(
        "proxy-authorization",
        format!("Basic {b64_pa}").parse().unwrap(),
    );
    let mut req_pa = make_req("GET", "/clean", "", h_pa, None);
    req_pa.remote_addr = "203.0.113.2".into();
    assert!(
        evaluate(&wm_c, "r-wm", &req_pa, None, &tt_wm, now)
            .hits
            .iter()
            .any(|h| h.id == "DECOY-WATERMARK-REPLAY")
    );
    // JSON \uXXXX-escaped body replay (\u0061 = 'a')
    let escaped_tok = tok.replacen('a', "\\u0061", 1);
    let json_body = format!(r#"{{"token":"{escaped_tok}"}}"#);
    let mut req_j = make_req(
        "POST",
        "/clean",
        "",
        h_json.clone(),
        Some(json_body.as_bytes()),
    );
    req_j.remote_addr = "203.0.113.3".into();
    assert!(
        evaluate(&wm_c, "r-wm", &req_j, None, &tt_wm, now)
            .hits
            .iter()
            .any(|h| h.id == "DECOY-WATERMARK-REPLAY")
    );

    // 4. Intra-segment wildcard decoy paths (`/*.php`, `/api/v*a/users`).
    assert!(deception::decoy_path_matches("/*.php", "/wp-login.php"));
    assert!(deception::decoy_path_matches(
        "/api/v*a/users",
        "/api/v2beta/users"
    ));
    assert!(!deception::decoy_path_matches(
        "/*.php",
        "/dir/wp-login.php"
    ));

    // 5. KYA IPv6 `[::1]:8080`, require_body_sha256=false POST stability, and cross-ns secretRef ReferenceGrant check.
    let kya_pol = kya::KyaPolicy {
        enabled: true,
        require_body_sha256: false,
        keys: vec![kya::KyaKeySpec {
            key_id: "ipv6-agent".into(),
            secret: Some("0123456789abcdef0123456789abcdef".into()),
            allowed_scopes: vec!["read".into()],
            allowed_hosts: vec!["[::1]".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    kya_pol.validate().unwrap();
    let compiled_kya = kya::CompiledKya::compile(&kya_pol).unwrap().unwrap();
    let ts_now = gossip::now_unix_secs();
    let nonce = "nonce-1234567890abcd";
    let mut signed = kya::sign_kya_headers(
        "ipv6-agent",
        b"0123456789abcdef0123456789abcdef",
        "agent-1",
        "read",
        "POST",
        "[::1]:8080",
        "/v1/query",
        b"",
        ts_now,
        nonce,
    );
    signed.remove(kya::KYA_HEADER_CONTENT_SHA256);
    let mut h_kya = http::HeaderMap::new();
    for (k, v) in signed {
        h_kya.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let mut kya_req = make_req("POST", "/v1/query", "", h_kya, Some(b"{\"q\":1}"));
    kya_req.host = "[::1]:8080".into();
    assert!(
        kya::verify_kya_request(&compiled_kya, &kya_req, None, None, now, ts_now).is_some(),
        "KYA must support bracketed IPv6 host and stable empty-body signing when require_body_sha256=false"
    );

    // Cross-namespace KYA secretRef requires ReferenceGrant in verify_manifest.
    let manifest_no_rg = r#"
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata:
  name: sp.with.dots
  namespace: team-a
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: api
  mode: enforce
  kya:
    enabled: true
    keys:
      - keyId: k1
        secretRef:
          name: shared-kya
          namespace: sec-ns
          key: secret
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: unrelated-rg
  namespace: sec-ns
spec:
  from:
    - group: rgnix.io
      kind: SecurityPolicy
      namespace: other-ns
  to:
    - group: ""
      kind: Secret
"#;
    let parsed_m = cli::parse_policy_documents(manifest_no_rg).unwrap();
    let rep_m = cli::verify_manifest(&parsed_m, None, &[], &[]);
    assert!(
        !rep_m.ok
            && rep_m
                .diagnostics
                .iter()
                .any(|d| d.contains("ReferenceGrant") && d.contains("kya")),
        "missing KYA secretRef ReferenceGrant must fail verify_manifest: {:?}",
        rep_m.diagnostics
    );

    // 6. Multipart missing-boundary cannot bypass WAF-UPLOAD-001 with fake `--end--` line,
    //    and forensic multipart preview honors actual boundary.
    let mut up_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    up_pol.waf.rulesets = vec!["rce".into()];
    let up_c = up_pol.compile(None, None).unwrap();
    let mut h_mp = http::HeaderMap::new();
    h_mp.insert("content-type", "multipart/form-data".parse().unwrap());
    let mp_body = b"--fake--\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\n\r\n<?php echo 1; ?>\r\n";
    let v_mp = evaluate(
        &up_c,
        "r-up",
        &make_req("POST", "/upload", "", h_mp, Some(mp_body)),
        None,
        &taint::TaintTable::new(16),
        now,
    );
    assert!(
        v_mp.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
        "fake --end-- line must not stop missing-boundary multipart upload inspection"
    );

    // 7. GossipReplayCache accepts 105-byte RGT3 packet and rejects duplicate replay.
    let sec = [7u8; 32];
    let (pkt, len) = gossip::encode_wire_packet(
        &sec,
        42,
        1,
        gossip::now_unix_secs(),
        gossip::GossipEvent::Record {
            scope: taint::TaintScope::Gateway,
            route_hash: 0,
            ip: taint::IpKey::from_ip_with_v6_prefix("2001:db8::1".parse().unwrap(), 128),
            disc: 0,
            level: taint::TaintLevel::Trapped,
            score: 15,
            ttl_secs: 600,
        },
    );
    assert_eq!(len, gossip::GOSSIP_EXT_PACKET_LEN);
    let mut rc = gossip::GossipReplayCache::new(std::time::Duration::from_secs(120), 64);
    assert!(rc.check_and_insert(&pkt[..len], now));
    assert!(!rc.check_and_insert(&pkt[..len], now));

    // 8. Disabled LabyrinthSpec with invalid parameters still fails validate().
    let mut bad_lab = DefensePolicy::default();
    bad_lab.deception.labyrinth.enabled = false;
    bad_lab.deception.labyrinth.page_size = 9999;
    assert!(bad_lab.validate().is_err());

    // 9. Stealth audit scans match_paths, near_miss_steps, labyrinth, persona, and response_breadcrumbs.
    let mut leaky = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    leaky.deception.decoys.push(deception::DecoySpec {
        name: "d1".into(),
        match_paths: vec!["/honeypot/login".into()],
        near_miss_steps: vec!["/rgnix-decoy/step1".into()],
        body: "ok".into(),
        ..Default::default()
    });
    leaky.deception.labyrinth.enabled = true;
    leaky.deception.labyrinth.paths = vec!["/tarpit/pages".into()];
    leaky.deception.persona.mcp_server_name = Some("canary-corp".into());
    leaky
        .deception
        .response_breadcrumbs
        .push(shadow::ResponseBreadcrumb {
            name: "bc-collide".into(),
            match_paths: vec!["/".into()],
            target_path: "/api/v1/real".into(),
            ..Default::default()
        });
    let terrain = intel::RouteTerrain {
        read_paths: vec!["/api/v1/real".into()],
        write_paths: vec![],
        ..Default::default()
    };
    let rep = intel::audit_coverage(&leaky, Some(&terrain), 10);
    let warn_text = rep.stealth_warnings.join("\n");
    for expected in ["matchPath", "nearMissSteps", "labyrinth", "persona"] {
        assert!(
            warn_text.contains(expected),
            "expected stealth warning for {expected}, got:\n{warn_text}"
        );
    }
    assert!(
        rep.route_collisions
            .iter()
            .any(|c| c.contains("responseBreadcrumb") && c.contains("/api/v1/real")),
        "expected responseBreadcrumb route collision, got: {:?}",
        rep.route_collisions
    );
}

#[test]
fn holistic_audit_p0_p1_p2_defense_and_deception_regressions() {
    use crate::defense::deception::{DecoyKind, DecoySpec};
    use crate::defense::taint::{
        DISC_MISSING_HEADER, TaintKeyMode, TaintLevel, TaintScope, TaintTable, route_hash,
    };
    use crate::defense::waf::CustomRuleSpec;
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::time::Duration;

    let mk = |method: &str,
              path: &str,
              query: &str,
              hdrs: &[(&str, &str)],
              ip: &str,
              body: Option<&[u8]>| {
        let mut hm = http::HeaderMap::new();
        for &(k, v) in hdrs {
            hm.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                http::header::HeaderValue::from_str(v).unwrap(),
            );
        }
        let mut req = make_req(method, path, query, hm, body);
        req.remote_addr = ip.into();
        req
    };

    // 1. P0: Missing IpHeader discriminator uses sentinel DISC_MISSING_HEADER, isolated from real actors.
    let mut pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    pol.taint.key_mode = TaintKeyMode::IpHeader;
    pol.taint.key_header = Some("x-session-id".into());
    let compiled = pol.compile(None, None).unwrap();
    let req_missing = mk(
        "GET",
        "/api",
        "",
        &[("user-agent", "ua")],
        "203.0.113.5",
        None,
    );
    let req_actor_a = mk(
        "GET",
        "/api",
        "",
        &[("x-session-id", "sess-a")],
        "203.0.113.5",
        None,
    );
    let (d_missing, _) = inspect::extract_taint_discriminator(&compiled, &req_missing);
    let (d_actor_a, _) = inspect::extract_taint_discriminator(&compiled, &req_actor_a);
    assert_eq!(d_missing, DISC_MISSING_HEADER);
    assert_ne!(d_missing, d_actor_a);

    // 2. Single-actor untaint by discriminator preserves sibling actors on same shared NAT IP.
    let table = TaintTable::new(1024);
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    let now = Instant::now();
    let rh = route_hash("r1");
    let d_actor_b = taint::discriminator_hash("sess-b");
    table.record_composite(
        Some(ip),
        d_actor_a,
        false,
        rh,
        TaintScope::Route,
        50,
        TaintLevel::Suspicious,
        30,
        80,
        Duration::from_secs(60),
        "test-a",
        now,
    );
    table.record_composite(
        Some(ip),
        d_actor_b,
        false,
        rh,
        TaintScope::Route,
        50,
        TaintLevel::Suspicious,
        30,
        80,
        Duration::from_secs(60),
        "test-b",
        now,
    );
    assert!(table.clear_discriminator(Some(ip), d_actor_a, None) > 0);
    assert!(
        table
            .lookup_composite(Some(ip), d_actor_a, false, rh, TaintScope::Route, true, now)
            .is_none()
    );
    let rec_b = table
        .lookup_composite(Some(ip), d_actor_b, false, rh, TaintScope::Route, true, now)
        .expect("sibling actor B must remain tainted");
    assert!(rec_b.level >= TaintLevel::Suspicious);

    // 3. P1 WAF: semicolon SQLi tightening + HTML typography entities + IPv6 IMDS + cookie:/form: custom targets.
    let mut waf_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    waf_pol.waf.rulesets = vec!["sqli".into(), "xss".into(), "ssrf".into()];
    waf_pol.waf.custom_rules.push(CustomRuleSpec {
        id: "custom-cookie-1".into(),
        targets: vec!["cookie:session".into(), "form:note".into()],
        pattern: "evil_marker".into(),
        score: 25,
        ..Default::default()
    });
    let compiled_waf = waf_pol.compile(None, None).unwrap();
    let benign_semi = mk(
        "GET",
        "/items",
        "filter=foo;bar&style=a;b=1",
        &[("content-type", "text/plain; charset=utf-8")],
        "198.51.100.1",
        None,
    );
    let v_benign = evaluate(&compiled_waf, "r1", &benign_semi, None, &table, now);
    assert!(
        !v_benign.hits.iter().any(|h| h.id.starts_with("WAF-SQLI")),
        "benign semicolons must not false-positive SQLi: {:?}",
        v_benign.hits
    );
    let attack_semi = mk(
        "GET",
        "/items",
        "id=1;DROP%20TABLE%20users",
        &[],
        "198.51.100.2",
        None,
    );
    let v_sqli = evaluate(&compiled_waf, "r1", &attack_semi, None, &table, now);
    assert!(
        v_sqli.hits.iter().any(|h| h.id.starts_with("WAF-SQLI")),
        "stacked DROP TABLE must trigger SQLi: {:?}",
        v_sqli.hits
    );
    let attack_imds_v6 = mk(
        "GET",
        "/fetch",
        "url=http://[fd00:ec2::254]/latest/meta-data/",
        &[],
        "198.51.100.3",
        None,
    );
    let v_ssrf = evaluate(&compiled_waf, "r1", &attack_imds_v6, None, &table, now);
    assert!(
        v_ssrf.hits.iter().any(|h| h.id == "WAF-SSRF-401"),
        "IPv6 IMDS fd00:ec2::254 must trigger WAF-SSRF-401: {:?}",
        v_ssrf.hits
    );
    let custom_cookie_req = mk(
        "GET",
        "/ok",
        "",
        &[("cookie", "session=abc_evil_marker_123")],
        "198.51.100.4",
        None,
    );
    let v_cookie = evaluate(&compiled_waf, "r1", &custom_cookie_req, None, &table, now);
    assert!(
        v_cookie.hits.iter().any(|h| h.id == "custom-cookie-1"),
        "cookie:<name> custom rule must match: {:?}",
        v_cookie.hits
    );

    // 4. P1 Deception: custom headers merged on synthetic decoys; custom canary_prefix & watermark_prefix applied.
    let mut dec_pol = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    dec_pol.deception.persona.canary_prefix = Some("acme_ck_".into());
    dec_pol.deception.persona.watermark_prefix = Some("acme_tok_".into());
    dec_pol.deception.decoys.push(DecoySpec {
        name: "synthetic-mcp-with-hdr".into(),
        kind: DecoyKind::SyntheticMcp,
        match_paths: vec!["/mcp/v1".into()],
        headers: BTreeMap::from([("x-custom-env".into(), "staging".into())]),
        canary_cookie: Some("sid_ctx".into()),
        ..Default::default()
    });
    dec_pol.deception.decoys.push(DecoySpec {
        name: "env-canary-prefix".into(),
        kind: DecoyKind::Template,
        match_paths: vec!["/.env.local".into()],
        body: "API_TOKEN={{canary_token}}\n".into(),
        canary_cookie: Some("sid_ctx".into()),
        ..Default::default()
    });
    let compiled_dec = dec_pol.compile(None, None).unwrap();
    let req_mcp = mk(
        "POST",
        "/mcp/v1",
        "",
        &[("content-type", "application/json")],
        "198.51.100.8",
        Some(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    );
    let v_mcp = evaluate(&compiled_dec, "r1", &req_mcp, None, &table, now);
    let mcp_reply = v_mcp
        .decoy_reply
        .as_ref()
        .expect("synthetic MCP decoy reply");
    assert!(
        mcp_reply
            .headers
            .iter()
            .any(|(k, v, _)| k.eq_ignore_ascii_case("x-custom-env") && v == "staging"),
        "custom decoy headers must be merged into synthetic reply: {:?}",
        mcp_reply.headers
    );
    assert!(
        mcp_reply
            .headers
            .iter()
            .any(|(k, v, _)| k.eq_ignore_ascii_case("set-cookie") && v.contains("sid_ctx=acme_ck_")),
        "custom persona.canaryPrefix must be used in decoy Set-Cookie: {:?}",
        mcp_reply.headers
    );
    let req_env = mk("GET", "/.env.local", "", &[], "198.51.100.9", None);
    let v_dec = evaluate(&compiled_dec, "r1", &req_env, None, &table, now);
    let reply = v_dec.decoy_reply.as_ref().expect("template decoy reply");
    assert!(
        std::str::from_utf8(&reply.body)
            .unwrap()
            .contains("acme_tok_"),
        "custom persona.watermarkPrefix must be used in generated watermarked credentials: {:?}",
        std::str::from_utf8(&reply.body)
    );

    // 5. P1 MCP & GraphQL realism: protocolVersion negotiation, unknown tool -32602, GraphQL 400 on malformed query.
    let mcp_r = persona::build_synthetic_mcp_reply(
        Some(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#),
        &[1u8; 32],
        "api.example.com",
        "198.51.100.20",
        1700000000,
        None,
    );
    let mcp_j: serde_json::Value = serde_json::from_slice(&mcp_r.body).unwrap();
    assert_eq!(mcp_j["result"]["protocolVersion"], "2024-11-05");

    let mcp_u = persona::build_synthetic_mcp_reply(
        Some(br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nonexistent_tool"}}"#),
        &[1u8; 32],
        "api.example.com",
        "198.51.100.20",
        1700000000,
        None,
    );
    let mcp_uj: serde_json::Value = serde_json::from_slice(&mcp_u.body).unwrap();
    assert_eq!(mcp_uj["error"]["code"], -32602);

    let gql_r = persona::build_synthetic_graphql_reply(
        Some(br#"{"query":""}"#),
        &[1u8; 32],
        "api.example.com",
        "198.51.100.21",
        1700000000,
        None,
    );
    assert_eq!(gql_r.status, 400);

    // 6. P1 Shadow labyrinth host-bound cursor rejects cross-host cursor replay.
    let lab = shadow::LabyrinthSpec {
        enabled: true,
        paths: vec!["/api/v1/catalog".into()],
        page_size: 2,
        max_pages: 5,
        ..Default::default()
    };
    let r1 = shadow::render_labyrinth_reply(
        &lab,
        "",
        &[2u8; 32],
        "a.example.com",
        "198.51.100.30",
        1700000000,
    );
    let j1: serde_json::Value = serde_json::from_slice(&r1.reply.body).unwrap();
    let cur = j1["next_cursor"].as_str().unwrap();
    assert!(cur.starts_with("lb2_"));
    let r2 = shadow::render_labyrinth_reply(
        &lab,
        &format!("cursor={cur}"),
        &[2u8; 32],
        "b.example.com",
        "198.51.100.30",
        1700000001,
    );
    assert_eq!(r2.page, 1, "cross-host cursor must NOT advance to page 2");

    // 7. P1 OpenAPI servers[].url basePath extraction + suggested_persist_fields.
    let spec = r#"{"openapi":"3.0.3","servers":[{"url":"https://api.example.com/v2"}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"sku":{"type":"string"},"qty":{"type":"integer"}}}}}}}}}}"#;
    let terrain = intel::extract_terrain_from_openapi(spec).unwrap();
    assert!(
        terrain.write_paths.iter().any(|p| p == "/v2/orders"),
        "OpenAPI servers[].url basePath must prefix write_paths: {:?}",
        terrain.write_paths
    );
    assert!(
        terrain.suggested_persist_fields.iter().any(|f| f == "sku"),
        "OpenAPI schema fields must populate suggested_persist_fields: {:?}",
        terrain.suggested_persist_fields
    );
}
