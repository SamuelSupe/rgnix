//! ModSecurity v2/v3 & Coraza SecRule migrator to `rgnix.io/v1beta1` `SecurityPolicy`.

use crate::defense::waf::{ALL_RULESETS, CustomRuleSpec, ExclusionSpec, Severity as Sv};
use crate::defense::{DefenseMode, DefensePolicy};
use crate::{controls::read_bounded, gateway, regex_util, tenancy};
use anyhow::{Context, Result, ensure};
use regex::RegexSetBuilder;
use serde::Serialize;
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeSet, collections::HashSet, path::Path};

#[inline]
fn max_custom_rules() -> usize {
    crate::defense::waf::max_custom_rules()
}
#[inline]
fn max_exclusions() -> usize {
    crate::defense::waf::max_exclusions()
}
const MAX_I: usize = 32;
const PATH_V: &str = "request_uri|request_uri_raw|request_filename";
const NOTED: &str = "secmarker|seccomponent|secauditengine|secauditlog|secauditlogparts|secrequestbodyaccess|secrequestbodylimit";
const VARS: &str = "request_cookies:cookie|request_cookies_names:cookie|xml:body|args_post:body|request_body:body|request_uri:path+query|request_uri_raw:path+query|request_line:path+query|request_filename:path|request_basename:path|query_string:query|args_get:query|args_get_names:query|args:query+body|args_names:query+body|request_headers:header";
const TAGS: &str = "sqli:0|lfi:2|rce:3|scanner:7|xss:1|traversal:2|injection-php:3|rfi:3|ssrf:4|java:5|xxe:6|ssti:6|automation:7";
const ENGINES: &str = "on:enforce|detectiononly:observe|off:off";
const SEVS: &str =
    "critical:0|emergency:0|alert:0|0:0|1:0|2:0|error:1|3:1|warning:2|4:2|notice:3|5:3";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ModSecFinding {
    pub severity: &'static str,
    pub line: usize,
    pub message: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct ModSecTranslation {
    pub mode: String,
    pub paranoia_level: Option<u8>,
    pub block_threshold: Option<u32>,
    pub rulesets: BTreeSet<String>,
    pub custom_rules: Vec<CustomRuleSpec>,
    pub exclusions: Vec<ExclusionSpec>,
    pub bypass_cidrs: Vec<String>,
    pub findings: Vec<ModSecFinding>,
    pub parsed_directives: usize,
    pub converted_rules: usize,
}
type St<'a> = &'a str;
type OS = Option<String>;
type Tr = ModSecTranslation;
struct Acts<'a>(
    Option<&'a str>,
    u8,
    u8,
    u8,
    u8,
    Vec<&'a str>,
    (Option<u8>, Option<u32>),
);
macro_rules! fns { ($($v:vis fn $f:ident$([$($g:tt)*])?($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => { $($v fn $f$(<$($g)*>)?($($p)*) $(-> $r)? { $e })* }; }

fns! {
    fn ex(p: OS, t: OS, r: Vec<String>, i: Vec<String>) -> ExclusionSpec => ExclusionSpec { path_prefix: p, target: t, rulesets: r, rule_ids: i, ..Default::default() };
    fn stop(ok: bool, m: &'static str) -> std::result::Result<(), Cow<'static, str>> => ok.then_some(()).ok_or(Cow::Borrowed(m));
    fn has(t: St, k: St) -> bool => t.split('|').any(|x| x == k);
    fn ok_s(s: St, m: usize) -> bool => !s.is_empty() && s.len() <= m && !s.chars().any(char::is_control);
    fn split_ws(s: St) -> Option<(St, St)> => { let i = s.bytes().position(|b| b.is_ascii_whitespace())?; Some((&s[..i], s[i..].trim_ascii_start())) };
    fn unq(s: St) -> St => { let (s, b) = (s.trim_ascii(), s.trim_ascii().as_bytes()); if b.len() >= 2 && b[0] == b[b.len() - 1] && matches!(b[0], b'\'' | b'"') { &s[1..s.len() - 1] } else { s } };
    fn lc['a, const N: usize](s: St, b: &'a mut [u8; N]) -> &'a str => {
        let n = s.len(); if n > N { return ""; }
        b[..n].copy_from_slice(s.as_bytes()); b[..n].make_ascii_lowercase(); std::str::from_utf8(&b[..n]).unwrap_or("")
    };
    fn tbl(t: &'static str, k: St, sub: bool) -> Option<&'static str> => t.split('|').find_map(|p| p.split_once(':').filter(|(a, _)| if sub { k.contains(a) } else { *a == k })).map(|(_, b)| b);
    fn next_tok['a](r: &mut &'a str) -> Result<Option<Cow<'a, str>>, ()> => {
        let (s, b) = (r.trim_ascii_start(), r.trim_ascii_start().as_bytes());
        let Some(&q) = b.first() else { *r = s; return Ok(None); };
        if !matches!(q, b'"' | b'\'') { let i = b.iter().position(u8::is_ascii_whitespace).unwrap_or(b.len()); *r = &s[i..]; return Ok(Some(Cow::Borrowed(&s[..i]))); }
        let (mut i, mut st, mut out) = (1, 1, None::<String>);
        while let Some(off) = memchr::memchr(q, &b[i..]) {
            let j = i + off;
            if b[..j].iter().rev().take_while(|&&x| x == b'\\').count() % 2 == 0 {
                *r = &s[j + 1..];
                return Ok(Some(out.map_or(Cow::Borrowed(&s[1..j]), |mut o| { o.push_str(&s[st..j]); Cow::Owned(o) })));
            }
            let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
            o.push_str(&s[st..j - 1]); o.push(q as char); (i, st) = (j + 1, j + 1);
        }
        Err(())
    };
    fn each_act['a](raw: &'a str, mut f: impl FnMut(&'a str)) => {
        let (b, mut s, mut i) = (raw.as_bytes(), 0, 0);
        while let Some(off) = memchr::memchr3(b',', b'\'', b'"', &b[i..]) {
            let j = i + off;
            if b[j] == b',' {
                let t = raw[s..j].trim_ascii(); if !t.is_empty() { f(t); }
                (s, i) = (j + 1, j + 1);
            } else {
                let (q, mut ok) = (b[j], false); i = j + 1;
                while let Some(o2) = memchr::memchr2(q, b'\\', &b[i..]) {
                    let k = i + o2;
                    if b[k] == q { (i, ok) = (k + 1, true); break; }
                    i = (k + 2).min(b.len());
                }
                if !ok { break; }
            }
        }
        let t = raw[s..].trim_ascii(); if !t.is_empty() { f(t); }
    };
    fn map_vars(raw: St) -> (Vec<String>, bool, Vec<St>) => {
        let (mut ts, mut neg, mut un, mut buf) = (BTreeSet::new(), false, Vec::new(), [0u8; 32]);
        for t in raw.split('|').map(str::trim_ascii).filter(|s| !s.is_empty()) {
            let (k, sub) = t.split_once(':').map_or((t, None), |(a, b)| (a, Some(b.trim_ascii())));
            let (kl, sv) = (lc(k, &mut buf), sub.filter(|v| ok_s(v, 200)));
            match (t.as_bytes()[0], kl, sv, sub.is_none()) {
                (b'!', _, _, _) => neg = true,
                (b'&', _, _, _) => un.push(t),
                (_, "args" | "args_get" | "args_post", Some(v), _) => _ = ts.insert(format!("arg:{v}")),
                (_, "request_headers", Some(v), _) => _ = ts.insert(format!("header:{}", v.to_ascii_lowercase())),
                (_, "request_cookies", _, false) => _ = ts.insert("cookie".into()),
                (_, "xml", _, false) => _ = ts.insert("body".into()),
                (_, _, None, true) if let Some(vs) = tbl(VARS, kl, false) => ts.extend(vs.split('+').map(Into::into)),
                _ => un.push(t),
            }
        }
        (ts.into_iter().collect(), neg, un)
    };
    fn path_pfx(vars: St, op: St, ci: bool) -> OS => {
        let (nm, rest) = (!ci).then(|| split_ws(op))??;
        let pv = |v: St| has(PATH_V, lc(v.trim_ascii(), &mut [0; 24]));
        let ok = rest.starts_with('/') && !rest.contains('?') && ok_s(rest, 512);
        (ok && nm.eq_ignore_ascii_case("@beginsWith") && vars.split('|').all(pv)).then(|| rest.into())
    };
    fn parse_acts(acts: St<'_>, full: bool, rs_mask: u8) -> Acts<'_> => {
        let (mut r, mut kb, mut vb, mut sb) = (Acts(None, 2, 0, 2, 0, vec![], (None, None)), [0u8; 16], [0u8; 64], [0u8; 40]);
        each_act(acts, |a| {
            let (k, rv) = a.split_once(':').map_or((a, None), |(k, v)| (k, Some(unq(v))));
            match (lc(k, &mut kb), rv) {
                ("id", Some(v)) => r.0 = Some(v),
                ("phase", Some(v)) => r.1 = v.parse().unwrap_or(r.1),
                ("chain", None) => r.2 |= 1,
                ("allow", None) => r.2 |= 68,
                ("pass", None) => r.2 |= 72,
                ("deny" | "drop" | "block", None) => r.2 = (r.2 & !8) | 64,
                ("skip" | "skipafter" | "redirect" | "proxy", Some(_)) => r.2 |= 128,
                ("t", Some(v)) if v.eq_ignore_ascii_case("none") => r.2 = (r.2 & !2) | 32,
                ("t", Some(v)) if v.eq_ignore_ascii_case("lowercase") => r.2 |= 2,
                ("severity", Some(v)) if !full => r.3 = tbl(SEVS, lc(v, &mut vb), false).map_or(4, |i| i.as_bytes()[0] - b'0'),
                ("tag", Some(v)) if rs_mask != 0xff => {
                    let owned;
                    let s = if v.bytes().any(|x| x.is_ascii_uppercase()) {
                        owned = v.to_ascii_lowercase();
                        owned.as_str()
                    } else {
                        v
                    };
                    let norm = s.strip_prefix("attack-").unwrap_or(s);
                    for entry in TAGS.split('|') {
                        if let Some((needle, bit)) = entry.split_once(':')
                            && norm.contains(needle)
                        {
                            r.4 |= 1 << (bit.as_bytes()[0] - b'0');
                        }
                    }
                }
                (kl @ ("ctl" | "setvar"), Some(v)) => {
                    let (ck, cv) = v.split_once('=').unwrap_or(("", ""));
                    let (k2, c) = (lc(ck, &mut sb), cv.trim_ascii());
                    match (kl.as_bytes()[0], k2, k2.strip_prefix("tx.").unwrap_or("")) {
                        (b'c', "ruleengine", _) if c.eq_ignore_ascii_case("off") => r.2 |= 4,
                        (b'c', "ruleremovebyid", _) => r.5.push(c),
                        (b'c', "ruleremovetargetbyid", _) => r.2 |= 16,
                        (b's', _, "paranoia_level" | "blocking_paranoia_level") => r.6.0 = c.parse().ok(),
                        (b's', _, "inbound_anomaly_score_threshold") => r.6.1 = c.parse().ok(),
                        _ => {}
                    }
                }
                _ => {}
            }
        });
        r
    };
}

#[derive(Default)]
struct Parser {
    o: Tr,
    fl: (u8, [u8; 2], usize, usize, bool, bool),
    seen: (HashSet<String>, HashSet<String>, HashSet<(String, bool)>),
    pend: Vec<(usize, usize, OS)>,
    cap: (usize, usize),
}
impl Parser {
    fns! {
        fn n(&mut self, rev: bool, id: Option<St>, m: impl Into<Cow<'static, str>>) => {
            self.o.findings.push(ModSecFinding { severity: ["warning", "review"][rev as usize], line: self.fl.3, message: m.into(), rule_id: id.map(str::to_owned) });
        };
        fn blocker(&mut self, id: Option<St>, m: impl Into<Cow<'static, str>>) => {
            self.o.findings.push(ModSecFinding { severity: "blocker", line: self.fl.3, message: m.into(), rule_id: id.map(str::to_owned) });
        };
        fn flush_rx(&mut self) => {
            let (pend, sv, mut bad) = (std::mem::take(&mut self.pend), self.fl.3, Vec::new());
            for ic in [false, true] {
                let ps: Vec<_> = pend.iter().filter(|p| self.o.custom_rules[p.0].case_insensitive == ic).collect();
                if ps.is_empty() { continue; }
                let pats: Vec<St> = ps.iter().map(|p| self.o.custom_rules[p.0].pattern.as_str()).collect();
                let ok = RegexSetBuilder::new(&pats).case_insensitive(ic).size_limit(regex_util::REGEX_SIZE_LIMIT).dfa_size_limit(0).build().is_ok();
                for p in ps {
                    let k = (self.o.custom_rules[p.0].pattern.clone(), ic);
                    if ok || self.seen.2.contains(&k) || regex_util::compile_raw(&k.0, ic).is_ok() { self.seen.2.insert(k); }
                    else { bad.push(p.0); self.fl.3 = p.1; self.n(true, p.2.as_deref(), "Bad/overlong regex"); }
                }
            }
            self.fl.3 = sv; self.o.converted_rules = self.o.converted_rules.saturating_sub(bad.len());
            let mut i = 0; self.o.custom_rules.retain(|r| { let k = !bad.contains(&i); i += 1; if !k { self.seen.0.remove(&r.id); } k });
        };
        fn next_id(&mut self, raw: St) -> String => {
            self.fl.2 += 1;
            let c: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(52).collect();
            if c.is_empty() { format!("modsec-{}", self.fl.2) } else if c.bytes().all(|b| b.is_ascii_digit()) { format!("modsec-{c}") } else { c }
        };
        fn push_excl['a](&mut self, pfx: Option<St>, specs: impl Iterator<Item = &'a str>) => {
            let room = max_exclusions().saturating_sub(self.o.exclusions.len());
            let (cap, mut ids, mut trunc, u) = (room * MAX_I, Vec::new(), false, |x: St| x.trim_ascii().parse::<u32>().ok());
            for s in specs.map(unq).filter(|s| !s.is_empty()) {
                match s.split_once('-').and_then(|(a, b)| u(a).zip(u(b))) {
                    Some((lo, hi)) if hi < lo => self.n(false, None, format!("Reversed range `{s}`")),
                    Some((lo, hi)) => { let rem = cap.saturating_sub(ids.len()); trunc |= u64::from(hi - lo) + 1 > rem as u64; ids.extend((lo..=hi).take(rem).map(|x| format!("modsec-{x}"))); }
                    None if ids.len() < cap => ids.push(self.next_id(s)),
                    None => trunc = true,
                }
            }
            self.o.exclusions.extend(ids.chunks(MAX_I).take(room).map(|c| ex(pfx.map(str::to_owned), None, vec![], c.to_vec())));
            if trunc { self.n(true, None, "Rule removal truncated at capacity"); }
        };
        fn eval_rule(&mut self, vars: St, op_raw: St, a: &Acts<'_>) -> std::result::Result<(), Cow<'static, str>> => {
            let (rid, op) = (a.0, op_raw.trim_ascii());
            if a.2 & 1 != 0 { self.fl.4 = true; return Err("Chained SecRule skipped".into()); }
            stop((1..=2).contains(&a.1) && !op.starts_with('!'), "phase/negated")?;
            let def = self.fl.1[(a.1 - 1) as usize];
            let (ci_t, is_pass) = ((a.2 & 2 != 0) || (a.2 & 32 == 0 && def & 2 != 0), (a.2 & 8 != 0) || (a.2 & 64 == 0 && def & 8 != 0));
            stop(a.2 & 128 == 0, "Flow-control/redirect SecRule skipped")?;
            if !a.5.is_empty() || a.2 & 16 != 0 {
                let p = path_pfx(vars, op, ci_t).filter(|_| !a.5.is_empty()).ok_or("Conditional ctl skipped")?;
                self.push_excl(Some(&p), a.5.iter().copied());
                self.o.converted_rules += 1;
                return Err("Converted ctl:ruleRemoveById into waf.exclusions".into());
            }
            if a.2 & 4 != 0 {
                if vars.trim_ascii().eq_ignore_ascii_case("REMOTE_ADDR") && let Some((_, ip)) = split_ws(op).filter(|(n, _)| n.eq_ignore_ascii_case("@ipmatch")) {
                    for c in ip.split(',').map(str::trim_ascii).filter(|c| !c.is_empty()) {
                        let n = if c.contains('/') { c.to_owned() } else { format!("{c}{}", ["/32", "/128"][c.contains(':') as usize]) };
                        if !n.parse::<ipnet::IpNet>().is_ok_and(|x| x.prefix_len() > 0) { self.n(true, rid, format!("Bad CIDR `{c}`")); }
                        else if self.seen.1.insert(n.clone()) {
                            if self.o.bypass_cidrs.len() >= 64 { self.n(true, rid, "bypassCidrs truncated at 64"); break; }
                            self.o.bypass_cidrs.push(n);
                        }
                    }
                    self.o.converted_rules += 1;
                    return Ok(());
                }
                if self.o.exclusions.len() < max_exclusions() && let Some(p) = path_pfx(vars, op, ci_t) {
                    self.o.exclusions.push(ex(Some(p.clone()), None, vec!["*".into()], vec![]));
                    self.o.converted_rules += 1;
                    return Err(format!("Converted allow rule to path exclusion `{p}`").into());
                }
                return Err("Allow/ctl:ruleEngine=Off skipped".into());
            }
            let det = u8::from(op.eq_ignore_ascii_case("@detectsqli")) | (u8::from(op.eq_ignore_ascii_case("@detectxss")) << 1);
            self.fl.0 |= a.4 | det;
            if det != 0 { self.o.converted_rules += 1; return Ok(()); }
            let max_r = max_custom_rules();
            if !self.fl.5 && self.o.custom_rules.len() >= max_r { self.flush_rx(); self.fl.5 = self.o.custom_rules.len() >= max_r; }
            if self.fl.5 { self.cap = (self.cap.0 + 1, [self.cap.1, self.fl.3][(self.cap.0 == 0) as usize]); return Ok(()); }
            let (mut ci, mut is_lit) = (ci_t, false);
            let pattern: Cow<'_, str> = if !op.starts_with('@') { Cow::Borrowed(op) } else {
                let (nm, r) = split_ws(op).ok_or("Unsupported op")?;
                match lc(nm, &mut [0; 16]) {
                    "@rx" => Cow::Borrowed(r),
                    "@contains" | "@streq" | "@beginswith" | "@endswith" => {
                        is_lit = true;
                        if ci && r.bytes().any(|b| b.is_ascii_uppercase()) { self.n(true, rid, "t:lowercase with uppercase literal pattern"); }
                        let (e, b) = (regex::escape(r), nm.as_bytes()[1] | 0x20);
                        Cow::Owned(format!("{}{e}{}", ["", "^"][(b == b'b' || b == b's') as usize], ["", "$"][(b == b'e' || b == b's') as usize]))
                    }
                    "@pm" if r.trim_ascii().is_empty() => return Ok(()),
                    "@pm" => { (ci, is_lit) = (true, r.is_ascii()); Cow::Owned(r.split_whitespace().map(regex::escape).collect::<Vec<_>>().join("|")) }
                    _ => return Err(format!("Unsupported operator `{op}`").into()),
                }
            };
            let (mut tgts, has_neg, unsup) = map_vars(vars);
            stop(!tgts.is_empty(), "No supported target")?;
            if has_neg { self.n(true, rid, format!("Negated vars in `{vars}` omitted")); }
            if !unsup.is_empty() { self.n(false, rid, format!("Ignored vars: {}", unsup.join(", "))); }
            if tgts.len() > 16 { tgts.truncate(16); self.n(true, rid, "Truncated targets to 16"); }
            let sp = (!is_lit).then(|| pattern.strip_prefix("(?i)")).flatten();
            let (pat, ci) = (sp.unwrap_or(&pattern), ci || sp.is_some());
            stop(!pat.is_empty() && pat.len() <= regex_util::MAX_PATTERN_LEN && !pat.contains('\0'), "Bad/overlong regex")?;
            let base = self.next_id(rid.unwrap_or(""));
            let (mut id, mut k) = (base.clone(), 2usize);
            while !self.seen.0.insert(id.clone()) { (id, k) = (format!("{}-{k}", &base[..base.len().min(52)]), k + 1); }
            if k > 2 { self.n(false, rid, format!("Disambiguated duplicate ID `{id}`")); }
            let (idx, si) = (self.o.custom_rules.len(), a.3 as usize);
            let (sc, sv) = ([20, 15, 10, 5, 3][si], [Sv::Critical, Sv::High, Sv::Medium, Sv::Low, Sv::Notice][si]);
            self.o.custom_rules.push(CustomRuleSpec { id, targets: tgts, pattern: pat.to_owned(), score: sc, severity: sv, case_insensitive: ci, action: Some("block".into()), mode: is_pass.then_some(DefenseMode::Observe), ..Default::default() });
            if !is_lit && !self.seen.2.contains(&(pat.to_owned(), ci)) { self.pend.push((idx, self.fl.3, rid.map(str::to_owned))); }
            self.o.converted_rules += 1;
            Ok(())
        };
        fn feed(&mut self, line: usize, mut rest: St) => {
            self.fl.3 = line;
            let Ok(Some(d0)) = next_tok(&mut rest) else {
                if !rest.trim_ascii().is_empty() { self.o.parsed_directives += 1; self.blocker(None, "Unclosed quote"); }
                return;
            };
            self.o.parsed_directives += 1;
            let (mut db, dl) = ([0u8; 32], &d0);
            let dl = lc(dl, &mut db);
            if self.fl.4 {
                let n = usize::from(dl == "secrule") * 3 + usize::from(dl == "secaction");
                self.fl.4 = false;
                if n > 0 {
                    if let Some(a) = (0..n).fold(None, |_, _| next_tok(&mut rest).ok().flatten()) { each_act(&a, |x| self.fl.4 |= x.eq_ignore_ascii_case("chain")); }
                    return;
                }
            }
            let Ok(t1) = next_tok(&mut rest) else { return self.blocker(None, "Unclosed quote"); };
            match (dl, t1) {
                ("secrule", v) => match (v, next_tok(&mut rest), next_tok(&mut rest)) {
                    (Some(v), Ok(Some(op)), Ok(ac)) => {
                        let a = parse_acts(ac.as_deref().unwrap_or(""), self.fl.5, self.fl.0);
                        if let Err(m) = self.eval_rule(&v, &op, &a) { self.n(true, a.0, m); }
                    }
                    (_, Err(()), _) | (_, _, Err(())) => self.blocker(None, "Unclosed quote"),
                    _ => self.n(false, None, "Malformed SecRule"),
                },
                ("secaction", Some(raw)) => {
                    let a = parse_acts(&raw, false, 0);
                    if let Some(v) = a.6.0 { self.o.paranoia_level = Some(v.clamp(1, 2)); if v > 2 { self.n(true, None, format!("paranoia={v} clamped")); } }
                    self.o.block_threshold = a.6.1.map(|t| t.max(1)).or(self.o.block_threshold);
                    if a.2 & 1 != 0 { self.fl.4 = true; self.n(true, None, "Chained SecAction"); } else {
                        if !a.5.is_empty() { self.push_excl(None, a.5.iter().copied()); }
                        if a.2 & 132 != 0 || (a.2 & 64 != 0 && a.2 & 8 == 0) { self.n(true, a.0, "SecAction disruptive/control requires review"); }
                    }
                }
                ("secdefaultaction", Some(raw)) => {
                    let a = parse_acts(&raw, false, 0);
                    let ok = (1..=2).contains(&a.1);
                    if ok { self.fl.1[(a.1 - 1) as usize] = a.2 & 10; }
                    self.n(ok && a.2 & 128 != 0, None, format!("SecDefaultAction phase:{}", a.1));
                }
                ("secruleengine", Some(v)) => match tbl(ENGINES, lc(&v, &mut [0; 16]), false) {
                    Some(m) => self.o.mode = m.into(),
                    None => self.n(false, None, format!("Unknown SecRuleEngine `{v}`")),
                },
                ("secruleremovebyid", Some(first)) => {
                    let mut ow = vec![first];
                    ow.extend(std::iter::from_fn(|| next_tok(&mut rest).ok().flatten()));
                    let prev = self.o.exclusions.len();
                    self.push_excl(None, ow.iter().map(Cow::as_ref));
                    if self.o.exclusions.len() > prev { self.n(true, None, "Converted SecRuleRemoveById"); }
                }
                ("secruleupdatetargetbyid", Some(r)) => {
                    let Ok(Some(v)) = next_tok(&mut rest) else { return };
                    let (mut ts, mut sk) = (BTreeSet::new(), false);
                    for tok in v.split('|').flat_map(|x| x.split(',')).map(str::trim_ascii).filter(|t| !t.is_empty()) {
                        if let Some(s) = tok.strip_prefix('!') {
                            let m = map_vars(s).0;
                            if m.is_empty() { sk = true; self.n(true, Some(&r), format!("Skipped UpdateTarget `{tok}`")); }
                            else { ts.extend(m.into_iter().filter(|t| ok_s(t, 256))); }
                        } else { sk = true; self.n(true, Some(&r), format!("Skipped additive UpdateTarget `{tok}`")); }
                    }
                    if ts.is_empty() && !sk { return self.n(true, Some(&r), format!("Skipped UpdateTarget `{v}`")); }
                    let rid = self.next_id(&r);
                    for tgt in ts {
                        if self.o.exclusions.len() >= max_exclusions() { return self.n(true, Some(&r), "UpdateTarget truncated"); }
                        self.o.exclusions.push(ex(None, Some(tgt.clone()), vec![], vec![rid.clone()]));
                        self.n(true, Some(&r), format!("Converted UpdateTarget `{tgt}`"));
                    }
                }
                ("secruleupdatetargetbyid", None) => {}
                ("include" | "includeoptional", v) => self.blocker(None, format!("Unresolved Include `{}` skipped; inline included rules or pass --allow-partial", v.as_deref().unwrap_or(""))),
                (d, None) if has("secaction|secdefaultaction|secruleengine|secruleremovebyid", d) => {}
                (d, _) if has(NOTED, d) => self.n(false, None, format!("Noted `{d0}`")),
                _ => self.n(false, None, format!("Ignored `{d0}`")),
            }
        };
    }
}

fns! {
    pub(crate) fn translate_modsec_text(input: St) -> Tr => {
        let (mut p, mut acc, mut start) = (Parser::default(), String::with_capacity(256), 0usize);
        p.o.mode = "observe".into();
        for (idx, raw) in input.lines().enumerate() {
            let t = raw.trim_ascii();
            if t.is_empty() || t.as_bytes()[0] == b'#' { continue; }
            if acc.is_empty() { start = idx + 1; }
            let tb = t.as_bytes();
            if tb[tb.len() - 1] == b'\\' && tb.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1 { acc.push_str(&t[..t.len() - 1]); }
            else if acc.is_empty() { p.feed(idx + 1, t); }
            else { acc.push_str(t); p.feed(start, &acc); acc.clear(); }
        }
        if !acc.is_empty() { p.feed(start, &acc); }
        p.flush_rx();
        for (i, &s) in ALL_RULESETS.iter().enumerate() { if p.fl.0 & (1 << i) != 0 { p.o.rulesets.insert(s.to_owned()); } }
        if p.cap.0 > 0 { p.fl.3 = p.cap.1; p.blocker(None, format!("customRules cap ({}); dropped {} rules (raise RGNIX_WAF_MAX_CUSTOM_RULES or pass --allow-partial)", max_custom_rules(), p.cap.0)); }
        p.o
    };
    pub(crate) fn build_security_policy_manifest(t: &Tr, n: St, s: St, k: St, g: St, o: bool) -> Value => {
        let mut rs: Vec<St> = t.rulesets.iter().map(String::as_str).collect();
        if o && rs.is_empty() { rs.extend(ALL_RULESETS); }
        let nn = |mut v: Value| { if let Some(m) = v.as_object_mut() { m.retain(|_, x| !x.is_null()); } v };
        let waf = nn(json!({"paranoiaLevel": t.paranoia_level, "rulesets": (!rs.is_empty()).then_some(&rs), "thresholds": t.block_threshold.map(|b| json!({"block": b})), "customRules": (!t.custom_rules.is_empty()).then_some(&t.custom_rules), "exclusions": (!t.exclusions.is_empty()).then_some(&t.exclusions)}));
        let sp = nn(json!({"targetRefs": [{"group": gateway::GROUP, "kind": k, "name": g}], "mode": t.mode, "bypassCidrs": (!t.bypass_cidrs.is_empty()).then_some(&t.bypass_cidrs), "waf": (!waf.as_object().unwrap().is_empty()).then_some(&waf)}));
        json!({"apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy", "metadata": {"name": n, "namespace": s}, "spec": sp})
    };
    pub(crate) fn validate_security_policy_manifest(m: &Value) -> Result<()> => {
        let mut s = m["spec"].clone();
        _ = s.as_object_mut().and_then(|o| o.remove("targetRefs"));
        serde_json::from_value::<DefensePolicy>(s)?.validate()
    };
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn convert(
    p: &Path,
    out: Option<&Path>,
    nm: St,
    ns: St,
    k: St,
    g: St,
    w: bool,
) -> Result<Value> {
    convert_with_options(p, out, nm, ns, k, g, w, false)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn convert_with_options(
    p: &Path,
    out: Option<&Path>,
    nm: St,
    ns: St,
    k: St,
    g: St,
    w: bool,
    allow_partial: bool,
) -> Result<Value> {
    let (d, n) = (tenancy::dns_subdomain_name, tenancy::namespace_name);
    ensure!(
        d(nm) && d(g) && n(ns) && has("Gateway|HTTPRoute|GRPCRoute", k),
        "invalid target"
    );
    let max_input = crate::runtime::env_parse_clamped(
        "RGNIX_MIGRATE_MAX_INPUT_BYTES",
        4 * 1024 * 1024usize,
        256 * 1024,
        64 * 1024 * 1024,
    );
    let tr =
        translate_modsec_text(std::str::from_utf8(&read_bounded(p, max_input)?).context("UTF-8")?);
    let m = build_security_policy_manifest(&tr, nm, ns, k, g, w);
    validate_security_policy_manifest(&m)?;
    let has_blockers = tr.findings.iter().any(|f| f.severity == "blocker");
    let ok = !has_blockers || allow_partial;
    if ok && let Some(dst) = out {
        super::write_new(dst, serde_yaml_ng::to_string(&m)?.as_bytes())?;
    }
    let out = ok.then_some(out).flatten();
    Ok(json!({
        "kind": "modsec-to-security-policy",
        "compatible": ok,
        "partial": has_blockers && allow_partial,
        "mode": tr.mode,
        "parsed_directives": tr.parsed_directives,
        "converted_rules": tr.converted_rules,
        "custom_rules": tr.custom_rules.len(),
        "exclusions": tr.exclusions.len(),
        "rulesets": tr.rulesets,
        "bypass_cidrs": tr.bypass_cidrs,
        "findings": tr.findings,
        "output": out,
        "next_step": "Validate zero false positives before applying: rgnix defense verify -f <output> --corpus benign.json --attacks attacks.json"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_modsecurity_and_coraza_rules_into_valid_security_policy() {
        let conf = r#"
# Custom ModSecurity / Coraza rules
SecRuleEngine On
SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=2,setvar:tx.inbound_anomaly_score_threshold=15"
SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/8,192.168.1.5" "id:1000,phase:1,pass,allow"
SecRule REQUEST_URI|ARGS "@rx (?i)evil_zero_day_[0-9]+" \
    "id:1001,phase:2,deny,status:403,severity:'CRITICAL',tag:'attack-rce'"
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto acunetix" \
    "id:1002,phase:1,block,severity:'WARNING',tag:'automation-scanner'"
SecRule ARGS "@detectSQLi" "id:1003,phase:2,block"
SecRule REQUEST_BODY "@rx (?=lookahead)bad" "id:1004,phase:2,deny"
SecRuleRemoveById 942100 942110
SecRuleUpdateTargetById 942190 !ARGS:comment
"#;
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (
            dir.path().join("modsec.conf"),
            dir.path().join("security-policy.yaml"),
        );
        std::fs::write(&src, conf).unwrap();
        let report = convert(
            &src,
            Some(&dst),
            "api-waf",
            "prod",
            "HTTPRoute",
            "api-route",
            false,
        )
        .unwrap();
        assert_eq!(report["compatible"], true, "report: {report}");
        assert_eq!(report["mode"], "enforce");
        assert_eq!(report["custom_rules"], 2);
        assert_eq!(report["exclusions"], 2);
        let rs = report["rulesets"].as_array().unwrap();
        assert!(
            rs.contains(&json!("sqli"))
                && rs.contains(&json!("rce"))
                && rs.contains(&json!("scanner"))
        );
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "1004" && f["severity"] == "review")
        );
        let emitted: Value =
            serde_yaml_ng::from_str(&std::fs::read_to_string(&dst).unwrap()).unwrap();
        assert_eq!(emitted["apiVersion"], "rgnix.io/v1beta1");
        assert_eq!(emitted["kind"], "SecurityPolicy");
        assert_eq!(emitted["spec"]["waf"]["paranoiaLevel"], 2);
        assert_eq!(emitted["spec"]["waf"]["thresholds"]["block"], 15);
        assert_eq!(
            emitted["spec"]["bypassCidrs"],
            json!(["10.0.0.0/8", "192.168.1.5/32"])
        );

        // Unresolved Include emits blocker by default, but succeeds with allow_partial=true;
        // long (>64B) uppercase composite tags activate all matching rulesets.
        let inc_src = dir.path().join("inc.conf");
        let inc_dst = dir.path().join("inc-out.yaml");
        let long_tag = format!("ATTACK-{}-SQLI-XSS", "X".repeat(70));
        std::fs::write(
            &inc_src,
            format!(
                "Include /etc/crs/rules.conf\nSecRule ARGS \"@rx bad\" \"id:5001,phase:2,deny,tag:'{long_tag}'\"\n"
            ),
        )
        .unwrap();
        let blocked = convert_with_options(
            &inc_src,
            Some(&inc_dst),
            "inc-waf",
            "prod",
            "HTTPRoute",
            "api",
            false,
            false,
        )
        .unwrap();
        assert_eq!(blocked["compatible"], false);
        assert!(!inc_dst.exists());
        let rs_long = blocked["rulesets"].as_array().unwrap();
        assert!(rs_long.contains(&json!("sqli")) && rs_long.contains(&json!("xss")));

        let partial = convert_with_options(
            &inc_src,
            Some(&inc_dst),
            "inc-waf",
            "prod",
            "HTTPRoute",
            "api",
            false,
            true,
        )
        .unwrap();
        assert_eq!(partial["compatible"], true);
        assert_eq!(partial["partial"], true);
        assert!(inc_dst.exists());
    }
}
