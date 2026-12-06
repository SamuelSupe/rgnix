#![no_std]

use rgnix_sdk::{Action, Request, Response, Str};

fn handle_request() -> Action {
    // 1. Block unauthenticated calls to /admin/*
    let path = Request::path();
    if path.starts_with("/admin/") && Request::claim("role").map_or(true, |r| !r.eq_str("admin")) {
        return Action::reply(403, "admin role required");
    }

    // 2. Strip /api/v1 prefix using bounded linear-time regex
    if path.regex_match("^/api/v[0-9]+/") {
        let rewritten = path.regex_replace("^/api/v[0-9]+(/.*)$", "$1");
        Request::set_path_handle(rewritten);
    }

    // 3. Route VIP tenants or canary header to the canary backend
    if let Some(canary) = Request::header("x-canary") {
        if canary.eq_str("1") {
            Request::set_header("x-routed-by", "rust-sdk");
            return Action::proxy("canary");
        }
    }
    if let Some(tenant) = Request::json_string("/tenant") {
        if tenant.eq_str("vip") {
            let mut buf = [0u8; 32];
            let label = tenant.read_into(&mut buf);
            Request::set_header("x-tenant-echo", label);
            return Action::proxy("canary");
        }
    }

    // 4. Deterministic 10% cohort bucketing by client IP
    if Request::remote_addr().hash() % 10 == 0 {
        Request::set_header_handle("x-cohort", Str::from_str("ten-percent"));
        return Action::proxy("canary");
    }

    Action::pass()
}

fn handle_response() {
    Response::set_header("x-powered-by", "rgnix-rust-sdk");
}

rgnix_sdk::export_plugin! {
    on_request: handle_request,
    on_response: handle_response,
}
