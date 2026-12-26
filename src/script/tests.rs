use super::*;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};

#[test]
fn tenant_compilation_budget_does_not_block_cached_scripts_or_other_tenants() -> Result<()> {
    let compiler = Arc::new(Compiler::new()?);
    let first = b"function on_request() return route.pass() end";
    let second = b"function on_request() return resp.reply(200, \"other\") end";
    let script = compiler.for_tenant("one", first, PluginFormat::Rgl, 1, true)?;
    assert!(
        compiler
            .for_tenant("one", second, PluginFormat::Rgl, 1, true)
            .is_err()
    );
    assert!(Arc::ptr_eq(
        &script,
        &compiler.for_tenant("one", first, PluginFormat::Rgl, 1, true)?
    ));
    let other = compiler.for_tenant("two", second, PluginFormat::Rgl, 1, true)?;
    assert_ne!(script.digest, other.digest);
    assert!(
        compiler
            .for_tenant("three", b"invalid RGL", PluginFormat::Rgl, 1, true)
            .is_err()
    );
    let wasm_bytes = compile("function on_request() return route.pass() end")?;
    let wasm_script = compiler.for_tenant("four", &wasm_bytes, PluginFormat::Wasm, 2, true)?;
    assert_eq!(
        wasm_script.digest,
        format!("{:x}", Sha256::digest(&wasm_bytes))
    );
    assert!(
        compiler
            .for_tenant("four", b"not wasm", PluginFormat::Wasm, 2, true)
            .is_err()
    );
    Ok(())
}

#[test]
fn body_access_is_bounded_and_json_requires_complete_input() -> Result<()> {
    use crate::body::BodyView;
    use bytes::Bytes;
    let compiler = Compiler::new()?;
    let script = compiler.from_bytes(
        br#"
function on_request()
    if req.json_string("/a~1b/~0key/1") == "vip" then return route.proxy("canary") end
    if req.body_contains("marker") and req.body() == nil then return resp.reply(201, "binary") end
    return route.pass()
end"#,
        false,
    )?;
    let input = br#"{"a/b":{"~key":["regular","vip"]}}"#;
    let request = |bytes: &[u8], complete| RequestData {
        body: Some(BodyView {
            bytes: Bytes::copy_from_slice(bytes),
            complete,
        }),
        ..RequestData::default()
    };
    assert!(matches!(
        script.request(request(input, true))?.1.decision,
        Decision::Proxy(_)
    ));
    assert!(matches!(
        script.request(request(input, false))?.1.decision,
        Decision::Pass
    ));
    assert!(matches!(
        script.request(request(b"marker\xff", false))?.1.decision,
        Decision::Reply { status: 201, .. }
    ));
    assert!(matches!(
        script.request(RequestData::default())?.1.decision,
        Decision::Pass
    ));
    for invalid in [
        br#"{"a/b":{"~key":["regular","vip"]}}garbage"#.as_slice(),
        br#"{"a/b":{"~key":["regular","vip"]},"a/b":null}"#,
    ] {
        assert!(matches!(
            script.request(request(invalid, true))?.1.decision,
            Decision::Pass
        ));
    }
    let expensive = compiler.from_bytes(
        b"function on_request() while true do local match = req.body_contains(\"absent\") end end",
        false,
    )?;
    assert!(
        expensive
            .request(request(&vec![b'x'; crate::body::MAX_INSPECT_BYTES], false))
            .is_err()
    );
    let allocations = compiler.from_bytes(
        br#"function on_request() while true do local field = req.json_string("/tenant") end end"#,
        false,
    )?;
    assert!(
        allocations
            .request(request(br#"{"tenant":"vip"}"#, true))
            .is_err()
    );
    Ok(())
}

#[test]
fn compiled_functions_branches_and_response_hooks() -> Result<()> {
    let compiler = Compiler::for_runtime(1)?;
    let source = br#"
function constant(value)
    return value
end
function choose(value)
    if value == "1" then return route.proxy("canary") end
    return route.pass()
end
function on_request()
    local n = 0
    while n < 3 do n = n + 1 end
    if n == 3 and req.header("absent") == nil then
        req.set_header("x-count", "three")
    end
    return choose(constant(req.header("x-canary")))
end
function on_response()
    resp.set_header("x-result", str.lower("OK"))
end"#;
    let module = compiler.from_bytes(source, false)?;
    let mut request = RequestData::default();
    request.headers.insert("x-canary".into(), "1".into());
    let (mut execution, out) = module.request(request)?;
    assert!(matches!(out.decision, Decision::Proxy(ref name) if name == "canary"));
    assert_eq!(out.edits.get_last("x-count"), Some(Some("three")));
    let resp_out = execution.response(200, BTreeMap::new())?;
    assert_eq!(
        resp_out.edits,
        vec![HeaderOp::Set("x-result".into(), "ok".into())]
    );
    assert!(matches!(
        module.request(RequestData::default())?.1.decision,
        Decision::Pass
    ));
    for (first, second) in [
        ("route.proxy(\"app\")", "route.proxy(\"canary\")"),
        (
            "resp.reply(401, \"denied\")",
            "resp.reply(200, \"allowed\")",
        ),
    ] {
        let source = format!(
            "function on_request() local first = {first} local second = {second} return first end"
        );
        let script = compiler.from_bytes(source.as_bytes(), false)?;
        assert!(script.request(RequestData::default()).is_err());
    }
    Ok(())
}

#[test]
fn compiler_rejects_recursion_and_runtime_bounds_loops() -> Result<()> {
    assert!(compile("function on_request() return on_request() end").is_err());
    assert!(compile("function on_request() local x = 1 x = true end").is_err());
    let compiler = Compiler::for_runtime(1)?;
    let script = compiler.from_bytes(b"function on_request() while true do end end", false)?;
    assert!(script.request(RequestData::default()).is_err());
    Ok(())
}

#[test]
fn budgets_cover_host_allocations_and_imported_wasm_memory() -> Result<()> {
    let compiler = Compiler::for_runtime(1)?;
    let source = format!(
        "function on_request() local value = \"{}\" local n = 0 while n < 200 do req.set_header(\"x-budget\", value) n = n + 1 end return route.pass() end",
        "a".repeat(8192)
    );
    let script = compiler.from_bytes(source.as_bytes(), false)?;
    assert!(script.request(RequestData::default()).is_err());

    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
        MemorySection, MemoryType, Module, TypeSection, ValType,
    };
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I64]);
    module.section(&types);
    let mut functions = FunctionSection::new();
    functions.function(0);
    module.section(&functions);
    let mut memory = MemorySection::new();
    memory.memory(MemoryType {
        minimum: 129,
        maximum: Some(129),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&memory);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("on_request", ExportKind::Func, 0);
    module.section(&exports);
    let mut code = CodeSection::new();
    let mut function = Function::new([]);
    function
        .instruction(&Instruction::I64Const(0))
        .instruction(&Instruction::End);
    code.function(&function);
    module.section(&code);
    assert!(compiler.from_bytes(&module.finish(), true).is_err());
    Ok(())
}

#[test]
fn constant_pool_and_legacy_memory_literals_obey_the_same_host_contract() -> Result<()> {
    use wasm_encoder::{
        CodeSection, ConstExpr, CustomSection, DataSection, EntityType, ExportKind, ExportSection,
        Function, FunctionSection, ImportSection, Instruction as I, MemorySection, MemoryType,
        Module, TypeSection, ValType,
    };
    let compiler = Compiler::for_runtime(1)?;
    for (legacy, offset, length, success) in [
        (false, 0, 3, true),
        (false, 1, 2, true),
        (false, 2, 1, false),
        (false, 0, 4, false),
        (false, -1, 1, false),
        (false, 0, 65537, false),
        (true, 0, 3, true),
        (true, 65535, 3, false),
    ] {
        let mut module = Module::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I64, ValType::I64], [ValType::I64]);
        types.ty().function([], [ValType::I64]);
        module.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "rgnix_v1",
            if legacy { "literal" } else { "constant" },
            EntityType::Function(0),
        );
        imports.import("rgnix_v1", "resp.reply", EntityType::Function(0));
        module.section(&imports);
        let mut functions = FunctionSection::new();
        functions.function(1);
        module.section(&functions);
        if legacy {
            let mut memory = MemorySection::new();
            memory.memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            module.section(&memory);
        }
        let mut exports = ExportSection::new();
        exports.export("on_request", ExportKind::Func, 2);
        if legacy {
            exports.export("memory", ExportKind::Memory, 0);
        }
        module.section(&exports);
        let mut code = CodeSection::new();
        let mut function = Function::new([]);
        function
            .instruction(&I::I64Const(200))
            .instruction(&I::I64Const(offset))
            .instruction(&I::I64Const(length))
            .instruction(&I::Call(0))
            .instruction(&I::Call(1))
            .instruction(&I::End);
        code.function(&function);
        module.section(&code);
        if legacy {
            let mut data = DataSection::new();
            data.active(0, &ConstExpr::i32_const(0), "aé".as_bytes().iter().copied());
            module.section(&data);
        } else {
            module.section(&CustomSection {
                name: "rgnix.constants".into(),
                data: "aé".as_bytes().into(),
            });
        }
        let script = compiler.from_bytes(&module.finish(), true)?;
        for _ in 0..3 {
            let result = script.request(RequestData::default());
            assert_eq!(result.is_ok(), success);
            if let Ok((_, outcome)) = result {
                let expected = if offset == 0 { "aé" } else { "é" };
                assert!(matches!(
                    outcome.decision,
                    Decision::Reply { status: 200, ref body, .. } if body.as_slice() == expected.as_bytes()
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn pooled_instances_reset_guest_state_and_leave_control_plane_capacity() -> Result<()> {
    use wasm_encoder::{
        BlockType, CodeSection, ConstExpr, DataSection, ExportKind, ExportSection, Function,
        FunctionSection, GlobalSection, GlobalType, Instruction as I, MemArg, MemorySection,
        MemoryType, Module, TypeSection, ValType,
    };
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I64]);
    module.section(&types);
    let mut functions = FunctionSection::new();
    functions.function(0);
    functions.function(0);
    module.section(&functions);
    let mut memory = MemorySection::new();
    memory.memory(MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&memory);
    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i32_const(7),
    );
    module.section(&globals);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("on_request", ExportKind::Func, 0);
    exports.export("on_response", ExportKind::Func, 1);
    module.section(&exports);
    let address = MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    };
    let mut code = CodeSection::new();
    for response in [false, true] {
        let mut function = Function::new([]);
        for instruction in [
            I::I32Const(0),
            I::I32Load8U(address),
            I::I32Const(if response { 99 } else { 7 }),
            I::I32Ne,
            I::If(BlockType::Empty),
            I::Unreachable,
            I::End,
            I::GlobalGet(0),
            I::I32Const(if response { 99 } else { 7 }),
            I::I32Ne,
            I::If(BlockType::Empty),
            I::Unreachable,
            I::End,
            I::MemorySize(0),
            I::I32Const(if response { 2 } else { 1 }),
            I::I32Ne,
            I::If(BlockType::Empty),
            I::Unreachable,
            I::End,
        ] {
            function.instruction(&instruction);
        }
        if !response {
            for instruction in [
                I::I32Const(0),
                I::I32Const(99),
                I::I32Store8(address),
                I::I32Const(99),
                I::GlobalSet(0),
                I::I32Const(1),
                I::MemoryGrow(0),
                I::Drop,
            ] {
                function.instruction(&instruction);
            }
        }
        function.instruction(&I::I64Const(0)).instruction(&I::End);
        code.function(&function);
    }
    module.section(&code);
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(0), [7]);
    module.section(&data);

    let compiler = Compiler::for_runtime(1)?;
    let script = compiler.from_bytes(&module.finish(), true)?;
    let mut held = Vec::new();
    // One HTTP execution and two simulations fill their respective budgets.
    for _ in 0..3 {
        held.push(script.request(RequestData::default())?.0);
    }
    let other = compiler.from_bytes(b"function on_request() return route.pass() end", false)?;
    held.push(script.request(RequestData::default())?.0);
    assert!(script.request(RequestData::default()).is_err());
    for mut execution in held {
        execution.response(200, BTreeMap::new())?;
    }
    for _ in 0..20 {
        let (mut execution, _) = script.request(RequestData::default())?;
        execution.response(200, BTreeMap::new())?;
        drop(execution);
        other.request(RequestData::default())?;
    }
    // Trap cleanup must also make the slot safe to reuse by another module.
    let trap = compiler.from_bytes(b"function on_request() while true do end end", false)?;
    for _ in 0..8 {
        assert!(trap.request(RequestData::default()).is_err());
        script.request(RequestData::default())?;
    }
    Ok(())
}

#[test]
fn rgl_json_lookups_on_256kib_body_succeed_in_wasm_and_fast_plan() -> Result<()> {
    // Construct a valid ~250 KiB JSON body with nested 4-segment pointers.
    let pad = "x".repeat(248 * 1024);
    let body =
        format!(r#"{{"pad":"{pad}","a":{{"b":{{"c":{{"d":"ok-str","n":42,"ok":true}}}}}}}}"#);
    assert!(body.len() > 248 * 1024 && body.len() <= crate::body::MAX_INSPECT_BYTES);

    let src = r#"
function on_request()
    local s = req.json_string("/a/b/c/d")
    local n = req.json_int("/a/b/c/n", 0)
    local b = req.json_bool("/a/b/c/ok", false)
    if s == "ok-str" and n == 42 and b then
        req.set_header("x-json-ok", s)
        return route.pass()
    end
    return resp.reply(400, "mismatch")
end
"#;
    let compiler = Compiler::for_runtime(2)?;
    let script = compiler.from_bytes(src.as_bytes(), false)?;
    let req = Arc::new(RequestData {
        method: "POST".into(),
        path: "/api/submit".into(),
        host: "api.example.test".into(),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from(body),
            complete: true,
        }),
        ..Default::default()
    });

    // 1. Wasm v1 execution (previously failed on 2nd lookup with HOST_LIMIT / FUEL exhaustion).
    let (_, wasm_out) = script.request_with_config(req.clone(), None)?;
    assert!(matches!(wasm_out.decision, Decision::Pass));
    assert!(
        wasm_out
            .edits
            .headers
            .iter()
            .any(|op| matches!(op, HeaderOp::Set(k, v) if k == "x-json-ok" && v == "ok-str"))
    );

    // 2. FastRequestPlan execution (also previously failed on 2nd lookup at 1026 KiB > 1 MiB).
    let fast = script
        .fast_request
        .as_ref()
        .expect("script should lower to FastRequestPlan");
    let fast_out = fast.eval_request_data(&req)?;
    assert!(matches!(fast_out.decision, Decision::Pass));
    assert!(
        fast_out
            .edits
            .headers
            .iter()
            .any(|op| matches!(op, HeaderOp::Set(k, v) if k == "x-json-ok" && v == "ok-str"))
    );
    Ok(())
}
