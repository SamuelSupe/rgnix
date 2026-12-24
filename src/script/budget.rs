use super::PluginAbi;
use anyhow::{Result, ensure};
use wasmparser::{ExternalKind, Operator, Parser, Payload, RefType};

pub const V1_MAX_TYPES: u32 = 1024;
pub const V1_MAX_FUNCTIONS: u32 = 1024;
pub const V1_MAX_GLOBALS: u32 = 1024;
pub const V1_MAX_INSTRUCTIONS: usize = 50_000;

pub const V2_MAX_TYPES: u32 = 2048;
pub const V2_MAX_FUNCTIONS: u32 = 4096;
pub const V2_MAX_GLOBALS: u32 = 2048;
pub const V2_MAX_TABLE_ELEMENTS: u64 = 2048;
pub const V2_MAX_INSTRUCTIONS: usize = 200_000;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ModuleInspection {
    pub abi: &'static str,
    pub types: u32,
    pub functions: u32,
    pub globals: u32,
    pub tables: u32,
    pub table_elements: u64,
    pub memories: u32,
    pub initial_memory_pages: u64,
    pub instructions: usize,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    #[serde(skip)]
    pub unexported_mutable_globals: Vec<u32>,
    #[serde(skip)]
    pub exported_mutable_globals: Vec<String>,
    #[serde(skip)]
    pub has_table_mutation: bool,
    pub budget_types: u32,
    pub budget_functions: u32,
    pub budget_instructions: usize,
    pub budget_table_elements: u64,
}

pub fn validate(bytes: &[u8], abi: PluginAbi) -> Result<ModuleInspection> {
    let mut types_count = 0u32;
    let mut functions_count = 0u32;
    let mut globals_count = 0u32;
    let mut tables_count = 0u32;
    let mut table_elements = 0u64;
    let mut memories_count = 0u32;
    let mut initial_memory_pages = 0u64;
    let mut instructions = 0usize;
    let mut total_locals = 0u64;
    let mut imports_list = Vec::new();
    let mut exports_list = Vec::new();
    let mut imported_globals_count = 0u32;
    let mut mutable_globals = Vec::new();
    let mut exported_global_indices: std::collections::HashMap<u32, String> =
        std::collections::HashMap::new();
    let mut has_table_mutation = false;

    let (max_types, max_functions, max_globals, max_instructions, max_tables, max_table_elems) =
        match abi {
            PluginAbi::V1 => (
                V1_MAX_TYPES,
                V1_MAX_FUNCTIONS,
                V1_MAX_GLOBALS,
                V1_MAX_INSTRUCTIONS,
                0u32,
                0u64,
            ),
            PluginAbi::V2 => (
                V2_MAX_TYPES,
                V2_MAX_FUNCTIONS,
                V2_MAX_GLOBALS,
                V2_MAX_INSTRUCTIONS,
                1u32,
                V2_MAX_TABLE_ELEMENTS,
            ),
        };

    for payload in Parser::new(0).parse_all(bytes) {
        match payload? {
            Payload::TypeSection(types) => {
                types_count = types.count();
                ensure!(types_count <= max_types, "Wasm exceeds {max_types} types");
                for function in types.into_iter_err_on_gc_types() {
                    let function = function?;
                    ensure!(
                        function.params().len() <= 64 && function.results().len() <= 1,
                        "Wasm function signature exceeds compilation budget"
                    );
                }
            }
            Payload::ImportSection(imports) => {
                ensure!(imports.count() <= 64, "Wasm exceeds 64 imports");
                for import in imports {
                    let import = import?;
                    if matches!(import.ty, wasmparser::TypeRef::Global(_)) {
                        imported_globals_count += 1;
                    }
                    ensure!(
                        matches!(import.ty, wasmparser::TypeRef::Func(_)),
                        "only function imports are supported (disallowed {:?}::{} {})",
                        import.ty,
                        import.module,
                        import.name
                    );
                    imports_list.push(format!("{}::{}", import.module, import.name));
                }
            }
            Payload::FunctionSection(functions) => {
                functions_count = functions.count();
                ensure!(
                    functions_count <= max_functions,
                    "Wasm exceeds {max_functions} functions"
                );
            }
            Payload::GlobalSection(globals) => {
                globals_count = globals.count();
                ensure!(
                    globals_count <= max_globals,
                    "Wasm exceeds {max_globals} globals"
                );
                for (local_idx, global) in globals.into_iter().enumerate() {
                    let global = global?;
                    if global.ty.mutable {
                        mutable_globals.push(imported_globals_count + local_idx as u32);
                    }
                }
            }
            Payload::TableSection(tables) => {
                tables_count = tables.count();
                if abi == PluginAbi::V1 {
                    ensure!(tables_count == 0, "Wasm tables are unsupported in rgnix_v1");
                } else {
                    ensure!(
                        tables_count <= max_tables,
                        "rgnix_v2 supports at most {max_tables} function table"
                    );
                    for table in tables {
                        let table = table?;
                        ensure!(
                            table.ty.element_type == RefType::FUNCREF
                                && !table.ty.table64
                                && !table.ty.shared,
                            "rgnix_v2 table must be unshared 32-bit funcref"
                        );
                        ensure!(
                            table.ty.initial <= max_table_elems
                                && table.ty.maximum.is_none_or(|m| m <= max_table_elems),
                            "rgnix_v2 table exceeds {max_table_elems} elements"
                        );
                        table_elements =
                            table_elements.max(table.ty.maximum.unwrap_or(table.ty.initial));
                    }
                }
            }
            Payload::MemorySection(memories) => {
                memories_count = memories.count();
                ensure!(memories_count <= 1, "Wasm exceeds one memory");
                for memory in memories {
                    let memory = memory?;
                    initial_memory_pages = memory.initial;
                    ensure!(
                        !memory.memory64 && !memory.shared && memory.initial <= 128,
                        "Wasm requires unshared 32-bit memory at most 8 MiB"
                    );
                }
            }
            Payload::StartSection { .. } => {
                // Start functions execute side effects only on fresh instantiation.
                has_table_mutation = true;
            }
            Payload::ExportSection(exports) => {
                for export in exports {
                    let export = export?;
                    if matches!(export.kind, ExternalKind::Func) {
                        exports_list.push(export.name.to_owned());
                    } else if matches!(export.kind, ExternalKind::Global) {
                        exported_global_indices.insert(export.index, export.name.to_owned());
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                ensure!(
                    body.range().len() <= 64 * 1024,
                    "Wasm function body exceeds 64 KiB"
                );
                let mut locals = 0u64;
                for local in body.get_locals_reader()? {
                    locals += u64::from(local?.0);
                    ensure!(locals <= 4096, "Wasm function exceeds 4096 locals");
                }
                total_locals += locals;
                ensure!(total_locals <= 32768, "Wasm module exceeds 32768 locals");
                let mut depth = 0usize;
                let mut bulk_mem_ops = 0usize;
                let mut reader = body.get_operators_reader()?;
                while !reader.eof() {
                    instructions += 1;
                    ensure!(
                        instructions <= max_instructions,
                        "Wasm exceeds compilation instruction budget ({max_instructions})"
                    );
                    match reader.read()? {
                        Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                            depth += 1;
                            ensure!(depth <= 128, "Wasm control nesting exceeds 128");
                        }
                        Operator::End => depth = depth.saturating_sub(1),
                        Operator::MemoryFill { .. }
                        | Operator::MemoryCopy { .. }
                        | Operator::MemoryInit { .. } => {
                            bulk_mem_ops += 1;
                            ensure!(
                                bulk_mem_ops <= 32,
                                "Wasm function exceeds bulk-memory instruction budget (32)"
                            );
                        }
                        Operator::TableSet { .. }
                        | Operator::TableGrow { .. }
                        | Operator::TableFill { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::ElemDrop { .. }
                        | Operator::DataDrop { .. } => {
                            has_table_mutation = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let mut unexported_mutable_globals = Vec::new();
    let mut exported_mutable_globals = Vec::new();
    for idx in mutable_globals {
        if let Some(name) = exported_global_indices.get(&idx) {
            exported_mutable_globals.push(name.clone());
        } else {
            unexported_mutable_globals.push(idx);
        }
    }
    Ok(ModuleInspection {
        abi: match abi {
            PluginAbi::V1 => "rgnix_v1",
            PluginAbi::V2 => "rgnix_v2",
        },
        types: types_count,
        functions: functions_count,
        globals: globals_count,
        tables: tables_count,
        table_elements,
        memories: memories_count,
        initial_memory_pages,
        instructions,
        imports: imports_list,
        exports: exports_list,
        unexported_mutable_globals,
        exported_mutable_globals,
        has_table_mutation,
        budget_types: max_types,
        budget_functions: max_functions,
        budget_instructions: max_instructions,
        budget_table_elements: max_table_elems,
    })
}
