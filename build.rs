use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(rgnix_xdp_builtin_embedded)");
    println!("cargo:rerun-if-changed=src/xdp/packet.c");
    println!("cargo:rerun-if-changed=src/xdp/policy.c");
    println!("cargo:rerun-if-changed=src/xdp/entry.c");
    println!("cargo:rerun-if-changed=src/xdp/builtin_policy.c");
    println!("cargo:rerun-if-env-changed=RGNIX_XDP_CLANG");
    println!("cargo:rerun-if-env-changed=RGNIX_XDP_BPF_CPU");
    println!("cargo:rerun-if-env-changed=RGNIX_XDP_REQUIRE_BUILTIN");
    println!("cargo:rerun-if-env-changed=RGNIX_XDP_SKIP_BUILTIN");

    let xdp_enabled = env::var_os("CARGO_FEATURE_XDP").is_some();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    if !xdp_enabled || target_os != "linux" || target_endian != "little" {
        return;
    }
    if env::var("RGNIX_XDP_SKIP_BUILTIN").ok().as_deref() == Some("1") {
        return;
    }

    let require_builtin = env::var("RGNIX_XDP_REQUIRE_BUILTIN").ok().as_deref() == Some("1");
    let clang = env::var("RGNIX_XDP_CLANG")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "clang".to_owned());

    let probe = Command::new(&clang).arg("--version").output();
    if probe.as_ref().is_err_and(|_| true) || !probe.as_ref().unwrap().status.success() {
        if require_builtin {
            panic!(
                "RGNIX_XDP_REQUIRE_BUILTIN=1 but `{clang}` was not found; install clang to embed precompiled CO-RE XDP objects"
            );
        }
        println!(
            "cargo:warning=clang (`{clang}`) not found; building without embedded CO-RE XDP builtin objects"
        );
        return;
    }

    let bpf_cpu = env::var("RGNIX_XDP_BPF_CPU")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| matches!(s.as_str(), "v1" | "v2" | "v3" | "v4"))
        .unwrap_or_else(|| "v3".to_owned());

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());

    let packet_c =
        fs::read_to_string(manifest_dir.join("src/xdp/packet.c")).expect("read src/xdp/packet.c");
    let policy_c =
        fs::read_to_string(manifest_dir.join("src/xdp/policy.c")).expect("read src/xdp/policy.c");
    let builtin_c = fs::read_to_string(manifest_dir.join("src/xdp/builtin_policy.c"))
        .expect("read src/xdp/builtin_policy.c");
    let entry_c =
        fs::read_to_string(manifest_dir.join("src/xdp/entry.c")).expect("read src/xdp/entry.c");

    // Deterministic source hash across the 4 freestanding C units.
    let combined_tag = format!("builtin:{pkg_version}:{bpf_cpu}");
    let mut hash_hex = String::with_capacity(64);
    {
        // Simple FNV/SHA-free reproducible 64-hex build tag using two 128-bit SipHash-like folds
        // is unnecessary because we can implement a compact 35-line SHA-256 directly with zero build-deps.
        let mut hasher = Sha256::new();
        hasher.update(combined_tag.as_bytes());
        hasher.update(packet_c.as_bytes());
        hasher.update(policy_c.as_bytes());
        hasher.update(builtin_c.as_bytes());
        hasher.update(entry_c.as_bytes());
        for b in hasher.finalize() {
            hash_hex.push_str(&format!("{b:02x}"));
        }
    }

    for keyed in [false, true] {
        for per_cpu in [false, true] {
            for syncookie in [false, true] {
                let name = format!(
                    "xdp_builtin_k{}_p{}_s{}",
                    u8::from(keyed),
                    u8::from(per_cpu),
                    u8::from(syncookie)
                );
                let c_path = out_dir.join(format!("{name}.c"));
                let o_path = out_dir.join(format!("{name}.o"));

                let meta_json = format!(
                    "{{\"abi\":3,\"compiler\":\"{pkg_version}-builtin\",\"source_sha256\":\"{hash_hex}\",\"rules\":[],\"sets\":[],\"keyed_rates\":{keyed},\"rate_ids\":[],\"syncookie_compiled\":{syncookie},\"per_cpu_rates_compiled\":{per_cpu},\"hook\":\"xdp\",\"dispatcher_config\":null,\"builtin\":true}}"
                );
                let meta_bytes = meta_json
                    .as_bytes()
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",");

                let mut source = format!(
                    "#define KEYED_RATES {}\n#define PER_CPU_RATES {}\n",
                    u8::from(keyed),
                    u8::from(per_cpu)
                );
                if syncookie {
                    source.push_str("#define SYNCOOKIE_ENABLED 1\n");
                }
                source.push_str(&packet_c);
                source.push('\n');
                source.push_str(&policy_c);
                source.push('\n');
                source.push_str(&builtin_c);
                source.push('\n');
                source.push_str(&entry_c);
                source.push_str(&format!(
                    "\nconst u8 SEC(\"rgnix_meta\") metadata[] = {{{meta_bytes}}};\n"
                ));

                fs::write(&c_path, source).expect("write generated builtin XDP C source");

                let status = compile_bpf(&clang, &bpf_cpu, &out_dir, &c_path, &o_path);
                if let Err(err) = status {
                    if require_builtin {
                        panic!("failed to compile embedded XDP CO-RE object `{name}`: {err}");
                    }
                    println!(
                        "cargo:warning=failed to compile embedded XDP CO-RE object `{name}` ({err}); building without embedded builtin objects"
                    );
                    return;
                }
            }
        }
    }

    println!("cargo:rustc-cfg=rgnix_xdp_builtin_embedded");
}

fn compile_bpf(
    clang: &str,
    bpf_cpu: &str,
    out_dir: &Path,
    c_path: &Path,
    o_path: &Path,
) -> Result<(), String> {
    let prefix_map = format!("-ffile-prefix-map={}=.", out_dir.display());
    let output = Command::new(clang)
        .args([
            "-target",
            "bpfel",
            &format!("-mcpu={bpf_cpu}"),
            "-O2",
            "-g",
            "-fno-asynchronous-unwind-tables",
            "-fno-ident",
            &prefix_map,
            "-c",
        ])
        .arg(c_path)
        .arg("-o")
        .arg(o_path)
        .output()
        .map_err(|e| format!("spawn `{clang}`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`{clang}` exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

// Minimal dependency-free SHA-256 for build.rs deterministic source_sha256 metadata.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        let pad = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let zeros = [0u8; 64];
        let mut rem = pad;
        while rem > 0 {
            let take = rem.min(64);
            self.update(&zeros[..take]);
            rem -= take;
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
