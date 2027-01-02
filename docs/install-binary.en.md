# Install on Linux { #linux-amd64-and-arm64-binaries }

rgnix v2.4.0 provides separate Linux packages for amd64 and arm64. Each package is built natively with locked dependencies, Rust 1.100.1 and Debian 13 (Trixie).

## Runtime requirements { #runtime-requirements }

- Choose `amd64` (x86-64) or `arm64` (AArch64) to match your machine. The packages target glibc Linux with Debian 13's glibc 2.41 baseline. macOS and Alpine/musl need separate builds.
- Install a package that provides `libgcc_s.so.1`, such as `libgcc-s1` on Debian. Keep `ca-certificates` up to date if you use the system trust store to verify HTTPS upstreams.
- **No OpenSSL runtime dependency:** rgnix uses a single pure `rustls + aws-lc-rs` TLS and cryptography stack statically linked into the binary, with zero `libssl.so` or `libcrypto.so` dynamic linkage. Check the archive's `ELF-INFO.txt` for the exact dynamic library list and glibc symbol versions.
- Release binaries strip `.symtab`/`.strtab` symbols (`strip = "symbols"`). Download the companion `rgnix-<version>-linux-<arch>.debug.tar.gz` archive (or build locally with `cargo build --profile profiling`) when symbolizing `perf` / `bpftrace` / crash stacks.

## Verify and run { #verify-and-run }

Download your archive and `SHA256SUMS` from the same [v2.4.0 release](https://github.com/SamuelSupe/rgnix/releases/tag/v2.4.0). In the download directory, verify the selected archive and start the example server. Set `arch=arm64` on AArch64.

```sh
arch=amd64
archive="rgnix-2.4.0-linux-$arch.tar.gz"
awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --strict -c -
tar -xzf "$archive"
cd "rgnix-2.4.0-linux-$arch"

./rgnix --version
./rgnix check -c examples/nginx.conf
./rgnix serve -c examples/nginx.conf
```

Run `curl --fail http://localhost:8080/health` in another terminal. The response should be `ok`. The static home page is ready to use. Before testing `/api/`, start the upstream services on ports 9001–9003 configured in the example.

To put the binary on your system path, run `sudo install -m 0755 rgnix /usr/local/bin/rgnix`. Relative paths resolve from the main configuration directory. Keep the configuration, scripts and static files together.

The archive includes the license, examples and the contents of `docs/`. See [Release engineering](releases.md) for chart, image and provenance verification. See [Deployment](deployment.md) for service, container and Kubernetes setup.
