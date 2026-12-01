# AGENTS.md

## What this is

Windows-only C++17 CLI (`gh_proxy.exe`) that maps `github.com` to the mirror
`gh.example.com`: :80 plain HTTP with Host rewrite, :443 Schannel TLS
termination/MITM with a local `CN=github.com` leaf, :22 raw TCP relay to the
real GitHub. Optional routes map `github.githubassets.com`,
`avatars.githubusercontent.com`, and `camo.githubusercontent.com` to separate
asset mirrors. It is a hosts-based reverse proxy, not a forward proxy: no CONNECT
(405), no upstream keep-alive reuse, HTTP/1.1 only.

## Build

- Toolchain: MinGW-w64 `g++` on PATH. No CMake/MSVC/MSBuild, no Makefile (the
  README tree mentions one; it does not exist), no third-party dependencies.
- From the repo root: `build.bat` in cmd, or `cmd //c build.bat` in Git Bash
  (plain `cmd /c` gets path-mangled by MSYS).
- Outputs `gh_proxy.exe` in the repo root plus `build\unit_tests.exe` and
  `build\http_tests.exe`. `build.bat clean` removes the executables and the
  generated `src\build_config.h`.
- Build config: `.env` at the repo root supplies `GH_PROXY_MIRROR` (required) and
  optional `GH_PROXY_TOKEN`, `GH_PROXY_ASSETS_MIRROR` / `_TOKEN`,
  `GH_PROXY_AVATARS_MIRROR` / `_TOKEN`, and `GH_PROXY_CAMO_MIRROR` / `_TOKEN`
  (empty asset mirror disables that route); process environment variables
  override `.env`. `scripts/gen-build-config.ps1` turns them into
  `src\build_config.h` (gitignored), and `common.h` exposes them as
  `kDefaultMirror`, `kDefaultMirrorToken`, and the per-asset constants. Copy
  `.env.example` to `.env` before building; a missing main mirror aborts the
  build. `src\build_config.h` is regenerated on every build.
- `build.bat` compiles the explicit `SRCS` list and links the `LIBSRCS` list into
  both test binaries. When adding/removing a `src/*.cpp`, update both lists.
  New Win32 imports go in `LDFLAGS` (already includes ws2_32, secur32, crypt32,
  dnsapi, iphlpapi, advapi32, shell32, ole32; static link).
- `tests/tls_smoke.cpp` is not built by `build.bat`; build it manually with the
  command in its header when changing Schannel/TLS code.
- No CI, formatter, linter, or warnings-as-errors setup. `build.bat` with
  `-Wall -Wextra` is the build check.

## Tests

Run from the repo root. There is no test runner, aggregator, or per-case filter;
the C++ tests are plain binaries using local check macros (no gtest).

- `./build/unit_tests.exe` - foundation tests (log/win_util/hosts/dns/net); only
  touches `build/tmp`.
- `./build/http_tests.exe` - HTTP head parsing (including Host extraction),
  rewriting, relay (62 checks).
- `node tests/run_e2e.js` - needs the built root `gh_proxy.exe`, Node, and Git
  for Windows `bash` + `openssl`. No admin. Creates a test `CN=github.com` cert
  in `CurrentUser\My`, runs a mock upstream on 28080/28443/28022 and the proxy on
  18080/18443/18022, then cleans up. It also asserts the three optional asset
  routes (Host/SNI rewriting) using `localhost` as their mirror.
- `node tests/run_real_e2e.js` - needs network access to the real mirror. Uses
  `scripts/make-certs.ps1 -Scope User -SkipTrust`, high ports 18081/18444/18023,
  and does not touch hosts or the Root store.
- `powershell -ExecutionPolicy Bypass -File tests/e2e_admin.ps1` (or
  `tests/launch_admin_e2e.ps1` to trigger UAC) - full admin E2E. It edits the
  real hosts file and LocalMachine stores. It first kills all `gh_proxy`
  processes and uninstalls any existing hosts/cert install, and leaves the tool
  uninstalled. Run it only when that is acceptable.
- Fixed ports and a single-instance mutex mean tests fail if another
  `gh_proxy.exe` or stale test process is running. Stop those first.
- `tests/http_tests.cpp` is designed to build against `src/http.cpp` alone. Keep
  `http.cpp` self-contained (depends only on `common.h`).

## Running without system side effects

- Default `gh_proxy.exe run` requires admin: it edits
  `%SystemRoot%\System32\drivers\etc\hosts` and reads LocalMachine certs. When
  not already elevated it auto-launches a new elevated window and exits; add
  `--log-file <path>` if you need that process's output.
- For agent/non-interactive work use `--no-elevate` (permission errors become
  explicit exit 3 instead of a UAC prompt) and test-local flags:
  `--no-hosts --cert-store user --state-dir tests/tmp/state --http-port 18080
  --https-port 18443 --ssh-port 18022`, plus `--yes` to skip prompts. Use
  `--hosts-file <path>` for a scratch hosts file. Do not run default `run` just
  to inspect behavior.
- `--cert-store user` never installs certificates implicitly. Create the leaf
  first:
  `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/make-certs.ps1 -Mode Install -Scope User -SkipTrust -StateDir <dir>`.
  `install-cert` rejects user scope.
- Cert install/uninstall shells out to `scripts\make-certs.ps1`, found at
  `<exeDir>\scripts\` or `.\scripts\`; keep the script next to the exe or run from
  the repo root. The exe hardcodes Windows PowerShell 5.1
  (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`), not `pwsh`.
- Hosts and stale-run recovery are owned by `hosts.cpp`/`app.cpp`
  (`run_state.txt` in the state dir). Use `install-hosts`, `uninstall-hosts`,
  `status`; do not hand-edit the managed block. Default state is
  `%ProgramData%\gh_proxy`.
- `status` and `check` need no admin. For manual HTTPS checks through the MITM,
  `curl` needs `--ssl-no-revoke` (the local CA has no CRL/OCSP); Git may need
  `-c http.schannelCheckRevoke=false`.

## Code map and coupling

- Flow: `main.cpp` (console/CLI init) -> `cli.cpp` (parse/defaults) ->
  `app.cpp` (subcommands, elevation, hosts/cert lifecycle) -> `proxy.cpp`
  (three listeners, session threads) -> `http.cpp`, `tls.cpp`, `net.cpp`,
  `dns.cpp`. `cert_store.cpp` bridges to `make-certs.ps1`; `win_util.cpp` holds
  Win32 helpers.
- `common.h` defines `Config`, exit codes, and the `gh::Stream` interface used by
  plain TCP, Schannel, and test fake streams.
- Runtime TLS is Schannel only; OpenSSL is test tooling, not a product
  dependency.
- Fixtures are asserted by tests and scripts: hosts block markers
  (`src/hosts.cpp:11`), the optional asset mapping lines in that block, leaf
  subject `CN=github.com` with SANs for the three asset domains, CA subject
  `CN=gh_proxy Local Root CA (github.com)`, and `cert_state.txt` keys (including
  `LEAF_DNS_NAMES`) parsed by `cert_store.cpp`. Update tests/README together if
  these change.
- Requests to an exact compiled-in default mirror inject `gh-token` with that
  route's token (`common.h`, `proxy.cpp`), replacing any client-supplied
  `gh-token`; a custom `--mirror-host` / asset mirror override or an empty
  compiled token gets no token. `http_tests.cpp` asserts header
  replacement/append behavior.
- Asset routes are selected from the client request `Host` (case-insensitive,
  port-stripped) in `proxy.cpp`. The upstream connection, TLS SNI and rewritten
  Host all use the asset mirror. Unknown hosts fall back to the main mirror; a
  known asset host with no configured mirror returns 502. `--transparent` does
  not add asset hosts and cannot route them over HTTPS.
- Style: 2-space C++17, helpers in anonymous namespaces, errors propagated as
  `bool/int` plus `std::string* err`. User-facing CLI/log text is mostly Chinese;
  code comments and C++ test output are English.

`README.md` is the Chinese user manual. Prefer `build.bat`, scripts, and source
over README prose where they disagree.
