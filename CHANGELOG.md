# Changelog

## 0.4.4+win.076 — Windows test build

- Restore QUIC keep-alive for active Hy2 and TUIC streams while retaining pool eviction. Retry a stale pooled stream once before receiving status or forwarding caller payload.
- Preserve unread Salamander GRO segments. Validate both Vision flow names and require a REALITY public key for those flows.
- Keep unrelated HTTP requests out of the script queue. Run scheduled scripts and rewrite validation outside async workers.
- Embed MSVC version information and ship a file checksum manifest.


## 0.4.1+win.070

- Negotiate HTTP/2 for owned debug origins, transform bounded gzip, deflate and Brotli bodies, stream lines with backpressure, and support five-field UTC cron alongside interval jobs.

## 0.4.0+win.069

- Add certificate-matched debug origins, bounded HTTP text body hooks and periodic header jobs with run counters. Support an authenticated loopback controller alongside native desktop TOML listeners.

## 0.3.9+win.068

- Add opt-in local HTTP/1.1 TLS debugging with owned certificates and verified loopback origins. No global trust changes.
- Windows x64 full builds support bounded QuickJS method/status hooks returning X- headers. Existing header commands remain available.

## 0.3.6+win.064

- Merge routing failure handling, UDP policy invalidation, transactional reloads, URL-safe timeout diagnostics, REALITY and persistent XUDP fixes with Windows runtime TUN handoff.
- Limit TUN TCP to 512 flows with 64 KiB buffers and up to eight larger Windows receive windows. Release completed flows earlier, retain delayed half-close replies and share UDP scratch space per worker.
- Reduce relay and Hysteria2 buffer budgets. Run tests/windows_tun_memory.py on an isolated elevated Windows test host for the upload and working-set benchmark.

## 0.3.5+win.063 (bundled with Kazenlo 0.6.3)

- Finish the controller's 401 response reliably when a request body arrives after its headers.
- Wait for both Windows source addresses to leave the tentative state before adding capture routes and reporting readiness.
- Avoid IPv4 ranges already in use by another interface and only configure adapter DNS when DNS hijacking is requested.

- Add a session-scoped Windows TUN switch. The desktop sets AVENROUTE_RUNTIME_TUN=1 with a loopback controller and nonempty secret. GET /configs advertises windows-tun-switch. PATCH /tun/windows accepts an enabled boolean and shares reload admission. Explicit AVENROUTE_TUN_ENABLE overrides disable the runtime switch.
- Validate live capture against refreshed policy, select current egress interfaces before adding routes and release binding on disable. Listener sockets and policy remain resident.
- Accept bracketed IPv6 server fields from older imports. Reject incompatible Windows Fake-IP range reloads instead of returning success with the old range.

## 0.3.5 (candidate)

- Reject malformed terminal rules and missing rule sets, default unmatched YAML/JSON routes to REJECT and invalidate UDP on policy changes.
- Queue UDP before routing, bound TUN memory, validate dual-stack ingress and isolate fake destinations.
- Negotiate X25519MLKEM768 or X25519 with REALITY. Keep Vision decoders alive across writes, authenticate and multiplex Hy2 UDP with bounded reassembly, reuse SS session keys.
- Bound group probes and avoid failed Smart choices. Monitor the Android owner process.

## 0.3.4

- Wire `ConnectionTracker` into Windows and Linux TUN TCP/UDP forwarding so
  TUN-mode download/upload throughput, cumulative traffic totals, active
  connections (`GET /connections`), and `DELETE /connections` cancellation work
  identically to explicit proxy inbounds.
- Stream per-connection and global upload/download byte counters incrementally
  during active relays (instead of only on connection close) and expose live
  per-connection `upload` and `download` counts in `GET /connections`.

## 0.3.3

- Implement Mihomo `dns.direct-nameserver` (with dedicated direct DNS cache) and
  route `DIRECT` connections and `DIRECT`-targeted `RULE-SET`/`IP-CIDR`/`GEOIP`
  evaluations through `direct-nameserver` so domestic CDN/GeoDNS domains resolve
  to local ISP IPs instead of overseas DNS servers. Accept `dns.respect-rules`
  without warning spam.
- Implement Mihomo `unified-delay` (default `true` for Mihomo YAML) so delay
  probes start the RTT timer after transport and TLS/REALITY handshakes finish,
  aligning reported node latencies with Mihomo / Clash Meta clients.

## 0.3.2

- Reuse the routing DNS snapshot for direct TCP and UDP, including Windows
  TUN. A failed lookup is remembered only for the current routing decision.
- Query a slow resolver's same-transport peer after 150 ms without crossing
  DNS policy or fallback tiers. Parallelize interface-bound Windows lookups.
- Allow direct TCP to start with one usable address family while keeping
  partial answers out of the routing cache. Remember recent slow lookups
  for 30 seconds to avoid repeated waits. Stagger alternate addresses and
  bound simultaneous attempts to avoid waiting on a blackholed first IP.
- Add full-process latency, DNS isolation and late IPv6 rejection tests to
  the Windows build. No client settings or system routes are changed.

## 0.3.1

- Repair the Windows Clippy gate and test release version matching. Use the
  complete Windows archive with Wintun, licenses, examples and documentation.
- Add opt-in compatible reload with a conflict response before policy changes.
  Late provider bootstrap results cannot undo a newer subscription switch.
- Separate automatic rule caches by source and format, reuse fresh valid
  entries and refetch malformed data to avoid stale or repeated downloads.
- Windows binaries remain unsigned. Test administrator TUN and router hardware
  separately. Non-native REALITY browser aliases do not represent distinct
  browser implementations.

## 0.2.3

- Validate text rule providers using the routing compiler before accepting a
  cache update. An unavailable referenced list can no longer silently remove
  a block rule when a second provider is healthy. Check profiles before upgrade.
- Report fallback and cache write failures in GET /configs so operators can
  distinguish an accepted in-memory reload from a durable update.
- Alternate TCP relay direction priority and bound work per turn to avoid
  delaying a response behind a large upload. Retry interrupted operations.
- Reuse drained large buffers between connections while keeping partial writes
  private. Preserve byte totals after connection cancellation and TCP reset.
- Exercise full streams through EOF in the direct benchmarks. Add regression
  tests for cache integrity, interleaved I/O and controller accounting.
- Windows x64 is unsigned. Windows TUN remains experimental. Verify SHA-256
  and read the migration notes below, including inbound authentication.

## 0.2.2 (candidate)

### Breaking changes

- Migration warning for inbound authentication (also applies to 0.2.1
  candidates). Older profiles that silently ignored invalid entries will
  fail to start. A null or blank YAML value, a non-list, a missing colon or
  either blank credential is rejected to prevent accidental anonymous access.
  Use a list of quoted `'username:password'` pairs. Only omit the field or use
  `authentication: []` if anonymous access is intentional. Run `--check` first.

- Full builds now reject startup if an entire provider class has no usable
  entries. Fix the source, filter or cache before restarting. Partial
  availability still works in compatibility mode. Rejected reloads leave
  both active policy and existing cache contents intact.

### Relay

- Full TCP relays start with 8 KiB per direction. Each direction independently
  grows once to 32 KiB after a full read or 256 KiB transferred. A busy tunnel
  can use 64 KiB for both buffers, compared with 48 KiB previously.

## 0.2.1 (candidate)

### Breaking changes

- Apply the existing 8 MiB reload limit to startup and preflight in full builds.
  Move larger inline lists to providers before upgrading.

- Fail full-build preflight and policy reload if all configured proxy sources
  or all rule sources yield no usable entries. Preserve the active policy on
  failure. An empty downloaded rule list no longer replaces a good cache.

- In one profile, keep the first definition and warn on collisions. Inline nodes
  win, followed by providers in lexical order and then groups. Strict mode rejects
  duplicates. Rename conflicting entries to use both. Separate profiles stay isolated.
- Reject empty names, surrounding whitespace and commas. Report group cycles and
  lookup depth exhaustion before traffic reaches them.

### Security fixes

- Reject malformed inbound authentication instead of dropping it and echoing
  submitted credentials. Match SOCKS5 credentials byte for byte. Changing
  authentication or the controller secret requires a restart.

- Prevent custom nodes and groups from overriding the built-in DIRECT, REJECT or
  PASS targets. 0.1.9 allowed a node called DIRECT to divert direct traffic.
- Keep Fake-IP addresses for 300 seconds after last use while advertising a 60-second TTL.
- Report malformed node fields without printing credentials or subscription URLs.

### Diagnostics and distribution

- Require a passing main push build for the tagged commit. Accept explicit
  `-rc.N` prerelease channels without changing the engine version. Draft releases
  record the source revision and checksums.

- Check providers concurrently, default to a 30-second deadline, support
  `--check-timeout SECS` and `--offline`, and detect static listener conflicts.
- Report active TUN settings, restart-only changes and strict-mode downgrades on reload.
- Surface gRPC trailers, HTTP rejection and early VLESS EOF without delaying the first frame.
- Bundle verified Wintun 0.14.1 amd64 and its license. Increase full TCP upload buffering
  from 8 to 16 KiB at a cost of 8 KiB per tunnel.

## 0.2.0 (candidate)

- Send gRPC request DATA before waiting for response headers to interoperate with deferred-response servers.
- Check full configs without listening. Reject duplicate names and missing inbounds. Identify skipped nodes and report dangling references on load and reload.
- Prevent permanent Fake-IP exhaustion with TTL-aware recency tracking and use the full configured range.
- Reject unresolved Windows capture endpoints and surface dynamic DIRECT conflicts through the controller.
- Increase the full TCP relay downstream buffer from 8 to 32 KiB to reduce I/O calls. Budget 24 KiB more per active tunnel.

## 0.1.9 (candidate)

- Add domain and IP MRS v1 providers with validated cache fallback.
- Reject invalid port values and report ignored log-level and tun.stack fields.
- Migrate Linux TUN registration and propagate packet/stream errors.
- OpenWrt supports optional Host/SNI routing, local MRS, pinned IPv4 node resolution, configurable concurrency and opt-in DNS redirection to the router resolver. Check prerequisites before installation.

## 0.1.8

合并连续域名规则并保留首条匹配及真实序号。精简规则记录，缓存 GEOSITE，修复 DNS 别名、逻辑正则和 IDN 告警。Windows 按物理出口绑定 TUN 出站，加入 Clippy 门禁。增加 Linux TCP redir-port 和 OpenWrt MIPS 构建。

## 0.1.7

- Retain declared rule positions and report inactive GEOSITE and nested logic. Use the same evaluator for TCP, UDP and diagnostics.
- Print recovery outcomes even for empty journals. Preserve damaged metadata on explicit quarantine.
- Preserve AvenRoute.exe and gate signed release artifacts.


## 0.1.6

- Validate explicit Windows capture ranges against known DNS, proxy, listener, DIRECT and adapter addresses before changing routes.
- Record route ownership before installation. On restart, verify process exit and interface identity before cleaning stale entries. Handle console shutdown signals.
- Race upstream TCP connections with staggered starts and per-address timeouts so one unavailable address cannot consume the entire delay budget.
- Reuse explicit authenticated polling connections to reduce TIME_WAIT sockets. Retry dynamic DNS port allocation on UDP conflicts without changing fixed-port errors.
- Check protected release ancestry and asset digests in CI.

## 0.1.5 Windows candidate

- Install explicit IPv4 and IPv6 TUN routes in the Windows active store and remove owned routes on shutdown or setup failure.
- Use GET for delay probes and report the specific stage when a probe times out.
- Report the installed route count separately from adapter readiness.
- Support orderly stop requests from the Windows desktop client and reduce the Wintun ring capacity to 4 MiB.

## 0.1.5-rc.1

- Bring the shared Linux/Windows TUN data plane to a Windows-native candidate.
- Windows waits for Wintun setup before advertising readiness and exits if the capture session fails. Adapter operations use its numeric interface index and an active-only address and MTU configuration.
- Apply the effective MTU to both Windows IP families and bound UDP replies to it. Capture routes and core egress remain externally managed.

## 0.1.4

- Carry forward the XHTTP, encrypted DNS, VMess UDP and Mux.Cool, and REALITY profiles from 0.1.3-rc.3.
- Add an optional BoringSSL Chrome profile for ordinary TLS TCP outbounds, and XUDP for Vision over VLESS TCP + REALITY.
- Add IPv6 forwarding, DNS hijack and direct UDP flow reuse to Windows TUN; system routes still require manual configuration.
- Add a local TCP/UDP DNS listener with Fake-IP, optional system DNS fallback, strict routing policy validation, and controller authentication and request limits.
- Restart health-check scheduling on reload and probe nodes concurrently while preserving fallback priority.

## 0.0.4

- Add pure-Rust UDP-over-Proxy support for `socks5`, `shadowsocks` (AEAD SIP004), `trojan`, `vless` (including Reality), `hysteria2` (QUIC datagram), and `tuic` v5 (QUIC datagram), wired into SOCKS5 `UDP ASSOCIATE`.
- Add Windows Wintun TUN mode (`tun:` YAML section, dynamic `wintun.dll` loader with graceful fallback when absent or non-elevated, IPv4 UDP/DNS packet routing).
- Harden Mihomo YAML parser for real-world airport subscriptions: strip UTF-8 BOM, tolerate `null` collections, and accept both numeric and string ports.

## 0.0.3

- Add 100% pure-Rust `vmess` AEAD outbound (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`, TCP / TLS / WS / gRPC).
- Add pure-Rust `h2` Gun gRPC transport (`network: grpc` + `grpc-opts`) for VLESS, Trojan, and VMess.
- Add pure-Rust XTLS Reality TLS 1.3 client (`reality-opts`: `public-key`, `short-id`) for VLESS.
- Add pure-Rust QUIC (`quinn`) outbounds for `hysteria2` (HTTP/3 `/auth` + `0x401` TCP framing) and `tuic` v5 (TLS keying material auth + Connect).
- Add pure-Rust userspace `wireguard` outbound (Noise_IKpsk2 + `smoltcp` IP/TCP stack, no kernel driver required, supports WARP `reserved`).
- Update Mihomo YAML example configuration and expand unit test suite to 14 tests.

## 0.0.2

- Add tolerant Mihomo/Clash YAML configuration import (`.yaml`/`.yml` and `-f` flag) while preserving legacy TOML compatibility.
- Add `mixed-port` auto-detection, plain HTTP proxy forwarding, `allow-lan` / `bind-address`, SOCKS5/HTTP authentication, configurable `max-connections`, and SOCKS5 `UDP ASSOCIATE` relay.
- Add `OutboundManager` with `socks5`, `http`/`https`, `shadowsocks` (AEAD), `trojan` (TLS/WS), and `vless` (TCP/TLS/WS) outbounds.
- Add `proxy-groups` (`select`, `url-test`, `fallback`, `load-balance`), nested group cycle protection, and periodic health checks.
- Upgrade routing engine with O(1) exact-domain maps and reversed-label suffix trie, supporting `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`/`IP-CIDR6` (`no-resolve`), `DST-PORT`, `GEOIP` (`Country.mmdb`), `RULE-SET`, `MATCH`, and `rule`/`global`/`direct` modes.
- Add `proxy-providers` and `rule-providers` (`file` and `http` with cache fallback).
- Add built-in UDP/DoH DNS resolver with caching and Fake-IP reverse lookup pool.
- Add Clash-compatible External Controller REST API (`/version`, `/configs`, `/proxies`, `/proxies/{name}`, `/proxies/{name}/delay`, `/rules`, `/connections`) with Bearer token auth and CORS.

## 0.0.1

- Add SOCKS5 TCP CONNECT and HTTP/1.0 and HTTP/1.1 CONNECT listeners.
- Add ordered exact-domain, domain-suffix, and CIDR rules with direct and reject actions.
- Add loopback listeners, handshake and connection timeouts, and a shared connection limit.