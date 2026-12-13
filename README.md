<div align="center">
<img src="assets/icon.svg" width="96" alt="AvenRoute icon">

# AvenRoute

**纯 Rust 代理内核 · Mihomo YAML 导入 · 多协议出站 · Fake-IP DNS**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE) ![Rust](https://img.shields.io/badge/Rust-DEA584) [![Release](https://img.shields.io/github/v/release/kurumitokisaki12666/AvenRoute)](https://github.com/kurumitokisaki12666/AvenRoute/releases)
</div>

AvenRoute is a Rust-native proxy core. It imports **Mihomo (Clash Meta) YAML** profiles directly, speaks the mainstream proxy protocols with pure-Rust implementations, routes by domain, IP, GeoIP and rule sets, and exposes a Clash-compatible External Controller API for GUI clients such as [Kazenlo](https://github.com/kurumitokisaki12666/Kazenlo).

It also runs on small hardware: the OpenWrt build targets `mipsel_24kc` routers with a reduced feature set (see [OPENWRT.md](OPENWRT.md), 中文安装、配置和回滚说明).

## Highlights

- **Mihomo YAML first** — mixed port, proxy groups, providers, rules and DNS sections are read natively; unsupported proxy types are kept as placeholders with warnings instead of aborting startup, and real-world subscription quirks (BOM, `null` collections, string ports) are tolerated.
- **Pure-Rust protocols** — Shadowsocks (AEAD and 2022), VMess AEAD, Trojan, VLESS with XTLS Reality and Vision, AnyTLS, Hysteria2 and TUIC v5 over QUIC, and a userspace WireGuard stack. No external core process is involved.
- **Routing that explains itself** — domain, suffix, keyword, regex, IP-CIDR, GeoIP, GeoSite, MRS v1 rule sets and nested logic rules, with a diagnostics endpoint that reports which rule matched and why others did not.
- **Built-in DNS** — UDP, DoH, DoT and DoQ upstreams, nameserver policies, Fake-IP mapping, and an optional local UDP/TCP DNS listener.
- **TUN on Windows and Linux** — Wintun forwarding for IPv4/IPv6 TCP and UDP on Windows; an IPv4 data plane on Linux driven by an external privileged helper.
- **Clash External Controller API** — compatible with MetaCubeXD / Yacd style dashboards, with authentication and request limits.

## Download

Prebuilt packages are on the [Releases page](https://github.com/kurumitokisaki12666/AvenRoute/releases). Always verify the download against the attached `SHA256SUMS.txt` before running it.

| Package | What it is |
| --- | --- |
| `AvenRoute-<version>-windows-x86_64.zip` | Windows x64 core (`AvenRoute.exe`), Wintun, licenses and example configurations (unsigned in 0.3.2) |
| `AvenRoute-<version>-windows-x86_64-unsigned-test.zip` | Windows x64 **unsigned test build** — see the warning below |
| `AvenRoute-<version>-openwrt-mipsel_24kc.tar.gz` | OpenWrt router build (file-tree archive, not firmware) plus `OPENWRT.md` |
| `AvenRoute-<version>-source.zip` | Source snapshot for building and review |

> **Unsigned Windows executable.** Version 0.3.2 has no Authenticode signature. Windows may report an unknown publisher. Use the official GitHub release, compare SHA-256 before use and keep security checks enabled. The checksum verifies the downloaded bytes against the published file. It does not authenticate a publisher. Leave pinned client binaries in place.

If you want a graphical client instead of the bare core, use [Kazenlo](https://github.com/kurumitokisaki12666/Kazenlo), the Windows desktop controller built around AvenRoute.

## Validate before startup (full build)

```sh
AvenRoute --check config.yaml
AvenRoute --check config.yaml --check-timeout 5
AvenRoute --check config.yaml --offline
```

The full build compiles policy and checks for overlapping listeners without binding
ports, opening Wintun or changing system routes. Configuration files must be
regular UTF-8 files no larger than 8 MiB, including at startup and reload.
Keep large lists in providers. Exit 0 can include warnings. This
does not confirm OS port availability or upstream reachability. Provide an inbound,
an enabled DNS listener or TUN. Empty files no longer open port 7890 by default.

Checks may fetch up to four providers concurrently and resolve TUN hosts. The
overall timeout defaults to 30 seconds. Use positive whole seconds to override it.
A download has 15 seconds before cache fallback. Checks never update caches.
For each declared provider class (proxies and rules), preflight, startup and
reload require at least one nonempty set before name deduplication. Since
0.2.2 a complete outage of either class also blocks ordinary startup. Partial
failures warn in compatibility mode. Use `strict-routing: true` to reject them.
In 0.2.3 a declared rule provider used by a RULE-SET needs at least one
compilable entry even if another provider works. Compatibility mode can use
a valid previous HTTP cache if the replacement has no effective rules.
Strict mode rejects invalid downloaded text rules. Inspect GET /configs
warnings for fallback and cache write errors. A 204 confirms the live policy
change. Stale disk caches can affect offline restarts.

Failed reloads preserve the live policy and existing caches. Downloads are
staged during validation. After policy acceptance each cache is replaced
individually, with a warning on disk errors. This does not provide crash
atomicity across multiple files. With `--offline`,
only local files and existing HTTP provider caches at `path` are read. Missing
provider files and TUN endpoints requiring DNS fail the check. Neither check flag
changes normal startup. OpenWrt has its own local-only validation command.

## Breaking changes and migration from 0.1.9

Names are scoped to one loaded configuration. Independent subscriptions can reuse
names. Inside one configuration the first definition wins, with inline nodes
first, then providers sorted by name, then groups. Duplicates produce a warning.
If two nodes must both remain selectable, rename one and update its references.
With `strict-routing: true` duplicates, dangling references and invalid group paths
are errors. Strict mode also rejects unmatched traffic. Use an explicit `MATCH`
rule for the desired fallback.

**Security fix.** A node named `DIRECT` could silently replace the built-in
direct route in 0.1.9. All modes reject `DIRECT`, `REJECT` and `PASS` as custom
names regardless of case. Empty names, outer whitespace and commas are invalid.

### Breaking change: inbound authentication

Older configurations that relied on silently ignored entries will fail to start.
This fail-closed behavior prevents accidental anonymous access. Both
`authentication: null` and a bare `authentication:` are invalid, as are
non-list values, missing colons and blank usernames or passwords. One invalid
entry rejects the whole list even in compatibility mode.

Before upgrading, replace invalid entries with a list of quoted
`'username:password'` strings for SOCKS5 and HTTP. Only if anonymous access is
intentional, omit the field or set `authentication: []`. Validate with
`AvenRoute --check config.yaml` before stopping a running core.
Restart the process to change this list or the controller secret.
A policy reload with different credentials returns HTTP 400 and retains the
old configuration.

On reload, a 204 acknowledges the policy swap. Check `GET /configs` for warnings
and the running TUN state. Restart for listener, adapter and capture route changes.
Changing the Fake-IP range or mode requires a restart and rejects the reload.
The DNS TTL remains 60 seconds. A full pool only recycles the least recently used
address after 300 seconds of inactivity. New names get SERVFAIL while all leases
are active. Client caches lasting beyond that grace period can still be stale.
For higher capacity configure `fake-ip-range: 198.18.0.0/15`.

## Quick start

With a Mihomo YAML profile (recommended):

```powershell
.\AvenRoute.exe -f .\config.yaml
curl.exe --proxy socks5h://127.0.0.1:7890 https://example.com/
curl.exe --proxy http://127.0.0.1:7890 https://example.com/
```

From source:

```powershell
cargo run -- -f avenroute.example.yaml
```

Legacy TOML configuration (v0.0.1 compatible) still works:

```powershell
cargo run -- avenroute.example.toml
```

With no arguments, AvenRoute starts with the built-in example TOML configuration. Ordinary proxy mode needs no administrator privileges; only TUN mode does (see below).

## Features

### Inbound

- **Mixed port (`mixed-port`)** — auto-detects SOCKS5 (`0x05`) and HTTP on a single port.
- **SOCKS5 (`socks-port`)** — TCP `CONNECT`, `UDP ASSOCIATE`, optional username/password authentication.
- **HTTP (`port`)** — `CONNECT` tunneling, plain HTTP forwarding, optional Basic `Proxy-Authorization`.
- **`allow-lan` & `bind-address`** — bind to loopback or LAN interfaces (`0.0.0.0` / `*` / custom IP).
- **Linux `redir-port`** — transparent TCP redirection that recovers the original destination via `SO_ORIGINAL_DST` (used by the OpenWrt build).

### Outbound protocols

Built-ins: `DIRECT`, `REJECT`, `PASS` (with local listener loopback protection).

| Protocol | Notes |
| --- | --- |
| `socks5`, `http` / `https` | Plain upstream proxies, also usable for dialer-proxy chaining |
| `ss` / `shadowsocks` | AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and Shadowsocks 2022 |
| `vmess` | AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`); TCP, TLS, WS, gRPC, HTTPUpgrade, XHTTP; standard UDP with `udp: true`; Mux.Cool with `mux: true` |
| `trojan` | TLS with optional WS, gRPC, HTTPUpgrade, XHTTP |
| `anytls` | TCP, UDP-over-TCP v2 and TLS session reuse (`server`, `port`, `password`, optional `sni`) |
| `vless` | TCP, TLS, **XTLS Reality** (with Vision and Vision UDP via XUDP), optional WS, gRPC, HTTPUpgrade, XHTTP |
| `hysteria2` / `hy2` | Pure-Rust QUIC via `quinn`, HTTP/3 `/auth`, port hopping ranges |
| `tuic` | TUIC v5 over pure-Rust QUIC, TLS keying material auth |
| `wireguard` / `wg` | Pure-Rust Noise_IKpsk2 plus `smoltcp` userspace IP/TCP stack, no kernel driver required |

Transport details worth knowing:

- **HTTPUpgrade** — `network: httpupgrade` with `httpupgrade-opts` (`host`, `path`, extra `headers`); Mihomo profiles may also use `network: ws` with `ws-opts.v2ray-http-upgrade: true`.
- **XHTTP** — HTTP/2 over TLS or cleartext; `network: xhttp` with `xhttp-opts` (`host`, `path`, `mode`: `packet-up`, `stream-up`, `stream-one`; `auto` selects `packet-up`). HTTP/1.1, HTTP/3, separate download settings and custom upstream padding layouts are not implemented.
- **VMess UDP** keeps its own sessions and supports standard datagrams up to 8174 bytes; XUDP and packet address encoding are not implemented for VMess.
- **REALITY fingerprint** — `client-fingerprint: chrome` or `chrome102` selects a Chrome 102 ClientHello profile; `native` keeps the default REALITY ClientHello.
- **Ordinary TLS Chrome profile** — for HTTPS, Trojan, AnyTLS, VLESS and VMess outbounds, build with `cargo build --release --locked --features chrome-tls` and set `client-fingerprint: chrome`. The optional BoringSSL backend needs a C/C++ toolchain, CMake and libclang; without the feature the default rustls backend is used and the setting only produces a warning. QUIC, UDP relay and REALITY do not use this profile.
- **Vision UDP** works for VLESS over TCP + REALITY via XUDP; each request opens a connection and returns one reply, sessions are not pooled.

### Proxy groups and providers

- **Groups (`proxy-groups`)** — `select`, `url-test`, `fallback`, `load-balance`, nested groups with cycle detection, and `use:` expansion from `proxy-providers`. Health checks run concurrently, restart their schedule on reload, and preserve fallback priority.
- **Providers** — `proxy-providers` and `rule-providers` from `file` or `http` with local cache fallback; `domain`, `ipcidr` and `classical` behaviors. Provider entries are parsed tolerantly, one bad entry does not sink the rest.

### Routing

- **Rule types** — `DOMAIN` (O(1) hash map), `DOMAIN-SUFFIX` (reversed-label suffix trie), `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR` / `IP-CIDR6` (with `no-resolve`), `DST-PORT`, `GEOIP` (MaxMind `Country.mmdb`), `GEOSITE` (local `geosite.dat`), `RULE-SET`, nested logic (`AND` / `OR` / `NOT`), and `MATCH`. Declared rule positions are retained, so diagnostics report the real rule index.
- **MRS rule sets** — MetaCubeX MRS v1 domain and IP providers via `format: mrs` with `behavior: domain` or `ipcidr`. Full builds support HTTP and file providers and can fall back to a previously validated cache when a download fails; OpenWrt accepts local files only.

  ```yaml
  rule-providers:
    sites: {type: file, path: sites.mrs, behavior: domain, format: mrs}
    nets: {type: file, path: nets.mrs, behavior: ipcidr, format: mrs}
  rules:
    - RULE-SET,sites,DIRECT
    - RULE-SET,nets,DIRECT,no-resolve
    - MATCH,REJECT
  ```

- **Modes** — `rule`, `global`, `direct`, hot-switchable through the Clash API.
- **DNS leak prevention** — proxied domains are forwarded to upstream proxies without local DNS lookup unless a non-`no-resolve` IP/GeoIP rule requires it.
- **Strict routing** — `strict-routing: true` rejects invalid policy on startup or reload and rejects unmatched traffic instead of the compatibility default of `DIRECT`. Add an explicit `MATCH` rule if you want a different fallback. Invalid port values are rejected, and ignored fields such as `log-level` and `tun.stack` produce warnings instead of failing silently.

### DNS

- **Upstreams** — UDP, DoH (`https://...`), DoT (`tls://...`) and DoQ (`quic://...`) with an in-memory TTL cache. DoT/DoQ verify certificates and default to port 853.
- **Fake-IP** — `enhanced-mode: fake-ip` with `fake-ip-range` and `fake-ip-filter`; an existing Fake-IP mapping takes priority over sniffed domains.
- **Nameserver policy** — exact domains, one-level wildcards (`*.example.com`), suffixes (`+.example.com`), `rule-set:provider-name`, and `geosite:category` when `dns.geosite-path` points to a local V2Ray-format `geosite.dat`. A matched query stays within its policy list even on failure.
- **Bootstrap** — numeric UDP entries in `default-nameserver` resolve upstream hostnames; without them the system resolver is used. Write `system` explicitly in a policy or upstream list if you want the system resolver, and set `dns.system-resolver-fallback: false` to disable system DNS fallback.
- **Local DNS service** — `dns.enable: true` with `dns.listen: 127.0.0.1:1053` (nested YAML keys) serves UDP/TCP DNS locally, including Fake-IP answers.

#### Low-latency DIRECT routing (0.3.2)

The first matching rule still wins. Put trusted domain rules before IP rules
only when those domains should take precedence. DNS policy chooses the
resolver, not the outbound. For example, merge this fragment into an existing
configuration, retaining your normal DNS servers and final routing rules.
Only use resolvers you trust. The two example servers receive plaintext DNS.

    dns:
      enable: true
      nameserver-policy:
        "+.cn": ["223.5.5.5", "119.29.29.29"]
        "+.jd.com": ["223.5.5.5", "119.29.29.29"]
    rules:
      - DOMAIN-SUFFIX,cn,DIRECT
      - DOMAIN-SUFFIX,jd.com,DIRECT
      # ... existing IP rules and final MATCH ...

No country list or new resolver is activated by default. A slow DNS server
can trigger a second query after 150 ms within its tier, to the adjacent
server of the same transport. Place a standby-only resolver in fallback
instead. Policy queries never spill into the main list. The first usable
reply wins, so use peers with equivalent answers and privacy settings.

For direct TCP, a known destination can proceed after a 40 ms grace period
for the other address family. After a slow second family, the same hostname
can skip this grace period for 30 seconds (up to 128 names per resolver).
The next connection still uses a fresh reply. Partial results are not cached. IP-based
routing still waits for both families or their normal error/timeout.
Direct dials alternate address families at 250 ms intervals, at most three
in flight, with 2.5 seconds per attempt. The loopback test simulates a
slow resolver and verifies the data path, rule order and query counts.
It does not measure ISP latency or require TUN.

### Clash External Controller API

Set `external-controller` (and `secret`) to enable the CORS-enabled Clash REST API, compatible with MetaCubeXD / Yacd:

- `GET /version`
- `GET /configs`, `PATCH /configs`, `PUT /configs` (hot reload)
- `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`
- `GET /rules` — ordered raw entries with active status, grouped reasons and counts
- `GET /rules/diagnose?host=example.com&port=443&network=tcp` — reports the one-based matching index and target; zero means the default or mode override
- `GET /connections`, `DELETE /connections` — drains active streams in real time

A controller bound outside loopback requires a nonblank `secret`. The same authentication applies to the diagnostics endpoint.

### Windows TUN

A Wintun adapter forwards IPv4 and IPv6 TCP and UDP through the routing rules. Direct UDP reuses one socket per flow until idle. Enable `tun.enable`, keep `wintun.dll` beside the executable (the core only loads it from there), and run with administrator privileges. Without TUN configured, the executable is a regular proxy and needs no elevation.

- `dns-hijack: ["any:53", "tcp://any:53"]` sends UDP and TCP DNS that reaches the TUN to the built-in resolver.
- `tun.sniff-tcp` uses HTTP/1 Host and TLS SNI for domain rules while preserving the original destination and received bytes.
- Explicit capture ranges (`tun.route-address`) are validated against known DNS, proxy, listener, DIRECT and adapter addresses before routes change. Route ownership is journaled beside the standalone binary (or under `ProgramData/Kazenlo` for managed deployments); run `AvenRoute.exe --recover-tun` with the driver present to clean up after a stale journal, and keep that directory administrator-writable only.
- If TUN is enabled explicitly and adapter or session setup fails, startup fails and listener readiness is withheld — it does not silently fall back.
- The same effective MTU applies to both IP families and the in-process TCP stack (default 1500, clamped to 1280–1500). IPv6 extension headers and fragmented packets are not handled.

> Windows TUN 静态冲突检查仅覆盖 IP-CIDR 类 DIRECT 规则。GEOIP/GEOSITE 指向 DIRECT 时提示动态冲突风险。接管前选择处于运行状态且有默认路由的物理接口，按路由与接口度量值排序。网络切换后请重启内核。域名规则需使用 ASCII Punycode。Use explicit `tun.route-address` networks, keep upstream addresses outside the capture networks, and keep the physical route for all core egress.

### Linux TUN (IPv4 only)

```yaml
tun:
  enable: true
  device: aven0
  auto-route: false
  dns-hijack: ['any:53', 'tcp://any:53']
```

An external privileged helper must create a persistent, single-queue layer-3 TUN named `tun.device` in the core's network namespace (for example `ip tuntap add dev aven0 mode tun user <core-uid>`), assign its IPv4 address and MTU, and bring it up. The core needs read/write access to `/dev/net/tun` and permission to attach, but not root or capabilities. It uses the actual interface MTU; if `tun.mtu` is set it must match. MTU, interface name and TUN configuration changes require a restart.

The core prints `TUN <device>` to stdout once the packet device is ready; that is not a routing readiness signal. The helper owns route installation and cleanup and must keep **all core egress** (direct connections, proxy servers, DNS/bootstrap, health checks) off the capture route. `auto-route` has no effect. If the device cannot attach or its I/O fails, the core exits so the helper can remove capture routes.

IPv4 unicast TCP and UDP go through the normal routing rules, including Fake-IP and optional TCP sniffing. DNS hijack only applies to traffic actually routed into the TUN, and the built-in resolver must be enabled separately; loopback DNS and encrypted DNS are not transparently intercepted. DHCP, broadcast/multicast, LAN discovery/bridging, ICMP and IPv4 fragments are not supported, UDP replies larger than the interface MTU are dropped, and Linux IPv6 is not supported by this data plane — the helper must bypass or block IPv6 rather than route it into the TUN. Keep LAN routes outside the capture for normal LAN access.

### OpenWrt build

The `openwrt` feature produces a reduced core for `mipsel_24kc` routers: Shadowsocks/SS2022, DIRECT and REJECT with basic rules, local MRS rule sets, optional HTTP Host / TLS SNI routing, and transparent IPv4 TCP redirection for a chosen LAN via `redir-port`. It ships with a procd service and iptables scripts. Ordinary UDP and IPv6 are not transparently proxied. Installation, prerequisites and rollback are documented in [OPENWRT.md](OPENWRT.md) （中文）.

## Build and verify

```powershell
cargo test
cargo build --release
python tests/smoke.py target/release/AvenRoute.exe
python tests/direct_latency.py target/release/AvenRoute.exe
```

Optional variants:

```powershell
# Chrome TLS fingerprint for ordinary TLS outbounds (needs C/C++ toolchain, CMake, libclang)
cargo build --release --locked --features chrome-tls
```

The Rust package is named `avenroute`; the produced binary is `AvenRoute.exe` on Windows.

## Release verification

The full engine uses a numeric version. A tag of `vX.Y.Z-rc.N` identifies a
prerelease channel (positive N, no leading zeros) for engine `X.Y.Z`. The
Windows archive includes the channel in its name. Both the executable and
controller report the engine version. Compare the tag, source commit and
checksums in the release together. A version string alone cannot identify
a particular build.

A tag build requires the exact current main commit and a successful latest
main push run of build.yml for that commit. Refs are checked again before
creating a draft. A successful branch build does not create a release.
Keep repository rules restricting release tags and protect main separately.
Workflows on earlier commits do not inherit these checks.

Windows core signing is optional. Publish the unsigned status with the
archive SHA-256. The Windows check still rejects development markers, invalid
signatures, an unexpected PE architecture or an unapproved Wintun DLL.
Use the Publish verified draft workflow on main with the stable tag and
SHA-256 of the reviewed SHA256SUMS.txt file. Leave publication disabled for
a dry run. After publication, rerun Release integrity from main for the tag
and verify the public download independently.

## Windows relay measurements

Use two local release builds from the same machine. Give them distinct
filenames. Run each workload separately and allow loopback TIME_WAIT sockets
to drain between runs, particularly after opening thousands of tunnels.
Overlapping idle tests with the soak can exhaust the Windows dynamic port pool.
The encrypted tests require OpenSSL on PATH and a local sing-box binary.
They generate a disposable certificate for the loopback test server.

```powershell
py tests/relay_upload.py .\base.exe .\candidate.exe
py tests/relay_metrics.py .\base.exe .\candidate.exe direct --rounds 8
py tests/relay_metrics.py .\base.exe .\candidate.exe small --rounds 8
py tests/relay_metrics.py .\base.exe .\candidate.exe idle
py tests/relay_metrics.py .\base.exe .\candidate.exe trojan --server .\sing-box.exe
py tests/relay_metrics.py .\base.exe .\candidate.exe hysteria2 --server .\sing-box.exe
py tests/windows_soak.py .\candidate.exe 1800
```

The full TCP relay starts at 8 KiB per direction. A full read or 256 KiB
transferred enables 32 KiB buffers. Sustained transfers can borrow a 128 KiB
buffer. The process limits concurrent bulk leases to 128. Each worker can
cache one drained buffer of each larger size. A partial write keeps its
buffer until the pending bytes have been written. Handshake lookahead is
2 KiB. Measure whole-process working set and incremental KiB per connection
both before and after a burst. The relay alternates which direction runs
first and bounds work per poll.

The upload script hashes inline. The paired metrics script verifies numbered
blocks after timing and emits JSON Lines with samples and summary statistics.
Direct transfers also require EOF after the exact payload.
Small-flow timing includes a new CONNECT tunnel and a one-byte request.
Keep the two throughput methods separate. Loopback results are specific to
the host and workload.

## Switching configurations

Check for `"compatible-reload": true` on `GET /configs` before sending
`PUT /configs?compatible=1` with a local JSON body such as
`{"path":"C:/profiles/work.yaml"}`. HTTP 204 swaps the policy for new
connections. A 409 leaves the policy intact and requires a restart for changes
to listeners, LAN exposure, credentials, connection limits, TUN or Fake-IP
mode/range. A validation error is not a request to restart.
Auto-managed HTTP rule caches use the provider name, URL, behavior and format.
Fresh entries are reused for the configured interval (default 24 hours).
Existing name-only cache files are ignored. Refresh online once after upgrading.
Explicit file paths remain the operator's responsibility.

## Status and limitations

The 0.3.2 release targets the full user-space proxy core. Windows TUN is
experimental. Administrator-level route capture and recovery on physical
hardware are outside the validated scope. See [WINDOWS-TUN.md](WINDOWS-TUN.md)
before enabling it. OpenWrt device compatibility requires separate testing.
Throughput depends on the platform, workload and peer.

## License

GPL-3.0. See [LICENSE](LICENSE).
