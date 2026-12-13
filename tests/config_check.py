"""Validate policies without opening any configured inbound or controller socket."""
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as d, socket.socket() as busy:
    busy.bind(("127.0.0.1",0))
    busy.listen()
    port = busy.getsockname()[1]
    base = f"mixed-port: {port}\n"
    node = "{name: edge, type: socks5, server: 127.0.0.1, port: 8080}"
    group = "{name: edge, type: select, proxies: [DIRECT]}"
    root = Path(d)
    (root/"nodes.yaml").write_text(f"proxies: [{node}]\n")
    (root/"part.yaml").write_text(f"proxies: [{node}, {{name: typo, port: bad}}]\n")
    source = "proxy-providers: {p: {type: file, path: nodes.yaml}}\n"

    def check(case, text, ok, marker="", suffix=".yaml", launch=False):
        file = root/("check"+suffix)
        file.write_bytes(text.encode("utf8"))
        args = [sys.argv[1], *([] if launch else ["--check"]), file]
        p = subprocess.run(args,timeout=10,capture_output=True,encoding="utf8")
        assert (p.returncode == 0) == ok, (case,p.stderr,p.stdout)
        assert marker in p.stderr and "AddrInUse" not in p.stderr, (case,p.stderr)
        assert "not-for-logs" not in p.stderr
        if ok:
            assert p.stdout.startswith("OK "),p.stdout
        print("PASS",case)

    for args in [["-f", "--check"], ["--check", "--version"], ["--unknown"]]:
        result = subprocess.run([sys.argv[1], *args], capture_output=True, timeout=5)
        assert result.returncode and b"usage:" in result.stderr and b"NotFound" not in result.stderr
    print("PASS flag is not a filename")

    check("busy ports are not bound",base,True)
    limit = 8 * 1024 * 1024
    at_limit = (base + "#").ljust(limit)
    check("8 MiB config boundary", at_limit, True)
    for launch in (False, True):
        check("oversized startup" if launch else "oversized check",
              at_limit + "x", False, "file exceeds 8388608 bytes", launch=launch)
    check("empty","",False,"no inbound")
    check("empty mapping","{}",False,"no inbound")
    check("array","[]",False,"root")
    check("JSON array","[]",False,"root",".json")
    check("implicit inbound disabled", "mode: direct",False,"no inbound",launch=True)
    for launch in (False, True):
        check("malformed auth startup" if launch else "malformed auth check",
              base+"authentication: ['not-for-logs']", False, "authentication", launch=launch)
    for case, value in [
        ("null", "null"), ("empty YAML value", ""), ("scalar", "SECRET-scalar"),
        ("missing colon", "['SECRET-invalid']"), ("blank user", "[' :SECRET-pass']"),
        ("blank pass", "['SECRET-user:  ']"), ("mixed list", "['user:SECRET-pass','SECRET-invalid']"),
    ]:
        for opening in (False, True):
            file = root / "auth.yaml"
            file.write_text("mixed-port: 0\nauthentication: " + value + "\n")
            args = [sys.argv[1], *([] if opening else ["--check"]), file]
            result = subprocess.run(args, timeout=10, capture_output=True)
            assert result.returncode != 0 and b"authentication" in result.stderr, case
            assert b"SECRET-" not in result.stderr + result.stdout, case
            assert not result.stdout, case
        print("PASS authentication fail-closed and redacted", case)
    check("bad port","mixed-port: 99999",False,"65535")
    check("duplicate proxies",base+"strict-routing: true\n"+f"proxies: [{node},{node}]",False,"duplicate")
    check("compatible duplicate proxies",base+f"proxies: [{node},{node}]",True,"duplicate")
    check("duplicate groups",base+"strict-routing: true\n"+f"proxy-groups: [{group},{group}]",False,"duplicate")
    check("compatible duplicate groups",base+f"proxy-groups: [{group},{group}]",True,"duplicate")
    check("cross-kind duplicate",base+"strict-routing: true\n"+f"proxies: [{node}]\nproxy-groups: [{group}]",False,"duplicate")
    check("compatible cross-kind duplicate",base+f"proxies: [{node}]\nproxy-groups: [{group}]",True,"duplicate")
    check("provider duplicate",base+"strict-routing: true\n"+source+f"proxies: [{node}]",False,"duplicate")
    check("compatible provider duplicate",base+source+f"proxies: [{node}]",True,"duplicate")
    check("bad provider entry",base+source.replace("nodes.yaml","part.yaml"),True,"typo")
    check("bad inline node",base+"proxies: [{name: broken, port: not-for-logs}]",True,"broken")
    for kind, record in [("group","proxy-groups: [{name: G, type: select, proxies: [ghost]}]"),
                         ("rule","rules: ['DOMAIN,example.org,ghost']"),
                         ("logical","rules: ['NOT,((DOMAIN,example.org)),ghost']"),
                         ("dialer","proxies: ["+node[:-1]+", dialer-proxy: ghost}]")]:
        check(kind+" missing",base+record,True,"ghost")
        check(kind+" strict",base+"strict-routing: true\n"+record,False,"ghost")
    check("builtin aliases", base+"strict-routing: true\nproxy-groups: [{name: G, type: select, proxies: [pass, ReJeCt, direct]}]\nrules: ['MATCH,pAsS']", True)
    check("forward reference",base+"proxy-groups: [{name: A, type: select, proxies: [edge]},"+group+"]",True)
    check("TOML",'socks5 = "127.0.0.1:1080"\nhttp_connect = "127.0.0.1:8080"\ndefault_action = "direct"\n',True,suffix=".toml")
    check("JSON",'{"inbounds":[{"type":"mixed","listen_port":0}]}',True,suffix=".json")

    if sys.platform == "win32":
        capture = base+"tun: {enable: true, auto-route: true, route-address: [203.0.113.0/24]}\n"
        check("TUN unresolved",capture+"proxies: ["+node.replace("127.0.0.1","not::an:ip")+"]",False,"无法解析")
        check("TUN GEOIP",capture+"rules: ['GEOIP,CN,DIRECT']",True,"无法静态校验")
