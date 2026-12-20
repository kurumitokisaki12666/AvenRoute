"""Local interoperability fixtures. Usage: py -B tests/interop_protocols.py <core> <sing-box>."""
import base64, contextlib, json, os, secrets, socket, socketserver, subprocess, sys, tempfile, threading, time
from pathlib import Path
from smoke import Echo, UdpEchoHandler, socks_request, socks_udp_roundtrip
HOST='127.0.0.1'
def port():
    with socket.socket() as s:
        s.bind((HOST,0))
        return s.getsockname()[1]
def launch(stack,cmd,wd):
    p=subprocess.Popen(cmd,cwd=wd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def stop():
        if p.poll() is None:p.terminate()
        p.wait(6)
    stack.callback(stop)
    return p
def run(core,server,cipher):
    with contextlib.ExitStack() as stack:
        wd=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        # A 20-way burst must fit the local origin accept backlog.
        socketserver.ThreadingTCPServer.request_queue_size=64
        tcp=stack.enter_context(socketserver.ThreadingTCPServer((HOST,0),Echo))
        udp=stack.enter_context(socketserver.ThreadingUDPServer((HOST,0),UdpEchoHandler))
        for svc in [tcp,udp]:
            threading.Thread(target=svc.serve_forever,daemon=True).start()
            stack.callback(svc.shutdown)
        remote=port()
        if cipher=='pool':
            from concurrent.futures import ThreadPoolExecutor
            import ctypes as ct
            def endpoints():
                size=ct.c_ulong(1024*1024)
                data=ct.create_string_buffer(size.value)
                assert ct.windll.iphlpapi.GetExtendedUdpTable(data,ct.byref(size),False,2,1,0)==0
                words=ct.cast(data,ct.POINTER(ct.c_ulong))
                return {words[i*3+1] for i in range(words[0]) if words[i*3+3]==c.pid}
            for base in range(24000,44000,12):
                try:
                    with contextlib.ExitStack() as ports:
                        for n in range(base,base+11):
                            sk=ports.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
                            sk.bind((HOST,n))
                    remote=base
                    break
                except OSError: continue
            else: raise AssertionError('no available range')
        key=base64.b64encode(secrets.token_bytes(16 if '128' in cipher else 32)).decode()
        inbound=dict(listen=HOST,listen_port=remote)
        cfg=dict(name='Node',server=HOST,port=remote,password=key,udp=True)
        if cipher.startswith('2022'):
            inbound.update(type='shadowsocks',method=cipher,password=key)
            cfg.update(type='ss',cipher=cipher)
        else:
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','key.pem','-out','cert.pem','-days','1','-subj','/CN=localhost'],cwd=wd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=dict(os.environ,MSYS2_ARG_CONV_EXCL='*'))
            inbound.update(type='hysteria2',users=[dict(password=key)],tls=dict(enabled=True,certificate_path='cert.pem',key_path='key.pem'))
            cfg.update(type='hysteria2',sni='localhost',port=port(),ports=f'{remote}-{remote}')
            cfg['skip-cert-verify']=True
            if cipher=='salamander':
                inbound['obfs']=dict(type='salamander',password=key)
                cfg['obfs']='salamander'
                cfg['obfs-password']=key
        inbounds=[inbound]
        if cipher=='pool':
            cfg.update(port=0,ports=f'{remote}-{remote+10}')
            inbounds=[dict(inbound,listen_port=remote+i,tag=str(i)) for i in range(11)]
        (wd/'server.json').write_text(json.dumps(dict(inbounds=inbounds,outbounds=[dict(type='direct')])))
        p=launch(stack,[server,'run','-c','server.json'],wd)
        time.sleep(.45)
        assert p.poll() is None,'reference server failed'
        mixed=port()
        (wd/'case.yaml').write_text(f"mixed-port: {mixed}\nproxies:\n  - {json.dumps(cfg)}\nrules:\n  - MATCH,Node\n")
        if cipher=='pool':
            path=wd/'case.yaml'
            path.write_text('strict-routing: true\n'+path.read_text())
            subprocess.run([core,'--check','--offline','case.yaml'],cwd=wd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            print('PASS strict routing port 0 + ports')
        c=launch(stack,[core,'-f','case.yaml'],wd)
        time.sleep(.45)
        if c.poll() is not None: raise AssertionError('client failed')
        if cipher=='pool':
            def test(i):
                socks_request((HOST,mixed),tcp.server_address[1],HOST,0,secrets.token_bytes(512))
                return endpoints()
            with ThreadPoolExecutor(20) as workers:
                seen=list(workers.map(test,range(20)))
            assert len(seen[0])==1 and all(x==seen[0] for x in seen)
            time.sleep(.5)
            assert test(21)==seen[0]
            print('PASS 20 simultaneous Hy2 streams, 11-port range and sequential reuse: 1 UDP endpoint')
            start=time.monotonic()
            while endpoints() and time.monotonic()-start<25:time.sleep(.2)
            assert not endpoints() and c.poll() is None
            print('PASS idle pooled endpoint released in',round(time.monotonic()-start,2),'s')
            assert len(test(22))==1
            p.terminate()
            p.wait(5)
            p=launch(stack,[server,'run','-c','server.json'],wd)
            time.sleep(.45)
            assert p.poll() is None
            test(23)
            print('PASS first Hy2 request after server restart')
            return
        payload=secrets.token_bytes(113)
        socks_request((HOST,mixed),tcp.server_address[1],HOST,0,payload)
        print('PASS',cipher,'TCP',flush=True)
        assert socks_udp_roundtrip((HOST,mixed),udp.server_address[1],payload)==b"UDP-ECHO:"+payload
        print('PASS',cipher,'UDP',flush=True)
        p.terminate()
        p.wait(5)
        try:
            socks_udp_roundtrip((HOST,mixed),udp.server_address[1],payload)
        except (TimeoutError,ConnectionError):
            print('PASS',cipher,'no UDP response after reference stops')
        else:
            raise AssertionError('UDP bypassed reference')
if __name__=='__main__':
    failures=[]
    for cipher in ['2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305','hy2','salamander']+(['pool'] if os.name=='nt' else []):
        try: run(str(Path(sys.argv[1]).resolve()),str(Path(sys.argv[2]).resolve()),cipher)
        except Exception as exc:
            print('FAIL',cipher,type(exc).__name__,str(exc)[:64] if isinstance(exc,AssertionError) else '',flush=True)
            failures.append(cipher)
    sys.exit(bool(failures))
