"""Elevated Windows isolated Wintun benchmark. Pass a disposable EXE directory with wintun.dll."""
import asyncio as aio, ctypes as ct, os, subprocess, sys, time, statistics, threading, tempfile
from pathlib import Path
from ctypes import wintypes as wt
class Memory(ct.Structure):
    _fields_ = [('size',wt.DWORD),('faults',wt.DWORD)]+[(n,ct.c_size_t) for n in 'peak rss a b c d e f commit'.split()]
def sample(proc):
    m=Memory()
    if not ct.windll.psapi.GetProcessMemoryInfo(wt.HANDLE(int(proc._handle)),ct.byref(m),ct.sizeof(m)): raise ct.WinError()
    return round(m.rss/1048576,2),round(m.commit/1048576,2)
async def sink(r,w):
    try:
        hdr=await r.readuntil(b'\r\n\r\n')
        assert hdr.startswith(b'CONNECT 203.0.113.17:4443 ')
        w.write(b'HTTP/1.1 200 OK\r\n\r\n')
        left=int.from_bytes(await r.readexactly(4),'big')
        while left:
            chunk=await r.read(min(262144,left))
            if not chunk: raise EOFError
            left-=len(chunk)
        w.write(b'OK')
        await w.drain()
    finally:w.close()
async def main():
    exe=Path(sys.argv[1]).resolve()
    if not ct.windll.shell32.IsUserAnAdmin():
        raise RuntimeError('requires elevation')
    if os.environ.get('AVENROUTE_TUN_ENABLE') is not None:
        raise RuntimeError('remove external TUN override before running')
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
        "$ErrorActionPreference='Stop'; "
        "if ((Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '203.0.113.0/24') "
        "-or (Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'KazenloBench064')) { exit 1 }"],
        check=True)
    assert not exe.with_name('tun-routes.json').exists()
    server=await aio.start_server(sink,'127.0.0.1',0,backlog=1024)
    port=server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        marker=Path(tmp)/'stop'
        cfg=Path(tmp)/'load.yaml'
        cfg.write_text(f"""mixed-port: 0
tun:
  enable: true
  device: KazenloBench064
  auto-route: true
  route-address: [203.0.113.0/24]
  dns-hijack: []
proxies:
  - {{name: local, type: http, server: 127.0.0.1, port: {port}}}
rules: [MATCH_PLACEHOLDER]
""".replace('MATCH_PLACEHOLDER','"MATCH,local"'))
        p=subprocess.Popen([exe,cfg],cwd=tmp,env=dict(os.environ,AVENROUTE_STOP_FILE=str(marker)),stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        try:
            ready=threading.Event()
            def reader():
                for line in p.stdout:
                    if line.startswith(b'TUN '):ready.set()
                    if b'error' in line.lower():print('kernel reported error')
            threading.Thread(target=reader,daemon=True).start()
            if not await aio.to_thread(ready.wait,22):raise RuntimeError('not ready')
            await aio.sleep(3)
            print('idle RSS/commit MiB',sample(p))
            block=b'x'*65536
            async def upload(n,hold=None):
                r,w=await aio.open_connection('203.0.113.17',4443)
                try:
                    w.write(n.to_bytes(4,'big'))
                    if hold:await hold.wait()
                    while n:
                        w.write(block[:n])
                        n-=min(n,len(block))
                        await w.drain()
                    assert await r.readexactly(2)==b'OK'
                    assert await r.read()==b''
                finally:w.close()
            speeds=[]
            for i in range(3):
                t=time.perf_counter()
                await aio.wait_for(upload(64*1048576),25)
                speeds.append(round(64/(time.perf_counter()-t),2))
            print('64MiB MiB/s',speeds,'median',statistics.median(speeds))
            samples=[]
            async def poll():
                while True:
                    samples.append(sample(p))
                    await aio.sleep(.02)
            task=aio.create_task(poll())
            gate=aio.Event()
            batch=aio.gather(*(upload(256*1024,gate) for _ in range(240)))
            await aio.sleep(2)
            print('240 held',sample(p))
            gate.set()
            await aio.wait_for(batch,60)
            print('240 x 256KiB done peak RSS/commit',tuple(map(max,zip(*samples))),'end',sample(p))
            task.cancel()
            await aio.sleep(10)
            print('10s',sample(p))
        finally:
            marker.touch()
            try:p.wait(12)
            except subprocess.TimeoutExpired:p.kill();p.wait();raise
            assert p.returncode==0
aio.run(main())
