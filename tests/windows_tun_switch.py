"""No administrator required. Never load Wintun or touch OS routes."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request


def check(exe, authenticated, opt_in):
    with tempfile.TemporaryDirectory(prefix="avenroute-switch-") as temp:
        root = Path(temp)
        # No driver in this directory, even a broken validation cannot capture.
        binary = Path(shutil.copy(exe, root / 'AvenRoute.exe'))
        key = secrets.token_hex(24) if authenticated else ''
        config = root / 'switch.yaml'
        source = (
            'mixed-port: 0\nexternal-controller: 127.0.0.1:0\n'
            f'secret: "{key}"\n'
            'tun: {enable: false, auto-route: true, route-address: [203.0.113.0/24]}\n'
            'rules: ["MATCH,DIRECT"]\n'
        )
        config.write_text(source)
        marker = root / 'stop'
        env = dict(os.environ, AVENROUTE_STOP_FILE=str(marker),
                   AVENROUTE_RUNTIME_TUN=str(int(opt_in)))
        env.pop('AVENROUTE_TUN_ENABLE', None)
        proc = subprocess.Popen([binary, config], env=env, cwd=root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        watchdog = threading.Timer(20, proc.kill)
        watchdog.start()
        try:
            base = next(line.decode().split()[1] for line in proc.stdout
                        if line.startswith(b'API '))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def request(expected, value=None, token=key, reload=False):
                route = '/configs?compatible=1' if reload else '/configs' if value is None else '/tun/windows'
                data = None if value is None else json.dumps(value).encode()
                req = urllib.request.Request(base + route, data=data,
                    method='PUT' if reload else 'GET' if value is None else 'PATCH')
                if token:
                    req.add_header('Authorization', 'Bearer ' + token)
                try:
                    response = opener.open(req, timeout=5)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    body = response.read()
                    assert response.status == expected, (response.status, body)
                    return json.loads(body) if body else None

            initial = request(200)
            assert initial['windows-tun-switch'] == (authenticated and opt_in)
            on = {'enabled': True}
            if not authenticated or not opt_in:
                request(403, on)
                return
            request(401, on, token='')
            request(400, {'enabled': 'true'})
            for _ in range(2):
                assert not request(200, {'enabled': False})['enabled']
                assert 'wintun.dll' in request(400, on)['message']
            config.write_text(source.replace('203.0.113.0/24', '198.18.0.0/15'))
            request(204, {'path': str(config)}, reload=True)
            assert '198.18' in request(400, on)['message']
            final = request(200)
            assert final['mixed-port'] == initial['mixed-port']
            assert not final['tun']['enabled']
            assert proc.poll() is None
        finally:
            marker.touch()
            try:
                _, err = proc.communicate(timeout=10)
            finally:
                watchdog.cancel()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            assert proc.returncode == 0, err


if __name__ == '__main__':
    for auth, enabled in [(False, True), (True, False), (True, True)]:
        check(Path(sys.argv[1]).resolve(), auth, enabled)
    print('PASS: opt-in, authentication, idempotent disable, missing DLL, refreshed conflict checks, clean exit')
