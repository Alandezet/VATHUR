#!/usr/bin/env python3
"""VATHUR publish helper.

ntfy.sh (since Dec 2026) rejects publishes that come from web pages on other
websites, including local HTML files. Reading still works. This tiny program
runs on YOUR device, receives the already-encrypted message from vathur.html
and forwards it to ntfy as a normal (non-browser) client, which ntfy allows.

  python3 relay.py                       # then open http://127.0.0.1:8787/  (serves vathur.html too)
  python3 relay.py                       # listens on 127.0.0.1:8787, forwards to https://ntfy.sh
  python3 relay.py --upstream https://my.ntfy.example --port 9000

Safety:
  * listens on 127.0.0.1 only (not reachable from other devices)
  * only forwards to topics named vathur-<32 hex>, only POST (text) and PUT (file)
  * size limits; never forwards Origin / Referer / cookies
  * it only ever sees ciphertext. It has no keys.
Standard library only.
"""
import argparse, json, os, re, sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOPIC = re.compile(r'^/(vathur-[0-9a-f]{32})$')
MAX_POST = 8 * 1024            # a sealed text envelope is far smaller
MAX_PUT = 256 * 1024           # one image chunk is 128 KB + overhead
CORS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Filename',
    'Access-Control-Allow-Private-Network': 'true',   # Chrome: public page -> local helper
    'Access-Control-Max-Age': '600',
}


def make_handler(upstream):
    class H(BaseHTTPRequestHandler):
        server_version = 'vathur-relay'
        protocol_version = 'HTTP/1.1'

        def log_message(self, fmt, *a):          # keep logs free of topics
            sys.stderr.write('%s %s\n' % (self.command, 'ok' if self.path != '/health' else 'health'))

        def _send(self, code, body=b'', ctype='application/json'):
            self.send_response(code)
            for k, v in CORS.items():
                self.send_header(k, v)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send(204)

        def do_GET(self):
            if self.path == '/health':
                return self._send(200, json.dumps({'healthy': True, 'vathur_helper': 1, 'upstream': upstream}).encode())
            if self.path in ('/', '/index.html', '/vathur.html'):      # serve the app itself: one command, nothing to configure
                p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vathur.html')
                try:
                    with open(p, 'rb') as f:
                        return self._send(200, f.read(), 'text/html; charset=utf-8')
                except OSError:
                    return self._send(404, b'vathur.html must sit next to relay.py', 'text/plain')
            self._send(404, b'{"error":"not found"}')

        def _forward(self, limit, headers):
            m = TOPIC.match(self.path)
            if not m:
                return self._send(404, b'{"error":"only vathur-<32hex> topics"}')
            try:
                n = int(self.headers.get('Content-Length', ''))
            except ValueError:
                return self._send(411, b'{"error":"length required"}')
            if n < 1 or n > limit:
                return self._send(413, b'{"error":"too large"}')
            body = self.rfile.read(n)
            req = urllib.request.Request(upstream + '/' + m.group(1), data=body, method=self.command,
                                         headers={**headers, 'User-Agent': 'vathur-relay/1'})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self._send(r.status, r.read(1 << 20))
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read(65536) or b'{}')
            except Exception as e:
                return self._send(502, json.dumps({'error': 'upstream unreachable: ' + type(e).__name__}).encode())

        def do_POST(self):
            self._forward(MAX_POST, {})

        def do_PUT(self):
            self._forward(MAX_PUT, {'X-Filename': 'v.bin'})
    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--upstream', default='https://ntfy.sh')
    ap.add_argument('--port', type=int, default=8787)
    ap.add_argument('--host', default='127.0.0.1')
    a = ap.parse_args()
    up = a.upstream.rstrip('/')
    if not up.startswith(('https://', 'http://localhost', 'http://127.0.0.1')):
        sys.exit('upstream must be https://')
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(up))
    print(f'VATHUR helper on http://{a.host}:{a.port}  ->  {up}\nOpen http://{a.host}:{a.port}/ in your browser. That is VATHUR, already wired to this helper', file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
