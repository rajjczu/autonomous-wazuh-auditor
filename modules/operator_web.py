"""Small LAN-only, read-only operator dashboard; fixed routes and no action endpoints."""
import ipaddress,json,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from auditor_status import build_status

NETWORK=ipaddress.ip_network('192.0.2.0/24')
HOSTS={'192.0.2.15:8788','192.0.2.15','127.0.0.1:8788','localhost:8788'}
CSP="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

class Snapshot:
    def __init__(self):self.lock=threading.Lock();self.value=None;self.expires=0
    def get(self):
        with self.lock:
            if self.value is None or time.monotonic()>=self.expires:
                self.value=json.dumps(build_status(),ensure_ascii=False).encode();self.expires=time.monotonic()+15
            return self.value

SNAPSHOT=Snapshot()

def permitted(address):
    try:return ipaddress.ip_address(address).is_loopback or ipaddress.ip_address(address) in NETWORK
    except ValueError:return False

class Handler(BaseHTTPRequestHandler):
    server_version='WazuhAuditor';sys_version='';protocol_version='HTTP/1.0'
    def setup(self):super().setup();self.connection.settimeout(5)
    def log_message(self,*args):pass
    def reply(self,code,body,kind='application/json; charset=utf-8'):
        self.send_response(code);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)))
        for key,value in {'Cache-Control':'no-store','Content-Security-Policy':CSP,'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'}.items():self.send_header(key,value)
        self.end_headers()
        if self.command!='HEAD':self.wfile.write(body)
    def do_GET(self):
        if not permitted(self.client_address[0]) or self.headers.get('Host','') not in HOSTS:return self.reply(403,b'{"error":"LAN_ONLY"}')
        path=urlsplit(self.path).path
        if path=='/':return self.reply(200,self.server.page,'text/html; charset=utf-8')
        if path=='/health':return self.reply(200,b'{"status":"OK","mode":"READ_ONLY"}')
        if path=='/api/status':
            try:return self.reply(200,SNAPSHOT.get())
            except Exception:return self.reply(503,b'{"error":"STATUS_TEMPORARILY_UNAVAILABLE"}')
        return self.reply(404,b'{"error":"NOT_FOUND"}')
    def do_HEAD(self):self.do_GET()
    def do_POST(self):self.reply(405,b'{"error":"READ_ONLY"}')
    do_PUT=do_POST;do_DELETE=do_POST;do_PATCH=do_POST

class Server(ThreadingHTTPServer):
    daemon_threads=True;request_queue_size=8
    def __init__(self,address,handler):self.slots=threading.BoundedSemaphore(8);super().__init__(address,handler)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()

def main():
    server=Server(('192.0.2.15',8788),Handler);server.page=Path(__file__).with_name('operator-ui.html').read_bytes();server.serve_forever(poll_interval=1)

if __name__=='__main__':main()
