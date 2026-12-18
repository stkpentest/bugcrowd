import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import probe

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("alive probe=" + str(getattr(probe, "result", None))).encode()[:4000]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

threading.Thread(target=probe.main, daemon=True).start()
HTTPServer(("0.0.0.0", 8080), H).serve_forever()