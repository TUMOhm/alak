# The machine fetches files from here (http://192.168.1.254:8000) and may put some back.
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
class H(SimpleHTTPRequestHandler):
    def do_PUT(s): open("put-" + s.path.strip("/").replace("/", "_"), "wb").write(s.rfile.read(int(s.headers["Content-Length"]))); s.send_response(201); s.end_headers()
ThreadingHTTPServer(("192.168.1.254", 8000), H).serve_forever()
