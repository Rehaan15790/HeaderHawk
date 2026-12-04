from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/home")
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval' *; frame-ancestors *")
        self.send_header("X-Content-Type-Options", "yes")
        self.send_header("Referrer-Policy", "unsafe-url")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "pref=dark; SameSite=None; HttpOnly")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a): pass

if __name__ == "__main__":
    print("Demo server with insecure settings on http://127.0.0.1:8765 (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 8765), H).serve_forever()
