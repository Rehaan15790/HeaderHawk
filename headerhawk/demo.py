from http.server import BaseHTTPRequestHandler, HTTPServer

LEAKED_FILES = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.env": b"DB_PASSWORD=hunter2\nSECRET_KEY=change-me\n",
}
PORT = 8765
PAGE = b"""<!DOCTYPE html>
<html><head><title>Demo shop</title><meta name="generator" content="WordPress 4.9.8">
<script src="https://cdn.example.com/jquery-1.12.4.min.js"></script></head>
<body><h1>Demo shop</h1><p>Page not found</p>
<form action="/login" method="post"><input name="user"><input type="password" name="password"><button>Sign in</button></form>
<a href="/about">About us</a> <a href="/contact">Contact</a></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/home")
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.end_headers()
            return
        if self.path in LEAKED_FILES:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(LEAKED_FILES[self.path])
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval' *; frame-ancestors *")
        self.send_header("X-Content-Type-Options", "yes")
        self.send_header("Referrer-Policy", "unsafe-url")
        self.send_header("X-XSS-Protection", "1; mode=block")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "pref=dark; SameSite=None; HttpOnly")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"Demo server with insecure settings on http://127.0.0.1:{PORT} (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
