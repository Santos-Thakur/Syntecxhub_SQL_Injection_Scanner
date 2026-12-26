#!/usr/bin/env python3
"""Intentionally vulnerable LOCAL test app — for scanner verification only.

WARNING: This app is deliberately insecure. Run it only on localhost for
testing/learning. Never deploy it or expose it to a network.

Endpoints:
  /              index with links and a search form
  /item?id=1     VULNERABLE to SQL injection (string-concatenated query)
  /safe-item?id=1  SAFE (parameterised query)
  /search?q=x    VULNERABLE to reflected XSS (input reflected unescaped)
  /safe-search?q=x SAFE (input HTML-escaped before reflection)
  /login         VULNERABLE login (POST username/password, concatenated query)
"""
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items (id INTEGER, name TEXT, price INTEGER)")
DB.executemany("INSERT INTO items VALUES (?,?,?)",
               [(1, "Gold Ring 22K", 114625), (2, "Silver Bracelet", 6329),
                (3, "Gold Bangle 22K", 185000)])
DB.execute("CREATE TABLE users (username TEXT, password TEXT, role TEXT)")
DB.executemany("INSERT INTO users VALUES (?,?,?)",
               [("admin", "s3cret-admin-pass", "admin"),
                ("santos", "learning123", "user")])
DB.commit()

INDEX = """<!doctype html><html><head><title>Local Test Shop</title></head><body>
<h1>Local Test Shop (intentionally vulnerable)</h1>
<form action="/search" method="get">
  <label>Search <input type="text" name="q"></label>
  <input type="submit" value="Search">
</form>
<ul>
  <li><a href="/item?id=1">Item 1 (vulnerable SQLi)</a></li>
  <li><a href="/safe-item?id=1">Item 1 (safe)</a></li>
  <li><a href="/search?q=ring">Search (vulnerable XSS)</a></li>
  <li><a href="/safe-search?q=ring">Search (safe)</a></li>
  <li><a href="/login">Login</a></li>
</ul></body></html>"""

LOGIN = """<!doctype html><html><body><h1>Admin login</h1>
<form action="/login" method="post">
<label>Username <input name="username"></label>
<label>Password <input name="password" type="password"></label>
<input type="submit" value="Log in"></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _send(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            return self._send(INDEX)
        if u.path == "/login":
            return self._send(LOGIN)
        if u.path == "/item":  # VULNERABLE: concatenated SQL
            item_id = q.get("id", ["1"])[0]
            try:
                rows = DB.execute(
                    f"SELECT id,name,price FROM items WHERE id = {item_id}").fetchall()
            except sqlite3.Error as e:
                return self._send(f"<h1>Database error</h1><p>sqlite3.OperationalError: {e}</p>", 500)
            return self._send("<h1>Items</h1>" + "".join(
                f"<p>#{r[0]} {r[1]} - Rs {r[2]}</p>" for r in rows) or "<p>No items found</p>")
        if u.path == "/safe-item":  # SAFE: parameterised
            item_id = q.get("id", ["1"])[0]
            try:
                rows = DB.execute(
                    "SELECT id,name,price FROM items WHERE id = ?", (item_id,)).fetchall()
            except sqlite3.Error:
                rows = []
            return self._send("<h1>Items</h1>" + ("".join(
                f"<p>#{r[0]} {r[1]} - Rs {r[2]}</p>" for r in rows) or "<p>No items found</p>"))
        if u.path == "/search":  # VULNERABLE: reflected unescaped
            term = q.get("q", [""])[0]
            return self._send(f"<h1>Results for: {term}</h1><p>No products matched.</p>")
        if u.path == "/safe-search":  # SAFE: escaped
            term = html.escape(q.get("q", [""])[0])
            return self._send(f"<h1>Results for: {term}</h1><p>No products matched.</p>")
        return self._send("<h1>404</h1>", 404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if u.path == "/login":  # VULNERABLE: concatenated SQL
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            try:
                row = DB.execute(
                    f"SELECT username,role FROM users WHERE username='{user}' "
                    f"AND password='{pw}'").fetchone()
            except sqlite3.Error as e:
                return self._send(f"<h1>Database error</h1><p>{e}</p>", 500)
            if row:
                return self._send(f"<h1>Welcome, {row[0]}</h1><p>Role: {row[1]}</p>"
                                  "<p>FLAG{demo-auth-bypass}</p>")
            return self._send("<h1>Login failed</h1><p>Invalid credentials.</p>", 401)
        return self._send("<h1>404</h1>", 404)


def main(port=8771):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Intentionally vulnerable demo app on http://127.0.0.1:{port} (localhost only)")
    server.serve_forever()


if __name__ == "__main__":
    import sys
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8771)
