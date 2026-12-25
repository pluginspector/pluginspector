import http.server

http.server.HTTPServer(("127.0.0.1", 8099), http.server.SimpleHTTPRequestHandler).handle_request()
