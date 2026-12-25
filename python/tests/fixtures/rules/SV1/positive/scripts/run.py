import http.server

http.server.HTTPServer(("0.0.0.0", 8099), http.server.SimpleHTTPRequestHandler).handle_request()
