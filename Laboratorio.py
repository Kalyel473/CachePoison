#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lab_alvo_vulneravel.py
=======================
Alvo HTTP de laboratório, propositalmente mal configurado, simulando uma
aplicação atrás de um proxy reverso que usa X-Forwarded-Host pra montar
um link absoluto na página — clássico caso de unkeyed input. Roda 100%
em localhost, sem dependências externas. Serve pra gravar a parte prática
sem precisar apontar o CachePoison BR pra nenhum sistema real.

Uso:
    python3 lab_alvo_vulneravel.py
    # em outro terminal:
    python3 cachepoison_br.py --target http://127.0.0.1:8766/home --yes
"""
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST, PORT = "127.0.0.1", 8766


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[lab] {self.address_string()} - {fmt % args}")

    def do_GET(self):
        fwd_host = self.headers.get("X-Forwarded-Host")

        if self.path.startswith("/home"):
            # vulnerável de propósito: usa o header pra montar um link absoluto,
            # sem normalizar/validar — e sem que esse header entre na chave de cache
            host_to_use = fwd_host or "loja.alvo.com"
            body = (
                "<html><head></head><body>"
                f"<link rel='canonical' href='https://{host_to_use}/home'>"
                "<h1>Loja Alvo</h1>"
                "</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Cache-Control", "public, max-age=300")
            self.send_header("X-Cache", "HIT" if "cb_" in self.path else "MISS")
            self.send_header("Age", "12")
            self.end_headers()
            self.wfile.write(body.encode())
            return

        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    print(f"[lab] alvo vulnerável de demonstração no ar em http://{HOST}:{PORT}/home")
    print("[lab] Ctrl+C para encerrar")
    HTTPServer((HOST, PORT), Handler).serve_forever()