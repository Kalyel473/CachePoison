#!/usr/bin/env python3
# -*- coding: utf-8 -*-


import argparse
import json
import secrets
import sys
import time
import textwrap
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    print("[ERRO] Dependência ausente: requests. Instale com: pip install requests")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    print("[ERRO] Dependência ausente: colorama. Instale com: pip install colorama")
    sys.exit(1)

__version__ = "1.0.0"

DEFAULT_TIMEOUT = 10
DEFAULT_USER_AGENT = f"CachePoisonBR/{__version__} (+educational-security-scanner)"

# Headers candidatos — vocabulário consolidado pela pesquisa do PortSwigger
# sobre web cache poisoning (unkeyed input via headers de forwarding/roteamento).
CANDIDATE_HEADERS = [
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Proto",
    "X-Forwarded-Port",
    "X-Host",
    "X-Forwarded-Server",
    "X-Original-URL",
    "X-Rewrite-URL",
    "Forwarded",
]

CACHE_HEADER_HINTS = ["x-cache", "cf-cache-status", "age", "x-varnish", "x-cache-hits", "x-drupal-cache"]


@dataclass
class Finding:
    header: str
    severidade: str  # ALTO, MEDIO, BAIXO, INFO
    titulo: str
    detalhe: str
    onde_refletido: Optional[str] = None
    evidencia: Optional[str] = None

    def peso(self) -> int:
        return {"ALTO": 25, "MEDIO": 12, "BAIXO": 5, "INFO": 0}.get(self.severidade, 0)


@dataclass
class ScanResult:
    target: str
    cache_confirmada: bool = False
    cache_evidencia: str = ""
    findings: List[Finding] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    errors: List[str] = field(default_factory=list)

    def score(self) -> int:
        total = sum(f.peso() for f in self.findings)
        return max(0, 100 - min(100, total))


SEV_COLOR = {
    "ALTO": Fore.YELLOW + Style.BRIGHT,
    "MEDIO": Fore.CYAN,
    "BAIXO": Fore.GREEN,
    "INFO": Fore.WHITE,
}


def log(msg: str, level: str = "info", verbose_only: bool = False, verbose: bool = False):
    if verbose_only and not verbose:
        return
    prefix = {
        "info": Fore.CYAN + "[*]" + Style.RESET_ALL,
        "ok": Fore.GREEN + "[+]" + Style.RESET_ALL,
        "warn": Fore.YELLOW + "[!]" + Style.RESET_ALL,
        "err": Fore.RED + "[x]" + Style.RESET_ALL,
    }.get(level, "[*]")
    print(f"{prefix} {msg}")


def banner():
    art = r"""
   _____           _        _____      _                     ____  _____
  / ____|         | |      |  __ \    (_)                   |  _ \|  __ \
 | |     __ _  ___| |__   __| |__) |__  _ ___  ___  _ __     | |_) | |__) |
 | |    / _` |/ __| '_ \ / _ \  ___/ _ \| / __|/ _ \| '_ \    |  _ <|  _  /
 | |___| (_| | (__| | | |  __/ |  | (_) | \__ \ (_) | | | |   | |_) | | \ \
  \_____\__,_|\___|_| |_|\___|_|   \___/|_|___/\___/|_| |_|   |____/|_|  \_\

                   CyberGuard Academy — Cybersegurança na Prática
"""
    print(Fore.GREEN + Style.BRIGHT + art)
    print(Fore.CYAN + f"  v{__version__}  ·  Web Cache Poisoning — Unkeyed Input Detection" + Style.RESET_ALL)
    print()


def print_disclaimer_and_confirm(assume_yes: bool) -> bool:
    box = textwrap.dedent(f"""
    {Fore.YELLOW}{Style.BRIGHT}══════════════════════════════ AVISO LEGAL ══════════════════════════════{Style.RESET_ALL}
    Esta ferramenta realiza requisições ativas contra o endpoint informado.
    Use SOMENTE em alvos para os quais você tem autorização explícita:
      • Programa de bug bounty com este ativo dentro do escopo
      • Contrato de pentest assinado cobrindo este ativo
      • Ambiente de laboratório próprio

    Todo probe usa um cache-buster único e não confirma poisoning real —
    ainda assim, testes não autorizados podem configurar crime (Lei
    12.737/2012) e o acesso indevido a dados de terceiros pode violar a
    LGPD (Lei 13.709/2018). O uso é de inteira responsabilidade de quem executa.
    {Fore.YELLOW}{Style.BRIGHT}═══════════════════════════════════════════════════════════════════════{Style.RESET_ALL}
    """)
    print(box)
    if assume_yes:
        log("Flag --yes fornecida: autorização assumida como confirmada.", "warn")
        return True
    resp = input(f"{Fore.CYAN}Você confirma que tem autorização para testar este alvo? Digite CONFIRMO para prosseguir: {Style.RESET_ALL}")
    return resp.strip().upper() == "CONFIRMO"


def validar_target(target: str) -> bool:
    parsed = urlparse(target)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def add_query_param(url: str, key: str, value: str) -> str:
    """Adiciona (ou substitui) um parâmetro de query na URL, preservando o resto."""
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params[key] = value
    new_query = urlencode(params)
    return urlunparse(parsed._replace(query=new_query))


class CacheBuster:
    """Gera um parâmetro de cache-busting único por probe, pra nunca reutilizar
    a mesma chave de cache real de outros visitantes durante os testes."""

    def __init__(self):
        self.param_name = "cb_" + secrets.token_hex(3)

    def busted_url(self, base_url: str) -> str:
        return add_query_param(base_url, self.param_name, secrets.token_hex(6))


class HttpClient:
    def __init__(self, headers: Dict[str, str], timeout: int, verify_tls: bool,
                 proxy: Optional[str], delay: float, verbose: bool):
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.delay = delay
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        })
        self.session.headers.update(headers)
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
            self.verify_tls = False

    def get(self, url: str, extra_headers: Optional[Dict[str, str]] = None) -> Optional[requests.Response]:
        if self.delay > 0:
            time.sleep(self.delay)
        try:
            resp = self.session.get(
                url, headers=extra_headers or {}, timeout=self.timeout,
                verify=self.verify_tls, allow_redirects=False,
            )
            if self.verbose:
                log(f"GET {url} (headers extra: {extra_headers}) -> HTTP {resp.status_code}", "info", True, True)
            return resp
        except RequestException as e:
            if self.verbose:
                log(f"GET {url} falhou: {e}", "err", True, True)
            return None


# --------------------------------------------------------------------------- #
# Detecção de cache
# --------------------------------------------------------------------------- #

def detectar_cache(client: HttpClient, target: str, result: ScanResult, verbose: bool):
    log("Verificando indícios de cache na resposta...", "info")
    buster = CacheBuster()
    url = buster.busted_url(target)
    r1 = client.get(url)
    if r1 is None:
        result.errors.append("Não foi possível conectar ao alvo para detecção de cache.")
        return
    r2 = client.get(url)  # mesma URL busted — se houver cache, a 2ª deve bater no cache
    hits = []
    for r in (r1, r2):
        if r is None:
            continue
        for h in r.headers:
            if h.lower() in CACHE_HEADER_HINTS:
                hits.append(f"{h}: {r.headers[h]}")
    if hits:
        result.cache_confirmada = True
        result.cache_evidencia = "; ".join(sorted(set(hits)))
        log(f"cache confirmada via headers: {result.cache_evidencia}", "ok")
    else:
        log("nenhum header de cache conhecido encontrado — seguindo só com testes de reflection", "warn")


# --------------------------------------------------------------------------- #
# Módulo principal — fuzzing de headers + detecção de reflection
# --------------------------------------------------------------------------- #

def classificar_reflection(resp: requests.Response, marker: str) -> Optional[str]:
    """Retorna ONDE o marcador foi refletido, ou None se não encontrado."""
    for header_name in ("Location", "Content-Security-Policy", "Link", "Refresh"):
        val = resp.headers.get(header_name, "")
        if marker in val:
            return f"header {header_name}"
    try:
        if marker in resp.text:
            return "corpo da resposta"
    except Exception:
        pass
    return None


def severidade_por_local(onde: str) -> str:
    if onde == "header Location":
        return "ALTO"  # unkeyed input + redirect controlável = maior potencial de impacto
    if onde == "corpo da resposta":
        return "MEDIO"
    return "MEDIO"


def modulo_header_fuzzing(client: HttpClient, target: str, result: ScanResult, verbose: bool, extra_headers: List[str]):
    headers_to_test = list(CANDIDATE_HEADERS) + extra_headers
    log(f"testando {len(headers_to_test)} headers candidatos (com cache-buster único por probe)...", "info")

    for header_name in headers_to_test:
        buster = CacheBuster()
        url = buster.busted_url(target)
        marker = "cpbr" + secrets.token_hex(5)
        resp = client.get(url, extra_headers={header_name: marker})
        if resp is None:
            continue
        onde = classificar_reflection(resp, marker)
        if onde:
            sev = severidade_por_local(onde)
            result.findings.append(Finding(
                header=header_name,
                severidade=sev,
                titulo=f"{header_name} refletido e potencialmente fora da chave de cache",
                detalhe=(f"O valor enviado no header '{header_name}' foi refletido em {onde}. "
                         f"Se a cache não incluir esse header na chave, essa resposta pode ficar salva "
                         f"e ser servida pra outros visitantes que pedirem a mesma URL."),
                onde_refletido=onde,
                evidencia=f"marcador '{marker}' encontrado em {onde}",
            ))
            log(f"{header_name} refletido em {onde}", "warn")
        else:
            log(f"{header_name} sem reflection detectada", "ok", True, verbose)

    if not result.findings:
        result.findings.append(Finding(
            header="-", severidade="INFO",
            titulo="Nenhum unkeyed input detectado",
            detalhe=f"Nenhum dos {len(headers_to_test)} headers testados foi refletido na resposta.",
        ))


# --------------------------------------------------------------------------- #
# Relatório
# --------------------------------------------------------------------------- #

def imprimir_relatorio(result: ScanResult):
    print()
    print(Fore.GREEN + Style.BRIGHT + "═" * 70)
    print(f"  RELATÓRIO — {result.target}")
    print("═" * 70 + Style.RESET_ALL)

    print(f"\n{Fore.CYAN}Cache confirmada:{Style.RESET_ALL} "
          f"{'sim — ' + result.cache_evidencia if result.cache_confirmada else 'não confirmada via headers (testes de reflection continuam válidos)'}")

    ordem = {"ALTO": 0, "MEDIO": 1, "BAIXO": 2, "INFO": 3}
    for f in sorted(result.findings, key=lambda f: ordem.get(f.severidade, 9)):
        cor = SEV_COLOR.get(f.severidade, Fore.WHITE)
        print(f"\n{cor}[{f.severidade}]{Style.RESET_ALL} {Style.BRIGHT}{f.titulo}{Style.RESET_ALL}")
        print(f"  {f.detalhe}")
        if f.evidencia:
            print(f"  {Fore.CYAN}Evidência:{Style.RESET_ALL} {f.evidencia}")

    score = result.score()
    cor_score = Fore.RED if score < 50 else Fore.YELLOW if score < 80 else Fore.GREEN
    print()
    print(Fore.GREEN + Style.BRIGHT + "─" * 70 + Style.RESET_ALL)
    print(f"  Score de exposição: {cor_score}{Style.BRIGHT}{score}/100{Style.RESET_ALL}"
          f"  ({len(result.findings)} achados)")
    print(f"  {Fore.YELLOW}Lembrete: reflection ≠ poisoning confirmado.{Style.RESET_ALL} "
          f"Valide o impacto manualmente e com cautela antes de reportar.")
    print(Fore.GREEN + Style.BRIGHT + "─" * 70 + Style.RESET_ALL)


def exportar_json(result: ScanResult, path: str):
    payload = {
        "target": result.target,
        "started_at": result.started_at,
        "cache_confirmada": result.cache_confirmada,
        "cache_evidencia": result.cache_evidencia,
        "score": result.score(),
        "findings": [f.__dict__ for f in result.findings],
        "errors": result.errors,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    log(f"relatório JSON salvo em {path}", "ok")


def exportar_markdown(result: ScanResult, path: str):
    lines = [
        "# Relatório CachePoison BR", "",
        f"- **Alvo:** {result.target}",
        f"- **Data:** {result.started_at}",
        f"- **Cache confirmada:** {'sim — ' + result.cache_evidencia if result.cache_confirmada else 'não confirmada via headers'}",
        f"- **Score de exposição:** {result.score()}/100",
        "", "## Achados", "",
    ]
    ordem = {"ALTO": 0, "MEDIO": 1, "BAIXO": 2, "INFO": 3}
    for f in sorted(result.findings, key=lambda f: ordem.get(f.severidade, 9)):
        lines.append(f"### [{f.severidade}] {f.titulo}")
        lines.append(f.detalhe)
        if f.evidencia:
            lines.append(f"\n> Evidência: {f.evidencia}")
        lines.append("")
    lines.append("> **Lembrete:** reflection não é poisoning confirmado. Valide o impacto manualmente antes de reportar.")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    log(f"relatório Markdown salvo em {path}", "ok")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def parse_args():
    parser = argparse.ArgumentParser(
        prog="cachepoison_br.py",
        description="Reconhecimento ofensivo de Web Cache Poisoning — detecção de unkeyed input via headers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
            Exemplos:
              python3 cachepoison_br.py --target https://loja.alvo.com/home
              python3 cachepoison_br.py --target https://alvo.com/ -H "Cookie: session=abc" --json saida.json
              python3 cachepoison_br.py --target https://alvo.com/ --proxy http://127.0.0.1:8080
        """),
    )
    parser.add_argument("--target", "-t", required=True, help="URL alvo (ex: https://loja.alvo.com/home)")
    parser.add_argument("--header", "-H", action="append", default=[], metavar="'Nome: valor'",
                         help="Header HTTP adicional enviado em toda requisição (repetível, ex: cookie de sessão autorizada)")
    parser.add_argument("--extra-candidate", action="append", default=[], metavar="NOME",
                         help="Header extra a testar como candidato a unkeyed input (repetível)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout por requisição em segundos (padrão: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay em segundos entre requisições (padrão: 0.2 — seja gentil com o alvo)")
    parser.add_argument("--proxy", help="Proxy HTTP(S) para rotear as requisições (ex: http://127.0.0.1:8080 para Burp)")
    parser.add_argument("--insecure", action="store_true", help="Não valida certificado TLS")
    parser.add_argument("--json", metavar="ARQUIVO", help="Exporta o relatório em JSON")
    parser.add_argument("--markdown", metavar="ARQUIVO", help="Exporta o relatório em Markdown")
    parser.add_argument("--yes", "-y", action="store_true", help="Assume confirmação de autorização (uso em automação — use com responsabilidade)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Log detalhado de cada requisição")
    parser.add_argument("--version", action="version", version=f"CachePoison BR {__version__}")
    return parser.parse_args()


def parse_headers(raw_headers: List[str]) -> Dict[str, str]:
    headers = {}
    for item in raw_headers:
        if ":" not in item:
            log(f"header ignorado (formato inválido, use 'Nome: valor'): {item}", "warn")
            continue
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def main():
    args = parse_args()
    banner()

    if not validar_target(args.target):
        log("URL de alvo inválida. Use o formato http(s)://host/caminho", "err")
        sys.exit(1)

    if not print_disclaimer_and_confirm(args.yes):
        log("Autorização não confirmada. Encerrando.", "err")
        sys.exit(1)

    headers = parse_headers(args.header)
    client = HttpClient(
        headers=headers, timeout=args.timeout, verify_tls=not args.insecure,
        proxy=args.proxy, delay=args.delay, verbose=args.verbose,
    )

    log(f"verificando conectividade com {args.target}...", "info")
    probe = client.get(add_query_param(args.target, "cb_" + secrets.token_hex(3), secrets.token_hex(4)))
    if probe is None:
        log("não foi possível conectar ao alvo (timeout, DNS ou conexão recusada). "
            "Verifique a URL, --proxy e --insecure antes de tentar novamente.", "err")
        sys.exit(1)
    log(f"alvo respondeu (HTTP {probe.status_code}) — iniciando scan", "ok")

    result = ScanResult(target=args.target)
    try:
        detectar_cache(client, args.target, result, args.verbose)
        modulo_header_fuzzing(client, args.target, result, args.verbose, args.extra_candidate)
    except KeyboardInterrupt:
        log("interrompido pelo usuário", "warn")
    except Exception as e:
        result.errors.append(str(e))
        log(f"erro inesperado durante o scan: {e}", "err")

    imprimir_relatorio(result)
    if args.json:
        exportar_json(result, args.json)
    if args.markdown:
        exportar_markdown(result, args.markdown)


if __name__ == "__main__":
    main()