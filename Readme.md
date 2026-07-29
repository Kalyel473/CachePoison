# CachePoison BR

Ferramenta de reconhecimento ofensivo para **Web Cache Poisoning**  detecta
headers HTTP que influenciam a resposta da aplicação mas ficam de fora da
chave de cache (*unkeyed input*), com base na metodologia consolidada pela
pesquisa do PortSwigger sobre o tema.

## Como funciona

1. **Cache Buster Injector**  cada probe usa um parâmetro de query único
   (`cb_xxxxxx=...`), então nenhum teste desta ferramenta reutiliza a mesma
   chave de cache vista por visitantes reais.
2. **Detecção de cache**  checa headers conhecidos (`X-Cache`,
   `CF-Cache-Status`, `Age`, `X-Varnish`, etc.) pra confirmar se o alvo está
   de fato atrás de uma camada de cache.
3. **Header Fuzzer** — testa uma lista de headers clássicos (`X-Forwarded-Host`,
   `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `Forwarded`,
   entre outros) com um marcador único em cada requisição.
4. **Reflection Detector**  verifica se o marcador volta no corpo da resposta
   ou em headers como `Location`, `Content-Security-Policy` e `Link`.
5. **Relatório consolidado**  severidade por achado + score de exposição de
   0 a 100, exportável em JSON ou Markdown.

## ⚠️ Aviso legal

Use **somente** em ativos para os quais você tem autorização explícita:
programa de bug bounty com este alvo no escopo, contrato de pentest assinado,
ou ambiente de laboratório próprio.

A ferramenta detecta candidatos a unkeyed input  ela não confirma
poisoning real**. Confirmar exploração de fato exigiria repetir a
requisição sem o cache-buster, o que afetaria visitantes reais; isso não é
automatizado aqui de propósito. Trate cada achado como ponto de partida
para validação manual e cuidadosa, nunca como prova definitiva.

Testes não autorizados podem configurar crime nos termos da **Lei
12.737/2012** e o acesso indevido a dados de terceiros pode violar a
**LGPD (Lei 13.709/2018)**. O uso desta ferramenta é de inteira
responsabilidade de quem a executa.

## Instalação

```bash
pip install -r requirements.txt
```

Requer Python 3.8+.

## Uso

```bash
python3 cachepoison_br.py --target https://loja.alvo.com/home
```

Ao rodar, a ferramenta exibe o aviso legal e pede confirmação explícita
(digite `CONFIRMO`) antes de enviar qualquer requisição.

### Opções úteis

```bash
# com cookie de sessão de um usuário autorizado no programa
python3 cachepoison_br.py -t https://alvo.com/pagina -H "Cookie: session=abc123"

# roteando pelo Burp Suite
python3 cachepoison_br.py -t https://alvo.com/pagina --proxy http://127.0.0.1:8080

# testando um header adicional, além da lista padrão
python3 cachepoison_br.py -t https://alvo.com/pagina --extra-candidate "X-Custom-Forward"

# exportando relatório
python3 cachepoison_br.py -t https://alvo.com/pagina --json relatorio.json --markdown relatorio.md
```

Rode `python3 cachepoison_br.py --help` para ver todas as opções.

## Testando localmente (sem tocar em nenhum alvo real)

O repositório inclui `lab_alvo_vulneravel.py`, um servidor local que simula
de propósito o cenário clássico (header usado para montar um link absoluto,
sem entrar na chave de cache):

```bash
python3 lab_alvo_vulneravel.py
# em outro terminal:
python3 cachepoison_br.py --target http://127.0.0.1:8766/home --yes
```

## Severidades

| Nível | Significado |
|---|---|
| ALTO | Reflection em header `Location` — unkeyed input combinado com redirect controlável |
| MÉDIO | Reflection no corpo da resposta ou em outros headers |
| BAIXO / INFO | Nenhuma reflection detectada no header testado |

## Estrutura

Arquivo único (`cachepoison_br.py`), sem necessidade de API key, dependências
mínimas (`requests` + `colorama`).

## Licença

 Cybersegurança na Prática.