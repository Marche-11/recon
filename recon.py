#!/usr/bin/env python3
"""
recon.py — triador de programas y mapeador de superficie web.

Para que existe
---------------
Automatiza SOLO la parte de lectura del trabajo de bug bounty: enumerar
subdominios desde registros publicos, mapear la superficie de una app web
leyendo su propio JavaScript, y verificar si una entrada se refleja sin
escapar. Nada de explotacion, nada de escalada, nada de exfiltracion.

Reglas que hacen esto una herramienta de investigacion y no un arma:

  1. PORTERO DE ALCANCE. Todo comando que mande una peticion a un objetivo
     exige que el host este en scope.json con activo=true. Si no esta, se
     niega y no manda nada.
  2. VOLUMEN MANUAL. Una pausa entre peticiones (--pausa, 1s por defecto) y
     un techo duro de peticiones por corrida (--max, 60 por defecto). Esto
     NO es un escaner y no debe convertirse en uno: casi todos los programas
     excluyen "automated scanner reports" y prohiben el trafico masivo.
  3. SOLO LECTURA. No manda POST, no sube archivos, no prueba credenciales.
  4. SIN DATOS PERSONALES. User-Agent genernico. Nunca el nombre, correo ni
     handle del investigador en una peticion.

Uso
---
  python recon.py scope
  python recon.py subs ejemplo.com
  python recon.py surface https://app.ejemplo.com/
  python recon.py reflect "https://app.ejemplo.com/buscar?q=FUZZ"

Python 3.9+, solo biblioteca estandar. No instala nada.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from fnmatch import fnmatch

AQUI = os.path.dirname(os.path.abspath(__file__))
SCOPE = os.path.join(AQUI, "scope.json")
SALIDA = os.path.join(AQUI, "salida")

UA = "security-research-client/1.0"
TIMEOUT = 30

# Firmas de servicios cuyo subdominio se puede reclamar si el proyecto murio.
# Fuente: patrones publicos de can-i-take-over-xyz.
FIRMAS_TAKEOVER = {
    "Vercel": ["DEPLOYMENT_NOT_FOUND", "The deployment could not be found"],
    "GitHub Pages": ["There isn't a GitHub Pages site here"],
    "Heroku": ["No such app", "herokucdn.com/error-pages/no-such-app"],
    "AWS S3": ["NoSuchBucket", "The specified bucket does not exist"],
    "Netlify": ["Not Found - Request ID"],
    "Shopify": ["Sorry, this shop is currently unavailable"],
    "Fastly": ["Fastly error: unknown domain"],
    "Surge.sh": ["project not found"],
    "Zendesk": ["Help Center Closed"],
    "Webflow": ["The page you are looking for doesn't exist or has been moved"],
    "Readme.io": ["Project doesnt exist... yet!"],
    "Ghost": ["The thing you were looking for is no longer here"],
}


# ---------------------------------------------------------------- utilidades

class Freno:
    """Pausa entre peticiones y techo duro de peticiones por corrida."""

    def __init__(self, pausa: float, maximo: int) -> None:
        self.pausa = pausa
        self.maximo = maximo
        self.usadas = 0
        self._ultima = 0.0

    def pedir(self) -> None:
        if self.usadas >= self.maximo:
            raise SystemExit(
                f"\n[FRENO] Techo de {self.maximo} peticiones alcanzado.\n"
                "        Es a proposito: esto no es un escaner. Si de verdad\n"
                "        necesitas mas, subilo con --max y asumi que el\n"
                "        programa puede considerarlo trafico automatizado."
            )
        espera = self.pausa - (time.time() - self._ultima)
        if espera > 0:
            time.sleep(espera)
        self.usadas += 1
        self._ultima = time.time()


_CTX: "ssl.SSLContext | None" = None
_OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"


def contexto_tls() -> ssl.SSLContext:
    """
    Contexto TLS que de verdad verifica en Windows.

    Python en Windows NO usa el almacen de certificados del sistema, asi que
    ssl.create_default_context() por si solo falla con
    CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate.
    Aqui se cargan las raices desde el almacen de Windows a mano.
    Verificado en esta laptop: 61 certificados, HTTPS funcionando.
    """
    global _CTX
    if _CTX is not None:
        return _CTX
    ctx = ssl.create_default_context()
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        pems = []
        for almacen in ("ROOT", "CA"):
            try:
                for cert, enc, confianza in ssl.enum_certificates(almacen):
                    sirve = confianza is True or (
                        isinstance(confianza, (set, frozenset))
                        and _OID_SERVER_AUTH in confianza
                    )
                    if enc == "x509_asn" and sirve:
                        pems.append(ssl.DER_cert_to_PEM_cert(cert))
            except Exception:
                pass
        if pems:
            try:
                ctx.load_verify_locations(cadata="".join(pems))
            except Exception:
                pass
    _CTX = ctx
    return ctx


# Cabeceras exigidas por el programa en curso. Las pone exigir_alcance() al
# autorizar, y traer() las manda en TODAS las peticiones.
#
# Varios programas obligan a identificar el trafico de prueba. HackerOne, por
# ejemplo: "Set a custom HTTP header in all testing traffic", con el formato
# `X-Bug-Bounty: HackerOne-<username>` o `X-Bug-Bounty: <toolname>`. Sin eso no
# pueden separar tu trafico del de otro investigador, y el reporte puede caer.
#
# Por defecto va el identificador de herramienta, que cumple la politica sin
# poner tu handle en la red. Si querés que el trafico quede atribuido a vos,
# cambialo a `HackerOne-<tu-handle>` en scope.json.
_CABECERAS_PROGRAMA: dict[str, str] = {}


def traer(url: str, freno: Freno, cabeceras: "dict | None" = None) -> tuple[int, dict, bytes]:
    """GET simple. Devuelve (codigo, cabeceras, cuerpo). Nunca lanza por HTTP."""
    freno.pedir()
    h = {"User-Agent": UA}
    h.update(_CABECERAS_PROGRAMA)
    if cabeceras:
        h.update(cabeceras)
    pedido = urllib.request.Request(url, headers=h)
    ctx = contexto_tls()
    try:
        with urllib.request.urlopen(pedido, timeout=TIMEOUT, context=ctx) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), (e.read() or b"")
    except Exception as e:                                   # red, DNS, TLS
        return 0, {}, str(e).encode("utf-8", "replace")


def cargar_scope() -> list[dict]:
    if not os.path.exists(SCOPE):
        raise SystemExit(f"No existe {SCOPE}. Crealo antes de usar esto.")
    with open(SCOPE, encoding="utf-8") as f:
        datos = json.load(f)
    return [p for p in datos.get("programas", []) if p.get("activo")]


def autorizado(host: str) -> tuple[bool, str]:
    """True si el host cae en algun programa activo de scope.json."""
    host = host.lower().strip().rstrip(".")
    for p in cargar_scope():
        for patron in p.get("hosts", []):
            patron = patron.lower().strip()
            if host == patron or fnmatch(host, patron):
                return True, p.get("nombre", "?")
    return False, ""


def programa_de(host: str) -> "dict | None":
    """El bloque de scope.json que autoriza este host, o None."""
    host = host.lower().strip().rstrip(".")
    for p in cargar_scope():
        for patron in p.get("hosts", []):
            if host == patron.lower().strip() or fnmatch(host, patron.lower().strip()):
                return p
    return None


def exigir_alcance(host: str) -> str:
    ok, programa = autorizado(host)
    if ok:
        bloque = programa_de(host) or {}
        cab = bloque.get("cabeceras") or {}
        if cab:
            _CABECERAS_PROGRAMA.clear()
            _CABECERAS_PROGRAMA.update({str(k): str(v) for k, v in cab.items()})
            print("  cabeceras exigidas por el programa, en todas las peticiones:")
            for k, v in _CABECERAS_PROGRAMA.items():
                print(f"    {k}: {v}")
        else:
            print(
                "  [aviso] este programa no tiene 'cabeceras' en scope.json.\n"
                "          Si su politica exige identificar el trafico de prueba\n"
                "          (HackerOne lo exige), agregalas antes de seguir."
            )
    if not ok:
        activos = cargar_scope()
        print(f"\n[PORTERO] '{host}' no esta en alcance. No mando nada.\n")
        if activos:
            print("Hosts autorizados ahora mismo:")
            for p in activos:
                print(f"  {p.get('nombre')}:")
                for h in p.get("hosts", []):
                    print(f"    - {h}")
        else:
            print("No hay ningun programa con activo=true en scope.json.")
        print(
            "\nAgregalo a scope.json SOLO despues de leer el brief completo,\n"
            "incluida la seccion de terminos del final: ahi es donde viven las\n"
            "clausulas que degradan o excluyen hallazgos.\n"
        )
        raise SystemExit(2)
    return programa


def guardar(nombre: str, texto: str) -> str:
    os.makedirs(SALIDA, exist_ok=True)
    ruta = os.path.join(SALIDA, nombre)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(texto)
    return ruta


def host_de(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower()


# ------------------------------------------------------------------- comandos

def cmd_scope(_args) -> None:
    activos = cargar_scope()
    if not activos:
        print("Ningun programa activo en scope.json.")
        return
    print(f"{len(activos)} programa(s) activo(s):\n")
    for p in activos:
        print(f"  {p.get('nombre')}  [{p.get('plataforma', '?')}]")
        print(f"    brief:      {p.get('brief', '-')}")
        print(f"    autorizado: {p.get('autorizado_el', '-')}")
        for h in p.get("hosts", []):
            print(f"      - {h}")
        if p.get("notas"):
            print(f"    notas: {p['notas']}")
        print()


def _ct_certspotter(dominio: str, freno: Freno) -> set[str]:
    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={urllib.parse.quote(dominio)}"
        "&include_subdomains=true&expand=dns_names"
    )
    code, _, cuerpo = traer(url, freno)
    if code != 200:
        print(f"    CertSpotter devolvio {code}")
        return set()
    try:
        certs = json.loads(cuerpo)
    except Exception:
        return set()
    nombres: set[str] = set()
    for c in certs:
        for n in c.get("dns_names", []):
            n = n.lower().lstrip("*.").rstrip(".")
            if n == dominio or n.endswith("." + dominio):
                nombres.add(n)
    print(f"    CertSpotter: {len(certs)} certificados")
    return nombres


def _ct_crtsh(dominio: str, freno: Freno) -> set[str]:
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dominio)}&output=json"
    code, _, cuerpo = traer(url, freno)
    if code != 200:
        print(f"    crt.sh devolvio {code} (suele caerse, no es tu culpa)")
        return set()
    try:
        filas = json.loads(cuerpo)
    except Exception:
        return set()
    nombres: set[str] = set()
    for fila in filas:
        for n in str(fila.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n == dominio or n.endswith("." + dominio):
                nombres.add(n)
    print(f"    crt.sh: {len(filas)} filas")
    return nombres


def _cname(host: str) -> str:
    """CNAME con nslookup. Best-effort: si no esta, devuelve cadena vacia."""
    try:
        r = subprocess.run(
            ["nslookup", "-type=CNAME", host],
            capture_output=True, text=True, timeout=15,
        )
        m = re.search(r"canonical name\s*=\s*([A-Za-z0-9._-]+)", r.stdout, re.I)
        return m.group(1).rstrip(".") if m else ""
    except Exception:
        return ""


def cmd_subs(args) -> None:
    dominio = args.dominio.lower().strip().rstrip(".")
    programa = exigir_alcance(dominio)
    freno = Freno(args.pausa, args.max)

    print(f"\n[{programa}] subdominios de {dominio}")
    print("\n  1. Registros publicos de certificados (cero trafico al objetivo)")
    nombres = _ct_certspotter(dominio, freno)
    if len(nombres) < 5:
        print("    pocos resultados, probando crt.sh tambien")
        nombres |= _ct_crtsh(dominio, freno)

    if not nombres:
        print("\n  Nada. Puede ser que las fuentes esten caidas; reintenta luego.")
        return

    nombres_ord = sorted(nombres)
    print(f"\n  {len(nombres_ord)} subdominio(s) unico(s)\n")

    print("  2. Resolucion DNS y huella HTTP")
    filas = []
    for h in nombres_ord:
        ok, _ = autorizado(h)
        if not ok:
            filas.append((h, "", "FUERA DE ALCANCE", "", "no tocado"))
            continue
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(h, None)})
            a = ",".join(ips[:3])
        except Exception:
            a = ""
        cn = _cname(h) if args.cname else ""
        if not a:
            filas.append((h, cn, "SIN-DNS", "", "certificado emitido pero no resuelve"))
            continue
        code, cab, cuerpo = traer(f"https://{h}/", freno)
        texto = cuerpo[:4000].decode("utf-8", "replace")
        servicio = ""
        for nombre_srv, marcas in FIRMAS_TAKEOVER.items():
            if any(m.lower() in texto.lower() for m in marcas):
                servicio = nombre_srv
                break
        titulo = ""
        mt = re.search(r"<title[^>]*>([^<]{0,60})", texto, re.I)
        if mt:
            titulo = mt.group(1).strip()
        aviso = f"*** POSIBLE TAKEOVER ({servicio}) ***" if servicio else ""
        filas.append((h, cn, str(code), titulo, aviso))

    ancho = max(len(f[0]) for f in filas) + 2
    print()
    for h, cn, code, titulo, aviso in filas:
        print(f"  {h:<{ancho}} {code:<16} {titulo[:34]:<36} {aviso}")
        if cn:
            print(f"  {'':<{ancho}} CNAME -> {cn}")

    lineas = [f"# subdominios de {dominio}", ""]
    lineas += [f"{f[0]}\t{f[1]}\t{f[2]}\t{f[3]}\t{f[4]}" for f in filas]
    print(f"\n  guardado en {guardar(f'subs_{dominio}.txt', chr(10).join(lineas))}")
    print(f"  peticiones usadas: {freno.usadas}/{freno.maximo}")

    if not any("TAKEOVER" in f[4] for f in filas):
        print(
            "\n  Sin firmas de takeover. OJO: antes de perseguir uno, revisa que\n"
            "  el programa lo pague y que no lo degrade en sus terminos."
        )


def cmd_surface(args) -> None:
    url = args.url
    host = host_de(url)
    programa = exigir_alcance(host)
    freno = Freno(args.pausa, args.max)

    print(f"\n[{programa}] superficie de {url}\n")
    code, cab, cuerpo = traer(url, freno)
    html = cuerpo.decode("utf-8", "replace")
    print(f"  HTTP {code}  |  {len(cuerpo)} bytes")

    # El CSP es un regalo: connect-src enumera la API que el navegador puede
    # llamar, o sea el backend, sin tener que adivinar ni una ruta.
    csp = cab.get("Content-Security-Policy") or cab.get("content-security-policy")
    if csp:
        print("\n  --- CSP (connect-src = lista blanca del backend) ---")
        for d in csp.split(";"):
            d = d.strip()
            if d.split(" ")[0].lower() in (
                "connect-src", "default-src", "frame-ancestors", "script-src",
                "form-action",
            ):
                print(f"    {d[:300]}")
    else:
        print("\n  Sin CSP.")

    for h in ("X-Frame-Options", "Strict-Transport-Security", "Referrer-Policy"):
        if h.lower() in {k.lower() for k in cab}:
            print(f"    {h}: presente")

    enlaces = sorted({m for m in re.findall(r'href="(/[^"#?]{1,60})"', html)
                      if "_next/static" not in m and not m.endswith(
                          (".ico", ".png", ".jpg", ".svg", ".css"))})
    if enlaces:
        print(f"\n  --- {len(enlaces)} enlace(s) interno(s) ---")
        for e in enlaces[:40]:
            print(f"    {e}")

    formularios = re.findall(r'<form[^>]*>', html)
    if formularios:
        print(f"\n  --- {len(formularios)} formulario(s) ---")
        for f in formularios[:12]:
            accion = re.search(r'action="([^"]*)"', f)
            metodo = re.search(r'method="([^"]*)"', f)
            print(f"    action={accion.group(1) if accion else '(ninguno: React)'}"
                  f"  method={metodo.group(1) if metodo else 'GET'}")
        campos = re.findall(r'<(?:input|button|select)[^>]*name="([^"]+)"', html)
        if campos:
            print(f"    campos con nombre: {', '.join(sorted(set(campos))[:25])}")

    # Los bundles no siempre viven en el mismo origen: app.pullrequest.com carga
    # su JS desde webclient.pullrequest.com. Si solo buscaramos rutas relativas
    # nos perderiamos justo donde esta la logica. Asi que capturamos las dos
    # formas, y las absolutas pasan por el portero antes de tocarlas.
    base = f"{urllib.parse.urlparse(url).scheme}://{host}"
    crudas = set(re.findall(r'(?:src|href)="([^"]*?\.js(?:\?[^"]*)?)"', html))
    rutas_js, fuera = [], []
    for r in sorted(crudas):
        if r.startswith("//"):
            r = "https:" + r
        if r.startswith("http"):
            h = host_de(r)
            if autorizado(h)[0]:
                rutas_js.append(r)
            else:
                fuera.append(r)
        elif r.startswith("/"):
            rutas_js.append(base + r)

    if fuera:
        hosts_fuera = sorted({host_de(f) for f in fuera})
        print(f"\n  --- {len(fuera)} bundle(s) en hosts FUERA de alcance, no tocados ---")
        for h in hosts_fuera:
            print(f"    {h}")
        print("    Si alguno es del mismo programa, agregalo a scope.json.")

    if not rutas_js:
        print("\n  Sin bundles JS alcanzables.")
        return

    print(f"\n  --- {len(rutas_js)} bundle(s) JS en alcance, bajando ---")
    todo: list[str] = []
    for u in rutas_js[: args.bundles]:
        c, _, b = traer(u, freno)
        if c == 200:
            todo.append(b.decode("utf-8", "replace"))
    js = "\n".join(todo)
    print(f"    {len(js)} caracteres de JavaScript")

    hallazgos = {
        "rutas de API": sorted(set(re.findall(r'"(/api/[A-Za-z0-9_./-]{1,60})"', js))),
        "rutas con variable": sorted(set(re.findall(r'`(/[a-z][A-Za-z0-9_-]*/\$\{[^`]{0,40})`', js))),
        "env publicas": sorted(set(re.findall(r'\b([A-Z][A-Z0-9_]*PUBLIC[A-Z0-9_]*)\b', js))),
        "ids de server action (hex 40)": sorted(set(re.findall(r'"([0-9a-f]{40})"', js))),
        "endpoints absolutos": sorted(set(re.findall(
            r'"(https://[a-z0-9.-]+\.[a-z]{2,}/[A-Za-z0-9_./-]{0,40})"', js)))[:25],
    }
    for titulo, items in hallazgos.items():
        if items:
            print(f"\n  --- {titulo} ({len(items)}) ---")
            for i in items[:25]:
                print(f"    {i}")

    if hallazgos["ids de server action (hex 40)"]:
        print(
            "\n  OJO con los hex de 40: Sentry guarda el commit en un campo\n"
            "  'release' con el mismo formato. Lee el contexto antes de tratarlo\n"
            "  como un endpoint. Hoy me paso dos veces."
        )

    guardar("surface_" + re.sub(r"[^a-z0-9]+", "_", host) + ".json",
            json.dumps({"url": url, "csp": csp, "enlaces": enlaces,
                        "hallazgos": hallazgos}, indent=2, ensure_ascii=False))
    print(f"\n  guardado en {SALIDA}")
    print(f"  peticiones usadas: {freno.usadas}/{freno.maximo}")


H1_GQL = "https://hackerone.com/graphql"


def _h1(query: str, freno: Freno) -> dict:
    """POST al GraphQL publico de HackerOne. Responde sin autenticar."""
    freno.pedir()
    datos = json.dumps({"query": query}).encode()
    pedido = urllib.request.Request(
        H1_GQL, data=datos,
        headers={"Content-Type": "application/json", "User-Agent": UA},
    )
    try:
        with urllib.request.urlopen(pedido, timeout=TIMEOUT,
                                    context=contexto_tls()) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"errors": [{"message": str(e)}]}


def cmd_h1(args) -> None:
    """
    Lista programas publicos de HackerOne por barrera de Signal.

    Para que: HackerOne exige Signal POR PROGRAMA. Si tu Signal esta por
    debajo del `target_signal` de un programa, no podes enviar — y el Signal
    solo sube cuando te trian o resuelven un reporte. Circulo cerrado.
    La salida de aqui son los programas donde SI podes enviar hoy.

    Esto no toca ningun objetivo: solo consulta el directorio de HackerOne.
    Por eso no pasa por el portero de alcance.
    """
    # el techo de peticiones no puede quedar por debajo del de paginas, o el
    # barrido se corta en silencio y el resultado parece completo
    freno = Freno(args.pausa, max(args.max, args.paginas + 5))
    campos = ("handle name submission_state offers_bounties only_cleared_hackers "
              "base_bounty average_bounty_lower_amount "
              "response_efficiency_percentage resolved_report_count "
              "signal_requirements_setting{target_signal}")

    print("\n  consultando el directorio publico de HackerOne")
    equipos, cursor = [], None
    for _ in range(args.paginas):
        desp = f',after:"{cursor}"' if cursor else ""
        r = _h1("{teams(first:100%s){pageInfo{hasNextPage endCursor}"
                "edges{node{%s}}}}" % (desp, campos), freno)
        if "errors" in r:
            print("  error:", [e.get("message") for e in r["errors"]][:2])
            break
        t = r["data"]["teams"]
        equipos += [x["node"] for x in t["edges"]]
        if not t["pageInfo"]["hasNextPage"]:
            completo = True
            break
        cursor = t["pageInfo"]["endCursor"]
    else:
        completo = False
    print(f"  {len(equipos)} programas en el directorio")
    if not completo:
        print("  *** BARRIDO INCOMPLETO: quedaban mas paginas. Suba --paginas.")
        print("  *** No concluya nada de esta lista: faltan programas.")

    def señal(x):
        s = x.get("signal_requirements_setting")
        return None if not s else s.get("target_signal")

    abiertos = [x for x in equipos
                if x.get("submission_state") == "open"
                and not x.get("only_cleared_hackers")]
    cabe = [x for x in abiertos
            if señal(x) is None or señal(x) <= args.signal]
    # Lo que importa para que te TRIEN no es cuanto pagan: es que respondan,
    # y que el terreno no este exprimido.
    cabe.sort(key=lambda x: (-(x.get("response_efficiency_percentage") or 0),
                             x.get("resolved_report_count") or 0))

    print(f"  {len(abiertos)} con envios abiertos | "
          f"{len(cabe)} con Signal requerido <= {args.signal}\n")
    print(f"  {'programa':<26} {'handle':<20} {'signal':>6} {'resp':>5} "
          f"{'resueltos':>9}  paga")
    print("  " + "-" * 78)
    for x in cabe[: args.limite]:
        s = señal(x)
        s = "-" if s is None else f"{s:g}"
        ef = x.get("response_efficiency_percentage")
        paga = f"${x.get('base_bounty')}" if x.get("offers_bounties") else "no"
        print(f"  {(x.get('name') or '')[:25]:<26} {x['handle'][:19]:<20} {s:>6} "
              f"{(str(ef) + '%') if ef is not None else '-':>5} "
              f"{x.get('resolved_report_count') or 0:>9}  {paga}")

    guardar("h1_programas.json", json.dumps(cabe, indent=2, ensure_ascii=False))
    print(f"\n  guardado en {SALIDA}")
    print("\n  'resp' es response_efficiency_percentage: que tan confiablemente")
    print("  responden. Para subir Signal lo que hace falta es que te TRIEN,")
    print("  asi que eso pesa mas que el monto. 'resueltos' alto = terreno")
    print("  trabajado (tu propio metodo: mas de ~300 y lo facil se fue).")
    print("\n  Antes de elegir: corre 'h1 --politica <handle>' y lee su regla")
    print("  sobre IA. Varias ahora exigen declararla, y una pone una palabra")
    print("  trampa para detectar reportes generados por IA.")


def cmd_h1_politica(args) -> None:
    """Trae la politica de un programa y marca sus reglas sobre IA."""
    freno = Freno(args.pausa, args.max)
    r = _h1('{team(handle:"%s"){name offers_bounties base_bounty '
            'average_bounty_lower_amount response_efficiency_percentage '
            'resolved_report_count submission_state policy '
            'signal_requirements_setting{target_signal}}}' % args.politica, freno)
    t = (r.get("data") or {}).get("team")
    if not t:
        print("  sin datos:", [e.get("message") for e in r.get("errors", [])][:2])
        return
    s = (t.get("signal_requirements_setting") or {}).get("target_signal")
    print(f"\n  {t.get('name')}  [{args.politica}]")
    print(f"    envios: {t.get('submission_state')} | signal requerido: {s}")
    print(f"    paga: {t.get('offers_bounties')} | base: ${t.get('base_bounty')} "
          f"| promedio: ${t.get('average_bounty_lower_amount')}")
    print(f"    eficiencia de respuesta: {t.get('response_efficiency_percentage')}% "
          f"| resueltos: {t.get('resolved_report_count')}")
    pol = t.get("policy") or ""
    print(f"    politica: {len(pol)} caracteres")

    patrones = [r"\bAI\b", r"\bLLM", r"artificial intelligence", r"AI-generated",
                r"AI-assisted", r"generative", r"automated scan", r"automated tool"]
    vistos = []
    for p in patrones:
        for m in re.finditer(p, pol, re.I):
            frag = re.sub(r"\s+", " ", pol[max(0, m.start() - 230): m.start() + 260])
            vistos.append((m.group(0), frag))
            break
    if vistos:
        print(f"\n    --- {len(vistos)} regla(s) sobre IA o automatizacion ---")
        for termino, frag in vistos:
            print(f"\n    [{termino}] ...{frag}...")
        print("\n    LEELAS. Van de 'declarala' a 'palabra trampa para detectar IA'.")
    else:
        print("\n    Sin menciones de IA ni de automatizacion en la politica.")
    guardar(f"h1_politica_{args.politica}.md", pol)
    print(f"\n    politica completa guardada en {SALIDA}")


def cmd_reflect(args) -> None:
    """Manda un marcador benigno y reporta si se escapa en los 3 contextos."""
    plantilla = args.url
    if "FUZZ" not in plantilla:
        raise SystemExit("La URL necesita el marcador FUZZ donde va la entrada.")
    host = host_de(plantilla)
    programa = exigir_alcance(host)
    freno = Freno(args.pausa, args.max)

    marca = "zq7x"
    # Benigno a proposito: solo caracteres especiales, nada ejecutable.
    carga = f"{marca}<>\"'{marca}"
    url = plantilla.replace("FUZZ", urllib.parse.quote(carga, safe=""))

    print(f"\n[{programa}] reflejo en {host}")
    print(f"  entrada: {carga}\n")
    code, _, cuerpo = traer(url, freno)
    html = cuerpo.decode("utf-8", "replace")
    print(f"  HTTP {code}  |  {len(cuerpo)} bytes")

    if marca not in html:
        print("\n  El valor no aparece en la respuesta. No hay reflejo server-side.")
        print("  (Puede reflejarse en el cliente: eso solo se ve con el navegador.)")
        return

    print(f"\n  Reflejado {html.count(marca)} vez/veces. Contextos:\n")
    peor = False
    for etiqueta, patron, malo in (
        ("crudo (< y > sin tocar)", re.escape(marca) + r"<>", True),
        ("entidades HTML", re.escape(marca) + r"&lt;&gt;", False),
        ("escape unicode (dentro de <script>)", re.escape(marca) + r"\\u003c", False),
        ("percent-encoded (en una URL)", re.escape(marca) + r"%3C%3E", False),
    ):
        hay = re.search(patron, html, re.I) is not None
        if hay:
            marcador = "  <<< SIN ESCAPAR" if malo else ""
            print(f"    [si] {etiqueta}{marcador}")
            if malo:
                peor = True
        else:
            print(f"    [no] {etiqueta}")

    print("\n  Muestras:")
    for m in list(re.finditer(re.escape(marca), html))[:4]:
        frag = html[max(0, m.start() - 50): m.start() + 60].replace("\n", " ")
        print(f"    ...{frag}...")

    if peor:
        print(
            "\n  *** Hay un contexto sin escapar. Eso puede ser inyeccion de HTML\n"
            "  reflejada. ANTES de escribir el reporte: confirma que el programa\n"
            "  pague ese impacto, y que no excluya 'reflected plain text\n"
            "  injection' sin excluir la version HTML. Son lineas distintas."
        )
    else:
        print(
            "\n  Escapado en todos los contextos donde aparece. No hay inyeccion\n"
            "  por aqui. Descartalo y anotalo para no volver a probarlo."
        )
    print(f"\n  peticiones usadas: {freno.usadas}/{freno.maximo}")


# ---------------------------------------------------------------------- main

def main() -> None:
    p = argparse.ArgumentParser(
        prog="recon.py",
        description="Triador de programas y mapeador de superficie. Solo lectura, "
                    "con portero de alcance y techo de peticiones.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    def comunes(sp):
        sp.add_argument("--pausa", type=float, default=1.0,
                        help="segundos entre peticiones (def 1.0)")
        sp.add_argument("--max", type=int, default=60,
                        help="techo de peticiones por corrida (def 60)")

    sub.add_parser("scope", help="muestra los programas autorizados").set_defaults(
        func=cmd_scope)

    s = sub.add_parser("subs", help="subdominios desde registros de certificados")
    s.add_argument("dominio")
    s.add_argument("--cname", action="store_true",
                   help="tambien resuelve CNAME con nslookup (mas lento)")
    comunes(s)
    s.set_defaults(func=cmd_subs)

    s = sub.add_parser("surface", help="mapea rutas, API, env y CSP de una app web")
    s.add_argument("url")
    s.add_argument("--bundles", type=int, default=25,
                   help="cuantos bundles JS bajar (def 25)")
    comunes(s)
    s.set_defaults(func=cmd_surface)

    s = sub.add_parser("h1", help="programas de HackerOne por barrera de Signal")
    s.add_argument("--signal", type=float, default=0.0,
                   help="tu Signal: muestra programas que pidan <= esto (def 0)")
    s.add_argument("--paginas", type=int, default=80,
                   help="paginas de 100 del directorio (def 80; el "
                        "directorio tenia 6343 programas = 64 paginas "
                        "en nov-2026)")
    s.add_argument("--limite", type=int, default=40,
                   help="cuantos programas imprimir (def 40)")
    s.add_argument("--politica", metavar="HANDLE",
                   help="en vez de listar, trae la politica de ESE programa y "
                        "marca sus reglas sobre IA")
    comunes(s)
    s.set_defaults(func=lambda a: cmd_h1_politica(a) if a.politica else cmd_h1(a))

    s = sub.add_parser("reflect", help="revisa el escapado de una entrada reflejada")
    s.add_argument("url", help="URL con el marcador FUZZ donde va la entrada")
    comunes(s)
    s.set_defaults(func=cmd_reflect)

    args = p.parse_args()
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\ncortado.")


if __name__ == "__main__":
    main()
