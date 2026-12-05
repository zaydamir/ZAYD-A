"""Validación SSRF del ejecutor (control 01 aprobado).

Algoritmo en 5 pasos (§3.1–§3.5) y rangos bloqueados (§4). En esta fase
NO se realiza ninguna llamada de red real: este módulo es la puerta que
decide si un destino estaría permitido, contra la allow-list S-1–S-6 en
configuración. La resolución DNS controlada (§3.3) se implementa como
validación de las IP que el llamador aporta (fixture local en las pruebas);
sin resolución real no hay rebinding posible en esta fase.

Decisiones: un destino fuera de la allow-list se rechaza ANTES de resolver
DNS; una redirección solo se sigue en S-2 (máx. 2, mismo dominio verificado);
las credenciales embebidas rechazan la petición directamente.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

from . import config

# Rangos bloqueados (control 01 §4). Sin excepción.
BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),     # loopback IPv4
    ipaddress.ip_network("::1/128"),         # loopback IPv6
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918
    ipaddress.ip_network("169.254.0.0/16"),  # enlace local / metadatos
    ipaddress.ip_network("fe80::/10"),       # enlace local IPv6
    ipaddress.ip_network("0.0.0.0/8"),       # no especificada
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("192.0.0.0/24"),    # reservada IANA
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
    ipaddress.ip_network("fc00::/7"),        # únicas locales IPv6
    ipaddress.ip_network("224.0.0.0/4"),     # multicast
    ipaddress.ip_network("ff00::/8"),        # multicast IPv6
]
BLOCKED_HOSTS = {"metadata.google.internal"}
BLOCKED_IPS = {"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}

# Esquemas permitidos por origen (§3.1).
ALLOWED_SCHEMES = {
    "S-1": {"https"}, "S-2": {"http", "https"}, "S-3": set(),
    "S-4": {"http", "https"}, "S-5": {"https"}, "S-6": {"https"},
}
ALLOWED_PORTS = {80, 443}


def normalize_host(host: str) -> str:
    """§3.1: decodifica porcentajes, pliega mayúsculas y puntos finales."""
    host = urllib.parse.unquote(host).strip().rstrip(".").lower()
    return host


def normalize_ip_literal(host: str) -> str | None:
    """Resuelve formas numéricas no canónicas de IPv4 (§3.1/§4):
    decimal (2130706433), octal (0177.0.0.1), hexadecimal (0x7f.0.0.1),
    ceros a la izquierda. Devuelve la IPv4 canónica o None si no es IP."""
    h = host.strip()
    if not h:
        return None
    # Decimal puro: un solo número.
    if re.fullmatch(r"\d+", h):
        try:
            n = int(h)
            if 0 <= n <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(n))
        except ValueError:
            return None
        return None
    parts = h.split(".")
    if len(parts) != 4:
        return None
    out = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                v = int(p, 16)
            elif len(p) > 1 and p.startswith("0"):
                v = int(p, 8)
            else:
                v = int(p, 10)
        except ValueError:
            return None
        if not 0 <= v <= 255:
            return None
        out.append(str(v))
    return ".".join(out)


def ip_is_blocked(ip_str: str) -> tuple[bool, str]:
    """Valida una IP contra §4. Devuelve (bloqueada, motivo)."""
    if ip_str in BLOCKED_IPS:
        return True, "IP de metadatos de nube bloqueada"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, "IP no válida"
    # IPv4 mapeada en IPv6: validar la interior.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        inner = str(ip.ipv4_mapped)
        blocked, motivo = ip_is_blocked(inner)
        return True, f"IPv4 mapeada en IPv6 ({inner}): {motivo}"
    for net in BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return True, f"IP en rango bloqueado {net}"
    return False, ""


class ValidationResult:
    def __init__(self, allowed: bool, reason: str = "", *, scheme: str = "",
                 host: str = "", port: int | None = None):
        self.allowed = allowed
        self.reason = reason
        self.scheme = scheme
        self.host = host
        self.port = port

    def __repr__(self):  # pragma: no cover - depuración
        return f"ValidationResult(allowed={self.allowed}, reason={self.reason!r})"


def validate_destination(*, origin: str, url: str,
                         allow_list: set[str],
                         resolved_ips: list[str] | None = None,
                         ephemeral_port: int | None = None) -> ValidationResult:
    """Valida un destino antes de cualquier petición (§3.1–§3.3).

    origin: S-1..S-6. url: destino declarado (desde la autorización, nunca
    desde un parámetro libre). allow_list: dominios exactos permitidos para
    este origen (lista A o lista B). resolved_ips: IPs que el resolver
    controlado devolvió para el dominio (en Fase 1 las aporta el llamador /
    el fixture; TODAS deben pasar). ephemeral_port: puerto del despliegue
    temporal S-4 registrado en la autorización.
    """
    if origin not in config.ALLOWED_EGRESS:
        return ValidationResult(False, f"Origen desconocido: {origin}")
    parsed = urllib.parse.urlparse(url)
    # §3.1: credenciales embebidas → rechazo directo.
    if parsed.username or parsed.password:
        return ValidationResult(False, "URL con credenciales embebidas: rechazo directo")
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES[origin]:
        return ValidationResult(False, f"Esquema no permitido para {origin}: {scheme!r}")
    host = normalize_host(parsed.hostname or "")
    if not host:
        return ValidationResult(False, "Destino sin host")
    if host in BLOCKED_HOSTS:
        return ValidationResult(False, f"Host de metadatos bloqueado: {host}")
    # IP literal en el host: normalizar y validar (§3.1, §4).
    ip_literal = normalize_ip_literal(host)
    if ip_literal is not None:
        blocked, motivo = ip_is_blocked(ip_literal)
        if blocked:
            return ValidationResult(False, motivo)
        return ValidationResult(False, "IP literal no autorizada en la allow-list")
    # §3.2: pertenencia a la allow-list, coincidencia exacta.
    if host not in {normalize_host(a) for a in allow_list}:
        return ValidationResult(False, f"Dominio fuera de la allow-list: {host}")
    port = parsed.port or (443 if scheme == "https" else 80)
    if ephemeral_port is not None and origin == "S-4" and port == ephemeral_port:
        pass
    elif port not in ALLOWED_PORTS:
        return ValidationResult(False, f"Puerto no permitido: {port}")
    # §3.3: TODAS las IP resueltas deben pasar; una sola que falle rechaza.
    for ip in resolved_ips or []:
        blocked, motivo = ip_is_blocked(ip)
        if blocked:
            return ValidationResult(False, f"IP resuelta bloqueada ({ip}): {motivo}")
    return ValidationResult(True, "Destino permitido", scheme=scheme, host=host, port=port)


def validate_redirect(*, origin: str, from_url: str, to_url: str,
                      allow_list: set[str], hops_used: int) -> ValidationResult:
    """§3.4: por defecto no se siguen redirecciones. Solo S-2, máx. 2 saltos,
    dentro del mismo dominio verificado."""
    if origin != "S-2":
        return ValidationResult(False, "Redirecciones no permitidas para este origen")
    if hops_used >= config.EGRESS_MAX_REDIRECTS_S2:
        return ValidationResult(False, "Máximo de redirecciones S-2 alcanzado (2)")
    from_host = normalize_host(urllib.parse.urlparse(from_url).hostname or "")
    result = validate_destination(origin=origin, url=to_url, allow_list=allow_list)
    if not result.allowed:
        return result
    if result.host != from_host:
        return ValidationResult(False, "Redirección fuera del dominio verificado")
    return ValidationResult(True, "Redirección permitida dentro del dominio verificado",
                            scheme=result.scheme, host=result.host, port=result.port)


def check_response_size(size_bytes: int) -> bool:
    """§3.5: respuestas mayores de 5 MB se descartan sin procesar."""
    return size_bytes <= config.EGRESS_MAX_RESPONSE_BYTES
