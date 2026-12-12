#!/usr/bin/env python3
"""Root-owned L7 credential injection reverse proxy for wsl-agent-sandbox.

Listens on 127.0.0.1:3129 and injects real Authorization / API key headers ONLY
for strictly matching allowlisted upstream routes configured in root-only
/etc/wsl-agent-sandbox/credential-proxy.json after verifying the per-seed
placeholder token presented by the client.
"""

import base64
import fnmatch
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import selectors
import socket
import socketserver
import ssl
import sys
from urllib.parse import parse_qsl, urlencode, urlparse

CONFIG_FILE = sys.argv[1] if len(sys.argv) > 1 else "/etc/wsl-agent-sandbox/credential-proxy.json"
EGRESS_ALLOWLIST_FILE = sys.argv[2] if len(sys.argv) > 2 else "/etc/wsl-agent-sandbox/egress-allowlist.json"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 3129
UPSTREAM_TIMEOUT = 300.0
TUNNEL_IDLE_TIMEOUT = 600.0
MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024
ALLOW_INSECURE_HTTP_FOR_TEST = False
ALLOW_INSECURE_CONNECT_UPSTREAM_MAP = {}
ALLOWED_MITM_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds MAX_REQUEST_BODY_BYTES."""
RESOLVER = socket.getaddrinfo

PRESETS = {
    "llm-apis": ["generativelanguage.googleapis.com", "api.anthropic.com", "api.openai.com"],
    "github": ["github.com", "*.github.com", "*.githubusercontent.com"],
    "npm": ["registry.npmjs.org"],
    "pypi": ["pypi.org", "files.pythonhosted.org"],
    "apt": ["archive.ubuntu.com", "security.ubuntu.com", "*.archive.ubuntu.com"],
}

HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})


def load_proxy_config(path=CONFIG_FILE):
    """Load credential-proxy config including listenPort, allowedCallerUid, tlsMitm, and routes."""
    default_cfg = {
        "listenPort": LISTEN_PORT,
        "allowedCallerUid": None,
        "tlsMitm": None,
        "routes": {},
    }
    if not os.path.isfile(path):
        return default_cfg
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return default_cfg
    except (OSError, ValueError):
        return default_cfg

    raw_port = data.get("listenPort")
    listen_port = LISTEN_PORT
    if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535:
        listen_port = raw_port

    raw_uid = data.get("allowedCallerUid")
    allowed_uid = None
    if isinstance(raw_uid, int) and not isinstance(raw_uid, bool) and raw_uid >= 0:
        allowed_uid = raw_uid

    tls_mitm = None
    raw_mitm = data.get("tlsMitm")
    if isinstance(raw_mitm, dict):
        cert_file = raw_mitm.get("certFile")
        key_file = raw_mitm.get("keyFile")
        raw_hosts = raw_mitm.get("hosts")
        if (
            isinstance(cert_file, str) and cert_file
            and isinstance(key_file, str) and key_file
            and isinstance(raw_hosts, dict) and raw_hosts
        ):
            hosts = {}
            for h, svc in raw_hosts.items():
                if isinstance(h, str) and h.strip() and isinstance(svc, str) and svc.strip():
                    hosts[h.strip().lower().rstrip(".")] = svc.strip()
            if hosts:
                tls_mitm = {
                    "certFile": cert_file,
                    "keyFile": key_file,
                    "hosts": hosts,
                }

    routes = data.get("routes", {})
    return {
        "listenPort": listen_port,
        "allowedCallerUid": allowed_uid,
        "tlsMitm": tls_mitm,
        "routes": routes if isinstance(routes, dict) else {},
    }


def load_routes(path=CONFIG_FILE):
    return load_proxy_config(path)["routes"]


def _format_proc_net_addr(ip_obj, port):
    """Format an IPv4 or IPv6 address + port as uppercase hex strings for /proc/net/tcp{,6}."""
    port_hex = f"{int(port):04X}"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        ip_hex = f"{int.from_bytes(ip_obj.packed, sys.byteorder):08X}"
        mapped_hex = f"0000000000000000FFFF0000{ip_hex}"
        return [(f"{ip_hex}:{port_hex}", f"{mapped_hex}:{port_hex}")]
    packed = ip_obj.packed
    ip6_hex = "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}" for i in range(0, 16, 4))
    return [(f"{ip6_hex}:{port_hex}",)]


def _parse_unmapped_ip(raw_ip):
    """Parse an IP string (stripping any zone ID) and unwrap IPv4-mapped IPv6 addresses."""
    ip_obj = ipaddress.ip_address(str(raw_ip).split("%")[0].strip())
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def verify_caller_uid(
    client_address,
    server_port,
    allowed_uid,
    proc_net_paths=("/proc/net/tcp", "/proc/net/tcp6"),
    server_ip="127.0.0.1",
):
    """Verify via /proc/net/tcp{,6} that the connecting loopback socket belongs to root (0) or allowed_uid."""
    if allowed_uid is None:
        return True
    try:
        allowed_uid_int = int(allowed_uid)
        client_port = int(client_address[1])
        srv_port = int(server_port)
        client_ip = _parse_unmapped_ip(client_address[0])
        srv_ip = _parse_unmapped_ip(server_ip)
    except (IndexError, TypeError, ValueError):
        return False

    local_candidates = set()
    rem_candidates = set()
    for tup in _format_proc_net_addr(client_ip, client_port):
        local_candidates.update(tup)
    for tup in _format_proc_net_addr(srv_ip, srv_port):
        rem_candidates.update(tup)

    for path in proc_net_paths:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 8:
                continue
            local_col = parts[1].upper()
            rem_col = parts[2].upper()
            state_col = parts[3].upper()
            # Accept ESTABLISHED (01) and half-closed FIN_WAIT1 (04) / FIN_WAIT2 (05) client sockets.
            if state_col not in ("01", "04", "05"):
                continue
            if local_col in local_candidates and rem_col in rem_candidates:
                try:
                    sock_uid = int(parts[7])
                except ValueError:
                    return False
                return sock_uid in (0, allowed_uid_int)
    return False


def load_egress_config(path=None):
    """Load egress allowlist config; fail closed if file exists but is corrupt."""
    target = EGRESS_ALLOWLIST_FILE if path is None else path
    if not os.path.isfile(target):
        return {
            "egressMode": "open",
            "patterns": [],
            "blockHostAndLan": True,
            "hostIps": set(),
            "blockedNets": [],
        }
    fail_closed = {
        "egressMode": "allowlist",
        "patterns": [],
        "blockHostAndLan": True,
        "hostIps": set(),
        "blockedNets": [],
    }
    try:
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return fail_closed
    except (OSError, ValueError):
        return fail_closed

    patterns = []
    for item in data.get("allowedDomains", []):
        if not isinstance(item, str):
            continue
        item = item.strip().lower()
        if item in PRESETS:
            patterns.extend(PRESETS[item])
        elif item:
            patterns.append(item)

    host_ips = set()
    for raw_ip in data.get("hostIps", []):
        if not isinstance(raw_ip, str):
            continue
        try:
            host_ips.add(ipaddress.ip_address(raw_ip.split("%")[0].strip()))
        except ValueError:
            pass

    blocked_nets = []
    for raw_cidr in data.get("blockedCidrs", []):
        if not isinstance(raw_cidr, str):
            continue
        try:
            blocked_nets.append(ipaddress.ip_network(raw_cidr.strip(), strict=False))
        except ValueError:
            pass

    return {
        "egressMode": data.get("egressMode", "open"),
        "patterns": patterns,
        "blockHostAndLan": bool(data.get("blockHostAndLan", True)),
        "hostIps": host_ips,
        "blockedNets": blocked_nets,
    }


def is_domain_allowed(host, patterns):
    host = (host or "").lower().strip().strip(".")
    if not host:
        return False
    for pat in patterns:
        if pat.startswith("*."):
            suffix = pat[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif fnmatch.fnmatch(host, pat):
            return True
    return False


def is_ip_blocked(ip_str, cfg):
    """Return reason string if an IP is loopback, host, private/LAN, or blocked CIDR."""
    clean = ip_str.split("%")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return f"invalid resolved address {ip_str!r}"

    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)

    if not cfg.get("blockHostAndLan", True):
        return None

    for cand in candidates:
        if (
            cand.is_loopback
            or cand.is_private
            or cand.is_link_local
            or cand.is_multicast
            or cand.is_reserved
            or cand.is_unspecified
        ):
            return f"non-global target IP {cand} forbidden"
        if cand in cfg.get("hostIps", ()):
            return f"Windows host IP {cand} forbidden"
        for net in cfg.get("blockedNets", ()):
            if cand.version == net.version and cand in net:
                return f"target IP {cand} matches blocked CIDR {net}"
    return None


def resolve_and_validate_addresses(host, port, cfg, resolver=None):
    """Resolve host once, validate every returned IP, and return list of sockaddr info tuples."""
    res = RESOLVER if resolver is None else resolver
    try:
        infos = res(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PermissionError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise PermissionError(f"no addresses resolved for {host}")

    validated = []
    for family, socktype, proto, canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        reason = is_ip_blocked(ip_str, cfg)
        if reason is not None:
            raise PermissionError(reason)
        validated.append((family, socktype, proto, canonname, sockaddr))
    return validated


def _connect_validated_socket(addrs, timeout=UPSTREAM_TIMEOUT):
    last_exc = None
    for family, socktype, proto, _, sockaddr in addrs:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            try:
                sock.close()
            except OSError:
                pass
    raise last_exc or OSError("failed to connect to any validated address")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, addrs, timeout=UPSTREAM_TIMEOUT):
        super().__init__(host, port, timeout=timeout)
        self._addrs = addrs

    def connect(self):
        self.sock = _connect_validated_socket(self._addrs, timeout=self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, addrs, timeout=UPSTREAM_TIMEOUT, context=None):
        super().__init__(host, port, timeout=timeout, context=context)
        self._addrs = addrs

    def connect(self):
        raw_sock = _connect_validated_socket(self._addrs, timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def extract_client_tokens(headers, query_string=""):
    """Extract candidate bearer/basic/api-key credentials supplied by the client."""
    tokens = []
    auth = headers.get("Authorization", "")
    if auth:
        parts = auth.strip().split(None, 1)
        if len(parts) == 2:
            scheme, val = parts[0].lower(), parts[1].strip()
            if scheme in ("bearer", "token") and val:
                tokens.append(val)
            elif scheme == "basic" and val:
                try:
                    decoded = base64.b64decode(val).decode("utf-8", errors="ignore")
                    if ":" in decoded:
                        _, pwd = decoded.split(":", 1)
                        if pwd:
                            tokens.append(pwd)
                    tokens.append(val)
                except Exception:
                    pass
    for hdr in ("x-api-key", "x-goog-api-key", "x-auth-token"):
        hv = headers.get(hdr, "")
        if hv and hv.strip():
            tokens.append(hv.strip())
    if query_string:
        for qk, qv in parse_qsl(query_string, keep_blank_values=True):
            if qk.lower() in ("key", "api_key") and qv and qv.strip():
                tokens.append(qv.strip())
    return tokens


def resolve_matched_token_profile(headers, route, query_string=""):
    """Verify the client presented a valid per-seed placeholder token and return any matched profile override."""
    presented = extract_client_tokens(headers, query_string=query_string)
    token_profiles = route.get("tokenProfiles")
    if isinstance(token_profiles, dict) and token_profiles:
        for exp_tok, prof_cfg in token_profiles.items():
            if not exp_tok or not isinstance(prof_cfg, dict):
                continue
            for got in presented:
                if hmac.compare_digest(got, str(exp_tok)):
                    return True, prof_cfg

    expected = []
    if route.get("expectedToken"):
        expected.append(str(route["expectedToken"]))
    for t in route.get("expectedTokens", []) or []:
        if t:
            expected.append(str(t))
    if not expected:
        # Fail closed if route lacks any expected placeholder token
        return False, None
    for exp in expected:
        for got in presented:
            if hmac.compare_digest(got, exp):
                return True, None
    return False, None


def verify_placeholder_token(headers, route):
    """Verify the client presented a valid per-seed placeholder token configured on this route."""
    ok, _ = resolve_matched_token_profile(headers, route)
    return ok


def read_exact(stream, num_bytes):
    """Read exactly num_bytes from stream, raising ValueError on premature EOF."""
    chunks = []
    remaining = num_bytes
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise ValueError(f"unexpected EOF reading request body ({num_bytes - remaining} of {num_bytes} bytes)")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_chunked_body(rfile, max_bytes=None):
    """Decode an HTTP/1.1 Transfer-Encoding: chunked request body with a strict size cap."""
    limit = MAX_REQUEST_BODY_BYTES if max_bytes is None else max_bytes
    chunks = []
    total = 0
    while True:
        size_line = rfile.readline(65536)
        if not size_line:
            raise ValueError("unexpected EOF reading chunk size")
        size_token = size_line.strip().split(b";", 1)[0]
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise ValueError(f"invalid chunk size {size_token!r}") from exc
        if chunk_size < 0:
            raise ValueError("negative chunk size")
        if chunk_size == 0:
            while True:
                trailer = rfile.readline(65536)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        if total + chunk_size > limit:
            raise PayloadTooLargeError(f"chunked request body exceeds {limit} bytes")
        data = read_exact(rfile, chunk_size)
        chunks.append(data)
        total += chunk_size
        crlf = rfile.readline(65536)
        if crlf not in (b"\r\n", b"\n"):
            raise ValueError("missing chunk terminator")
    return b"".join(chunks)


def parse_connect_authority(authority):
    """Parse HTTP CONNECT authority ('host:port' or '[ipv6]:port') into (host, port)."""
    raw = (authority or "").strip()
    if not raw:
        return None, None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None, None
        host = raw[1:end].strip().lower().rstrip(".")
        rest = raw[end + 1:]
        if not rest.startswith(":"):
            return None, None
        port_s = rest[1:]
    else:
        if raw.count(":") != 1:
            return None, None
        host_part, port_s = raw.rsplit(":", 1)
        host = host_part.strip().lower().rstrip(".")
    if not host or any(c.isspace() for c in host):
        return None, None
    try:
        port = int(port_s)
    except ValueError:
        return None, None
    if not (1 <= port <= 65535):
        return None, None
    return host, port


def _tunnel_sockets(client_sock, upstream_sock, idle_timeout=TUNNEL_IDLE_TIMEOUT):
    """Transparently relay TCP bytes between client_sock and upstream_sock until EOF or idle timeout."""
    sel = selectors.DefaultSelector()
    try:
        client_sock.setblocking(False)
        upstream_sock.setblocking(False)
        sel.register(client_sock, selectors.EVENT_READ, upstream_sock)
        sel.register(upstream_sock, selectors.EVENT_READ, client_sock)
        while sel.get_map():
            events = sel.select(timeout=idle_timeout)
            if not events:
                break
            for key, _ in events:
                src = key.fileobj
                dst = key.data
                try:
                    data = src.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not data:
                    try:
                        sel.unregister(src)
                    except (KeyError, ValueError):
                        pass
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    if not sel.get_map():
                        return
                    continue
                try:
                    dst.setblocking(True)
                    dst.settimeout(30.0)
                    dst.sendall(data)
                    dst.setblocking(False)
                except OSError:
                    return
    finally:
        try:
            sel.close()
        except Exception:
            pass


def _send_tls_http_error(wfile, status_code, reason, message):
    body = f"{status_code} {reason}: {message}\n".encode("utf-8", errors="replace")
    header = (
        f"HTTP/1.1 {status_code} {reason}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="replace")
    wfile.write(header + body)
    wfile.flush()


class CredentialProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stdout.write(f"[credential-proxy] {fmt % args}\n")
        sys.stdout.flush()

    def _handle(self):
        cfg = load_proxy_config()
        allowed_uid = cfg.get("allowedCallerUid")
        if allowed_uid is not None:
            server_ip, server_port = self.server.server_address[:2]
            if not verify_caller_uid(self.client_address, server_port, allowed_uid, server_ip=server_ip):
                self.log_message("DENY CALLER_UID client=%s allowed_uid=%s", self.client_address, allowed_uid)
                self.send_error(403, "credential-proxy: caller UID forbidden")
                return

        routes = load_routes()
        parts = self.path.lstrip("/").split("/", 1)
        svc = parts[0] if parts else ""
        rest = "/" + parts[1] if len(parts) > 1 else "/"
        route = routes.get(svc)
        if not route:
            self.send_error(403, f"credential-proxy: unknown or unconfigured service route '{svc}'")
            return

        rest_path, _, rest_query = rest.partition("?")
        ok, matched_profile = resolve_matched_token_profile(self.headers, route, query_string=rest_query)
        if not ok:
            self.send_error(401, f"credential-proxy: missing or invalid placeholder token for '{svc}'")
            return

        effective_upstream_url = (matched_profile or {}).get("upstreamBaseUrl") or route["upstreamBaseUrl"]
        effective_inject_headers = (matched_profile or {}).get("injectHeaders") or route.get("injectHeaders", {})
        upstream = urlparse(effective_upstream_url)
        allowed_schemes = ("https", "http") if ALLOW_INSECURE_HTTP_FOR_TEST else ("https",)
        if upstream.scheme not in allowed_schemes or not upstream.hostname:
            self.send_error(403, "credential-proxy: invalid upstreamBaseUrl")
            return

        egress_cfg = load_egress_config()
        if egress_cfg.get("egressMode") == "allowlist":
            if not is_domain_allowed(upstream.hostname, egress_cfg.get("patterns", [])):
                self.send_error(403, f"credential-proxy: upstream domain '{upstream.hostname}' is not allowlisted")
                return

        upstream_port = upstream.port or (80 if upstream.scheme == "http" else 443)
        validated_addrs = None
        if not ALLOW_INSECURE_HTTP_FOR_TEST:
            try:
                validated_addrs = resolve_and_validate_addresses(upstream.hostname, upstream_port, egress_cfg)
            except PermissionError as exc:
                self.send_error(403, f"credential-proxy: upstream address blocked: {exc}")
                return

        te = (self.headers.get("Transfer-Encoding") or "").lower()
        cl_raw = self.headers.get("Content-Length")
        body = None
        if "chunked" in te:
            try:
                body = read_chunked_body(self.rfile, MAX_REQUEST_BODY_BYTES)
            except PayloadTooLargeError as exc:
                self.close_connection = True
                self.send_error(413, f"credential-proxy: {exc}")
                return
            except ValueError as exc:
                self.send_error(400, f"credential-proxy: invalid chunked body: {exc}")
                return
        elif cl_raw is not None:
            try:
                length = int(cl_raw.strip())
                if length < 0:
                    raise ValueError("negative Content-Length")
            except ValueError:
                self.send_error(400, f"credential-proxy: invalid Content-Length {cl_raw!r}")
                return
            if length > MAX_REQUEST_BODY_BYTES:
                self.close_connection = True
                self.send_error(413, f"credential-proxy: request body exceeds {MAX_REQUEST_BODY_BYTES} bytes")
                return
            if length > 0:
                try:
                    body = read_exact(self.rfile, length)
                except ValueError as exc:
                    self.close_connection = True
                    self.send_error(400, f"credential-proxy: {exc}")
                    return

        headers = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP_HEADERS or lk in ("host", "content-length", "authorization", "x-api-key", "x-goog-api-key", "x-auth-token"):
                continue
            headers[k] = v
        headers["Host"] = upstream.netloc
        headers["Connection"] = "close"
        for hk, hv in effective_inject_headers.items():
            headers[hk] = hv

        if upstream.scheme == "http":
            if validated_addrs is not None:
                conn = _PinnedHTTPConnection(upstream.hostname, upstream_port, validated_addrs, timeout=UPSTREAM_TIMEOUT)
            else:
                conn = http.client.HTTPConnection(upstream.hostname, upstream_port, timeout=UPSTREAM_TIMEOUT)
        else:
            ssl_ctx = ssl.create_default_context()
            if validated_addrs is not None:
                conn = _PinnedHTTPSConnection(
                    upstream.hostname,
                    upstream_port,
                    validated_addrs,
                    timeout=UPSTREAM_TIMEOUT,
                    context=ssl_ctx,
                )
            else:
                conn = http.client.HTTPSConnection(
                    upstream.hostname,
                    upstream_port,
                    timeout=UPSTREAM_TIMEOUT,
                    context=ssl_ctx,
                )
        try:
            clean_query = rest_query
            if rest_query:
                inject_header_keys = {hk.lower() for hk in effective_inject_headers}
                expected_tokens = []
                if isinstance(route.get("tokenProfiles"), dict):
                    expected_tokens.extend(str(t) for t in route["tokenProfiles"] if t)
                if route.get("expectedToken"):
                    expected_tokens.append(str(route["expectedToken"]))
                for t in route.get("expectedTokens", []) or []:
                    if t:
                        expected_tokens.append(str(t))
                kept_params = []
                for qk, qv in parse_qsl(rest_query, keep_blank_values=True):
                    qv_s = qv.strip()
                    if qk.lower() in ("key", "api_key") and (
                        ("x-goog-api-key" in inject_header_keys or "x-api-key" in inject_header_keys)
                        or any(hmac.compare_digest(qv_s, exp) for exp in expected_tokens)
                    ):
                        continue
                    kept_params.append((qk, qv))
                clean_query = urlencode(kept_params, doseq=True)
            clean_rest = f"{rest_path}?{clean_query}" if clean_query else rest_path
            target_path = upstream.path.rstrip("/") + clean_rest
            conn.request(self.command, target_path, body=body, headers=headers)
            resp = conn.getresponse()
            # Refuse redirects so credentials/tokens are never forwarded to another domain.
            if resp.status in (301, 302, 303, 307, 308):
                self.send_error(403, "credential-proxy: upstream redirect blocked")
                return

            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in HOP_BY_HOP_HEADERS or lk == "content-length":
                    continue
                self.send_header(k, v)
            content_len = resp.getheader("Content-Length")
            if content_len is not None and self.command != "HEAD":
                self.send_header("Content-Length", content_len)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            if self.command != "HEAD" and resp.status not in (204, 304):
                while True:
                    chunk = resp.read1(8192)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except Exception as exc:
            try:
                self.send_error(502, f"credential-proxy upstream error: {exc}")
            except OSError:
                pass
        finally:
            conn.close()

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle

    def _handle_mitm_tls_connect(self, host, port, svc_name, route, tls_mitm, validated_addrs):
        ssl_srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ssl_srv_ctx.load_cert_chain(certfile=tls_mitm["certFile"], keyfile=tls_mitm["keyFile"])
        except Exception as exc:
            self.send_error(500, f"credential-proxy: failed to load MITM TLS cert: {exc}")
            return
        try:
            ssl_srv_ctx.set_alpn_protocols(["http/1.1"])
        except (AttributeError, NotImplementedError):
            pass

        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True

        tls_sock = None
        rfile = None
        wfile = None
        try:
            tls_sock = ssl_srv_ctx.wrap_socket(self.connection, server_side=True)
            tls_sock.settimeout(UPSTREAM_TIMEOUT)
            rfile = tls_sock.makefile("rb", buffering=0)
            wfile = tls_sock.makefile("wb", buffering=0)

            req_line = rfile.readline(65537)
            if not req_line:
                return
            if len(req_line) > 65536:
                _send_tls_http_error(wfile, 414, "URI Too Long", "credential-proxy: request line too long")
                return
            parts = req_line.decode("iso-8859-1", errors="replace").strip().split()
            if len(parts) != 3:
                _send_tls_http_error(wfile, 400, "Bad Request", "credential-proxy: malformed HTTP request line")
                return
            method, raw_target, version = parts[0].upper(), parts[1], parts[2]
            if not version.startswith("HTTP/"):
                _send_tls_http_error(wfile, 400, "Bad Request", "credential-proxy: malformed HTTP version")
                return
            if method not in ALLOWED_MITM_METHODS:
                _send_tls_http_error(wfile, 405, "Method Not Allowed", f"credential-proxy: unsupported method {method}")
                return

            req_headers = http.client.parse_headers(rfile)

            if raw_target.startswith(("http://", "https://")):
                parsed_t = urlparse(raw_target)
                req_path = parsed_t.path or "/"
                req_query = parsed_t.query
            else:
                req_path, _, req_query = raw_target.partition("?")
                if not req_path.startswith("/"):
                    req_path = "/" + req_path

            te = (req_headers.get("Transfer-Encoding") or "").lower()
            cl_raw = req_headers.get("Content-Length")
            body = None
            if "chunked" in te:
                try:
                    body = read_chunked_body(rfile, MAX_REQUEST_BODY_BYTES)
                except PayloadTooLargeError as exc:
                    _send_tls_http_error(wfile, 413, "Payload Too Large", f"credential-proxy: {exc}")
                    return
                except ValueError as exc:
                    _send_tls_http_error(wfile, 400, "Bad Request", f"credential-proxy: invalid chunked body: {exc}")
                    return
            elif cl_raw is not None:
                try:
                    length = int(cl_raw.strip())
                    if length < 0:
                        raise ValueError("negative Content-Length")
                except ValueError:
                    _send_tls_http_error(wfile, 400, "Bad Request", f"credential-proxy: invalid Content-Length {cl_raw!r}")
                    return
                if length > MAX_REQUEST_BODY_BYTES:
                    _send_tls_http_error(
                        wfile,
                        413,
                        "Payload Too Large",
                        f"credential-proxy: request body exceeds {MAX_REQUEST_BODY_BYTES} bytes",
                    )
                    return
                if length > 0:
                    try:
                        body = read_exact(rfile, length)
                    except ValueError as exc:
                        _send_tls_http_error(wfile, 400, "Bad Request", f"credential-proxy: {exc}")
                        return

            ok, matched_profile = resolve_matched_token_profile(req_headers, route, query_string=req_query)
            if not ok:
                _send_tls_http_error(
                    wfile,
                    401,
                    "Unauthorized",
                    f"credential-proxy: missing or invalid placeholder token for '{svc_name}'",
                )
                return

            if isinstance(matched_profile, dict):
                if matched_profile.get("proxyGhCli") is False:
                    _send_tls_http_error(
                        wfile,
                        401,
                        "Unauthorized",
                        f"credential-proxy: profile does not enable proxyGhCli for '{svc_name}'",
                    )
                    return
                prof_upstream = urlparse(matched_profile.get("upstreamBaseUrl") or route.get("upstreamBaseUrl", ""))
                prof_host = (prof_upstream.hostname or "").lower().rstrip(".")
                if prof_host and prof_host != host:
                    _send_tls_http_error(
                        wfile,
                        403,
                        "Forbidden",
                        f"credential-proxy: token profile host '{prof_host}' does not match target '{host}'",
                    )
                    return

            effective_inject_headers = (matched_profile or {}).get("injectHeaders") or route.get("injectHeaders", {})
            out_headers = {}
            for k, v in req_headers.items():
                lk = k.lower()
                if lk in HOP_BY_HOP_HEADERS or lk in ("host", "content-length", "authorization", "x-api-key", "x-goog-api-key", "x-auth-token"):
                    continue
                out_headers[k] = v
            out_headers["Host"] = host if port == 443 else f"{host}:{port}"
            out_headers["Connection"] = "close"
            for hk, hv in effective_inject_headers.items():
                out_headers[hk] = hv

            target_path = f"{req_path}?{req_query}" if req_query else req_path
            test_override = (
                ALLOW_INSECURE_CONNECT_UPSTREAM_MAP.get((host, port))
                if ALLOW_INSECURE_HTTP_FOR_TEST
                else None
            )
            if test_override is not None:
                ov_scheme, ov_host, ov_port = test_override
                if ov_scheme == "http":
                    conn = http.client.HTTPConnection(ov_host, ov_port, timeout=UPSTREAM_TIMEOUT)
                else:
                    conn = http.client.HTTPSConnection(
                        ov_host,
                        ov_port,
                        timeout=UPSTREAM_TIMEOUT,
                        context=ssl.create_default_context(),
                    )
            else:
                ssl_ctx = ssl.create_default_context()
                if validated_addrs is not None:
                    conn = _PinnedHTTPSConnection(
                        host,
                        port,
                        validated_addrs,
                        timeout=UPSTREAM_TIMEOUT,
                        context=ssl_ctx,
                    )
                else:
                    conn = http.client.HTTPSConnection(
                        host,
                        port,
                        timeout=UPSTREAM_TIMEOUT,
                        context=ssl_ctx,
                    )

            try:
                conn.request(method, target_path, body=body, headers=out_headers)
                resp = conn.getresponse()

                status_line = f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode("iso-8859-1", errors="replace")
                wfile.write(status_line)
                for k, v in resp.getheaders():
                    lk = k.lower()
                    if lk in HOP_BY_HOP_HEADERS or lk == "content-length":
                        continue
                    wfile.write(f"{k}: {v}\r\n".encode("iso-8859-1", errors="replace"))
                content_len = resp.getheader("Content-Length")
                if content_len is not None and method != "HEAD":
                    wfile.write(f"Content-Length: {content_len}\r\n".encode("iso-8859-1", errors="replace"))
                wfile.write(b"Connection: close\r\n\r\n")
                wfile.flush()

                if method != "HEAD" and resp.status not in (204, 304):
                    while True:
                        chunk = resp.read1(8192)
                        if not chunk:
                            break
                        wfile.write(chunk)
                        wfile.flush()
            except Exception as exc:
                try:
                    _send_tls_http_error(wfile, 502, "Bad Gateway", f"credential-proxy upstream error: {exc}")
                except OSError:
                    pass
            finally:
                conn.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            for stream in (rfile, wfile):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass

    def do_CONNECT(self):
        cfg = load_proxy_config()
        allowed_uid = cfg.get("allowedCallerUid")
        if allowed_uid is not None:
            server_ip, server_port = self.server.server_address[:2]
            if not verify_caller_uid(self.client_address, server_port, allowed_uid, server_ip=server_ip):
                self.log_message("DENY CONNECT CALLER_UID client=%s allowed_uid=%s", self.client_address, allowed_uid)
                self.send_error(403, "credential-proxy: caller UID forbidden")
                return

        tls_mitm = cfg.get("tlsMitm")
        if not tls_mitm or not tls_mitm.get("hosts"):
            self.send_error(403, "credential-proxy: CONNECT not enabled")
            return

        host, port = parse_connect_authority(self.path)
        if not host or port is None:
            self.send_error(400, "credential-proxy: invalid CONNECT target")
            return
        if port != 443 and not ALLOW_INSECURE_HTTP_FOR_TEST:
            self.send_error(403, f"credential-proxy: CONNECT port {port} forbidden")
            return

        egress_cfg = load_egress_config()
        if egress_cfg.get("egressMode") == "allowlist":
            if not is_domain_allowed(host, egress_cfg.get("patterns", [])):
                self.log_message("DENY CONNECT DOMAIN host=%s", host)
                self.send_error(403, f"credential-proxy: CONNECT domain '{host}' is not allowlisted")
                return

        mitm_hosts = tls_mitm["hosts"]
        svc_name = mitm_hosts.get(host)
        if svc_name is not None:
            routes = load_routes()
            route = routes.get(svc_name)
            if not route:
                self.send_error(403, f"credential-proxy: unconfigured MITM service '{svc_name}'")
                return

            validated_addrs = None
            if not ALLOW_INSECURE_HTTP_FOR_TEST:
                try:
                    validated_addrs = resolve_and_validate_addresses(host, port, egress_cfg)
                except PermissionError as exc:
                    self.send_error(403, f"credential-proxy: upstream address blocked: {exc}")
                    return

            self._handle_mitm_tls_connect(host, port, svc_name, route, tls_mitm, validated_addrs)
            return

        # Transparent TCP passthrough for non-MITM hosts (e.g. github.com, objects.githubusercontent.com)
        # with egress allowlist and SSRF IP validation; never terminates TLS or injects credentials.
        test_override = (
            ALLOW_INSECURE_CONNECT_UPSTREAM_MAP.get((host, port))
            if ALLOW_INSECURE_HTTP_FOR_TEST
            else None
        )
        upstream_sock = None
        try:
            if test_override is not None:
                _, ov_host, ov_port = test_override
                upstream_sock = socket.create_connection((ov_host, ov_port), timeout=UPSTREAM_TIMEOUT)
            else:
                try:
                    validated_addrs = resolve_and_validate_addresses(host, port, egress_cfg)
                except PermissionError as exc:
                    self.send_error(403, f"credential-proxy: CONNECT target blocked: {exc}")
                    return
                upstream_sock = _connect_validated_socket(validated_addrs, timeout=UPSTREAM_TIMEOUT)
        except OSError as exc:
            self.send_error(502, f"credential-proxy: CONNECT upstream failed: {exc}")
            return

        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True
        try:
            _tunnel_sockets(self.connection, upstream_sock)
        finally:
            try:
                upstream_sock.close()
            except OSError:
                pass


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    cfg = load_proxy_config()
    listen_port = cfg.get("listenPort") or LISTEN_PORT
    srv = ThreadingHTTPServer((LISTEN_HOST, listen_port), CredentialProxyHandler)
    print(f"[credential-proxy] listening on {LISTEN_HOST}:{listen_port}", flush=True)
    srv.serve_forever()
