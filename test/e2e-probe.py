#!/usr/bin/env python3
"""Stdlib-only E2E probe helpers for conflux integration tests."""

import configparser
import datetime
import errno
import hashlib
import hmac
import http.client
import os
import random
import signal
import socket
import struct
import sys
import threading
import time
import urllib.parse

PROXY_V2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def die(msg: str) -> None:
    print(f"e2e-probe: {msg}", file=sys.stderr)
    sys.exit(1)


def is_ipv6_literal(host: str) -> bool:
    return ":" in host


def sock_family(host: str) -> int:
    return socket.AF_INET6 if is_ipv6_literal(host) else socket.AF_INET


def dial_tcp(host: str, port: int, timeout: float) -> socket.socket:
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    last_err = None
    for family, socktype, proto, _, sa in infos:
        s = socket.socket(family, socktype, proto)
        s.settimeout(timeout)
        try:
            s.connect(sa)
            return s
        except OSError as exc:
            s.close()
            last_err = exc
    assert last_err is not None
    raise last_err


def listen_tcp(bind: str, port: int) -> socket.socket:
    fam = sock_family(bind)
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(32)
    return s


def listen_udp(bind: str, port: int) -> socket.socket:
    fam = sock_family(bind)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    return s


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_line(conn: socket.socket, max_bytes: int = 65536) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        chunk = conn.recv(1)
        if not chunk:
            break
        buf.extend(chunk)
        if chunk == b"\n":
            break
    return bytes(buf)


def s3_uri_encode(s: str, encode_slash: bool) -> str:
    hex_chars = "0123456789ABCDEF"
    raw = s.encode("utf-8")
    out = []
    for b in raw:
        ch = chr(b)
        unreserved = (
            ("A" <= ch <= "Z")
            or ("a" <= ch <= "z")
            or ("0" <= ch <= "9")
            or ch in "-_.~"
        )
        if unreserved or (not encode_slash and ch == "/"):
            out.append(ch)
        else:
            out.append(f"%{hex_chars[b >> 4]}{hex_chars[b & 0x0F]}")
    return "".join(out)


def canonical_query(raw_query: str) -> str:
    if not raw_query:
        return ""
    pairs = []
    for part in raw_query.split("&"):
        if not part:
            continue
        if "=" in part:
            k_raw, v_raw = part.split("=", 1)
        else:
            k_raw, v_raw = part, ""
        k = s3_uri_encode(urllib.parse.unquote(k_raw), True)
        v = s3_uri_encode(urllib.parse.unquote(v_raw), True)
        pairs.append((k, v))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def hmac_sha256(key: bytes, data: str) -> bytes:
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def read_s3_creds(path: str) -> tuple[str, str, str]:
    cp = configparser.ConfigParser()
    if not cp.read(path):
        die(f"cannot read credentials file: {path}")
    if "default" not in cp:
        die(f"missing [default] section in {path}")
    sec = cp["default"]
    ak = sec.get("aws_access_key_id", "").strip()
    sk = sec.get("aws_secret_access_key", "").strip()
    region = sec.get("region", "veilnet").strip() or "veilnet"
    if not ak or not sk:
        die(f"empty aws_access_key_id or aws_secret_access_key in {path}")
    return ak, sk, region


def s3_request(
    endpoint: str,
    method: str,
    path: str,
    query: str = "",
    body: bytes = b"",
    creds: tuple[str, str, str] | None = None,
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "http":
        die(f"unsupported endpoint scheme: {parsed.scheme}")
    host = parsed.hostname
    if not host:
        die(f"missing host in endpoint: {endpoint}")
    port = parsed.port or 80
    host_hdr = parsed.netloc

    target = path if path.startswith("/") else "/" + path
    encoded_target = s3_uri_encode(target, False)
    if query:
        full_target = f"{encoded_target}?{query}"
    else:
        full_target = encoded_target

    conn = http.client.HTTPConnection(host, port, timeout=15)
    try:
        conn.putrequest(method, full_target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_hdr)
        if creds is not None:
            ak, sk, region = creds
            now = datetime.datetime.now(datetime.timezone.utc)
            amz_date = now.strftime("%Y%m%dT%H%M%SZ")
            date_stamp = now.strftime("%Y%m%d")
            payload_hash = hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256

            headers = {
                "host": host_hdr,
                "x-amz-content-sha256": payload_hash,
                "x-amz-date": amz_date,
            }
            signed_names = sorted(headers.keys())
            canon_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_names)
            signed_headers_str = ";".join(signed_names)
            canon_uri = encoded_target
            canon_qs = canonical_query(query)
            canon_req = "\n".join(
                [
                    method,
                    canon_uri,
                    canon_qs,
                    canon_headers,
                    signed_headers_str,
                    payload_hash,
                ]
            )
            scope = f"{date_stamp}/{region}/s3/aws4_request"
            string_to_sign = "\n".join(
                [
                    "AWS4-HMAC-SHA256",
                    amz_date,
                    scope,
                    hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
                ]
            )
            k_date = hmac_sha256(("AWS4" + sk).encode("utf-8"), date_stamp)
            k_region = hmac_sha256(k_date, region)
            k_service = hmac_sha256(k_region, "s3")
            k_signing = hmac_sha256(k_service, "aws4_request")
            sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

            auth = (
                f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
                f"SignedHeaders={signed_headers_str}, Signature={sig}"
            )
            conn.putheader("X-Amz-Date", amz_date)
            conn.putheader("X-Amz-Content-Sha256", payload_hash)
            conn.putheader("Authorization", auth)
        if body or method == "PUT":
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body if body else None)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


def cmd_s3_test(args: list[str]) -> None:
    if len(args) != 5:
        die("usage: s3-test <endpoint> <creds-ini> <bucket> <key> <payload>")
    endpoint, creds_ini, bucket, key, payload = args
    payload_bytes = payload.encode("utf-8")
    creds = read_s3_creds(creds_ini)
    obj_path = f"/{bucket}/{key}"
    bucket_path = f"/{bucket}"

    st, body = s3_request(endpoint, "GET", obj_path)
    if st != 403:
        die(f"unsigned GET {obj_path}: got HTTP {st}, want 403 ({body!r})")

    st, body = s3_request(endpoint, "PUT", bucket_path, creds=creds)
    if st != 200:
        die(f"PUT {bucket_path}: got HTTP {st}, want 200 ({body!r})")

    st, body = s3_request(endpoint, "PUT", obj_path, body=payload_bytes, creds=creds)
    if st != 200:
        die(f"PUT {obj_path}: got HTTP {st}, want 200 ({body!r})")

    st, body = s3_request(endpoint, "GET", obj_path, creds=creds)
    if st != 200 or body != payload_bytes:
        die(f"GET {obj_path}: got HTTP {st} body={body!r}, want 200 {payload_bytes!r}")

    st, body = s3_request(endpoint, "GET", bucket_path, query="list-type=2", creds=creds)
    want_xml = f"<Key>{key}</Key>".encode("utf-8")
    if st != 200 or want_xml not in body:
        die(f"GET {bucket_path}?list-type=2: got HTTP {st} body={body!r}, want {want_xml!r}")

    st, body = s3_request(endpoint, "DELETE", obj_path, creds=creds)
    if st != 204:
        die(f"DELETE {obj_path}: got HTTP {st}, want 204 ({body!r})")

    st, body = s3_request(endpoint, "GET", obj_path, creds=creds)
    if st != 404:
        die(f"GET deleted {obj_path}: got HTTP {st}, want 404 ({body!r})")


def cmd_s3_get(args: list[str]) -> None:
    if len(args) != 5:
        die("usage: s3-get <endpoint> <creds-ini> <bucket> <key> <want-payload>")
    endpoint, creds_ini, bucket, key, want_payload = args
    want_bytes = want_payload.encode("utf-8")
    creds = read_s3_creds(creds_ini)
    obj_path = f"/{bucket}/{key}"

    st, body = s3_request(endpoint, "GET", obj_path)
    if st != 403:
        die(f"unsigned GET {obj_path}: got HTTP {st}, want 403 ({body!r})")

    st, body = s3_request(endpoint, "GET", obj_path, creds=creds)
    if st != 200 or body != want_bytes:
        die(f"signed GET {obj_path}: got HTTP {st} body={body!r}, want 200 {want_bytes!r}")


def cmd_s3_denied(args: list[str]) -> None:
    if len(args) != 4:
        die("usage: s3-denied <endpoint> <creds-ini> <bucket> <key>")
    endpoint, creds_ini, bucket, key = args
    creds = read_s3_creds(creds_ini)
    obj_path = f"/{bucket}/{key}"

    st, body = s3_request(endpoint, "GET", obj_path, creds=creds)
    if st != 403:
        die(f"signed GET {obj_path} with old creds: got HTTP {st}, want 403 ({body!r})")


def cmd_hd_test(args: list[str]) -> None:
    if len(args) < 3:
        die("usage: hd-test <mode> <host> <port> [args...]")
    mode, host, port_s = args[0], args[1], args[2]
    port = int(port_s)
    rest = args[3:]

    if mode == "canary-blackhole":
        s = dial_tcp(host, port, 3.0)
        try:
            s.settimeout(1.5)
            try:
                data = s.recv(1024)
            except socket.timeout:
                return
            if data:
                die(f"canary-blackhole received unexpected bytes: {data!r}")
        finally:
            s.close()

    elif mode == "canary-banner":
        if len(rest) != 1:
            die("usage: hd-test canary-banner <host> <port> <want>")
        want = rest[0]
        s = dial_tcp(host, port, 3.0)
        try:
            s.settimeout(2.0)
            data = s.recv(4096)
            text = data.decode("utf-8", errors="replace")
            if want not in text:
                die(f"canary-banner got {text!r}, want substring {want!r}")
        finally:
            s.close()

    elif mode == "tarpit":
        if len(rest) != 2:
            die("usage: hd-test tarpit <host> <port> <want-prefix> <min-ms>")
        want = rest[0].encode("utf-8")
        min_ms = int(rest[1])
        s = dial_tcp(host, port, 5.0)
        try:
            s.settimeout(10.0)
            start = time.monotonic()
            got = bytearray()
            while len(got) < len(want):
                chunk = s.recv(64)
                if not chunk:
                    break
                got.extend(chunk)
                if time.monotonic() - start > 10.0:
                    break
            elapsed_ms = int((time.monotonic() - start) * 1000)
            if not bytes(got).startswith(want):
                die(f"tarpit got {bytes(got)!r}, want prefix {want!r} (after {elapsed_ms}ms)")
            if elapsed_ms < min_ms:
                die(f"tarpit too fast: {elapsed_ms}ms < {min_ms}ms")
        finally:
            s.close()

    elif mode == "mirage":
        if len(rest) != 2:
            die("usage: hd-test mirage <host> <port> <bannerA> <bannerB>")
        b_a, b_b = rest[0], rest[1]
        seen = set()
        observed = []
        for attempt in range(6):
            s = dial_tcp(host, port, 3.0)
            try:
                s.settimeout(2.0)
                data = s.recv(4096).decode("utf-8", errors="replace")
                observed.append(data)
                if b_a in data:
                    seen.add(b_a)
                if b_b in data:
                    seen.add(b_b)
            finally:
                s.close()
            if len(seen) == 2:
                return
            if attempt < 5:
                time.sleep(1.2)
        die(f"mirage did not observe both {b_a!r} and {b_b!r}; saw {observed!r}")

    elif mode == "redirect":
        if len(rest) != 2:
            die("usage: hd-test redirect <host> <port> <send-msg> <want-reply>")
        send_msg, want = rest[0], rest[1]
        s = dial_tcp(host, port, 5.0)
        try:
            s.settimeout(5.0)
            s.sendall((send_msg + "\n").encode("utf-8"))
            deadline = time.monotonic() + 5.0
            got = bytearray()
            while time.monotonic() < deadline:
                chunk = s.recv(4096)
                if not chunk:
                    break
                got.extend(chunk)
                if want in got.decode("utf-8", errors="replace"):
                    return
            die(f"redirect got {bytes(got)!r}, want substring {want!r}")
        finally:
            s.close()

    elif mode == "refused":
        try:
            s = dial_tcp(host, port, 2.0)
            s.close()
        except ConnectionRefusedError:
            return
        except OSError as exc:
            if exc.errno == errno.ECONNREFUSED:
                return
            die(f"refused expected ECONNREFUSED, got {exc!r}")
        die(f"expected connection refused on {host}:{port}, but connect succeeded")

    else:
        die(f"unknown hd-test mode: {mode}")


def handle_proxy_v2_conn(conn: socket.socket) -> None:
    try:
        conn.settimeout(5.0)
        sig = recv_exact(conn, 12)
        if sig != PROXY_V2_SIG:
            conn.sendall(f"PROXYV2-ERR:bad-sig:{sig!r}\n".encode("utf-8"))
            return
        ver_cmd, fam_proto, hdr_len = struct.unpack("!BBH", recv_exact(conn, 4))
        if ver_cmd != 0x21:
            conn.sendall(f"PROXYV2-ERR:bad-vercmd:{ver_cmd:#x}\n".encode("utf-8"))
            return
        fam = fam_proto >> 4
        if fam == 1:
            addr_len = 12
        elif fam == 2:
            addr_len = 36
        else:
            conn.sendall(f"PROXYV2-ERR:bad-fam:{fam_proto:#x}\n".encode("utf-8"))
            return
        if hdr_len <= addr_len:
            conn.sendall(f"PROXYV2-ERR:no-tlv:len={hdr_len},addr={addr_len}\n".encode("utf-8"))
            return
        _ = recv_exact(conn, hdr_len)
        line = recv_line(conn)
        conn.sendall(b"PROXYV2-OK:" + line)
    except Exception:
        pass
    finally:
        conn.close()


def cmd_proxy_v2_server(args: list[str]) -> None:
    if len(args) != 2:
        die("usage: proxy-v2-server <bind> <port>")
    srv = listen_tcp(args[0], int(args[1]))
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_proxy_v2_conn, args=(conn,), daemon=True)
        t.start()


def handle_tcp_echo_conn(conn: socket.socket, tag: bytes) -> None:
    try:
        conn.settimeout(5.0)
        line = recv_line(conn)
        if line:
            conn.sendall(tag + line)
    except Exception:
        pass
    finally:
        conn.close()


def cmd_tcp_echo(args: list[str]) -> None:
    if len(args) != 3:
        die("usage: tcp-echo <bind> <port> <tag>")
    tag = args[2].encode("utf-8")
    srv = listen_tcp(args[0], int(args[1]))
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_tcp_echo_conn, args=(conn, tag), daemon=True)
        t.start()


def cmd_tcp_client(args: list[str]) -> None:
    if len(args) != 4:
        die("usage: tcp-client <host> <port> <msg> <want>")
    host, port, msg, want = args[0], int(args[1]), args[2], args[3]
    s = dial_tcp(host, port, 5.0)
    try:
        s.settimeout(5.0)
        s.sendall((msg + "\n").encode("utf-8"))
        data = recv_line(s).decode("utf-8", errors="replace")
        if want not in data:
            die(f"tcp-client {host}:{port} got {data!r}, want substring {want!r}")
    finally:
        s.close()


def cmd_tcp_client_fail(args: list[str]) -> None:
    if len(args) != 2:
        die("usage: tcp-client-fail <host> <port>")
    host, port = args[0], int(args[1])
    try:
        s = dial_tcp(host, port, 3.0)
    except OSError:
        return
    try:
        s.settimeout(3.0)
        try:
            s.sendall(b"probe\n")
            data = s.recv(4096)
        except OSError:
            return
        if data:
            die(f"tcp-client-fail {host}:{port} unexpectedly received {data!r}")
    finally:
        s.close()


def cmd_udp_echo(args: list[str]) -> None:
    if len(args) != 3:
        die("usage: udp-echo <bind> <port> <tag>")
    tag = args[2].encode("utf-8")
    s = listen_udp(args[0], int(args[1]))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(tag + data, addr)


def cmd_udp_client(args: list[str]) -> None:
    if len(args) != 4:
        die("usage: udp-client <host> <port> <msg> <want>")
    host, port, msg, want = args[0], int(args[1]), args[2], args[3]
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    family, socktype, proto, _, sa = infos[0]
    s = socket.socket(family, socktype, proto)
    try:
        s.settimeout(5.0)
        s.sendto(msg.encode("utf-8"), sa)
        data, _ = s.recvfrom(65535)
        text = data.decode("utf-8", errors="replace")
        if want not in text:
            die(f"udp-client {host}:{port} got {text!r}, want substring {want!r}")
    finally:
        s.close()


def build_dns_query(txid: int, qname: str) -> bytes:
    # Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, AN=0, NS=0, AR=0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b""
    for label in qname.strip(".").split("."):
        enc = label.encode("ascii")
        labels += struct.pack("!B", len(enc)) + enc
    labels += b"\x00"
    # QTYPE=A (1), QCLASS=IN (1)
    return header + labels + struct.pack("!HH", 1, 1)


def cmd_dns_query(args: list[str]) -> None:
    if len(args) != 3:
        die("usage: dns-query <host> <port> <qname>")
    host, port, qname = args[0], int(args[1]), args[2]
    txid = random.randrange(1, 65535)
    pkt = build_dns_query(txid, qname)
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    family, socktype, proto, _, sa = infos[0]
    s = socket.socket(family, socktype, proto)
    try:
        s.settimeout(3.0)
        s.connect(sa)
        s.send(pkt)
        resp = s.recv(4096)
        if len(resp) < 12:
            die(f"dns-query short reply ({len(resp)} bytes)")
        r_txid, flags = struct.unpack("!HH", resp[:4])
        qr = (flags >> 15) & 1
        rcode = flags & 0x0F
        if r_txid != txid or qr != 1 or rcode != 5:
            die(
                f"dns-query unexpected reply: txid={r_txid:#x} (want {txid:#x}) "
                f"qr={qr} (want 1) rcode={rcode} (want 5 REFUSED)"
            )
        # Malformed 3-byte packet must be silently dropped.
        s.settimeout(1.5)
        s.send(b"\x01\x02\x03")
        try:
            extra = s.recv(4096)
            die(f"dns-query malformed packet got reply: {extra!r}")
        except socket.timeout:
            return
    finally:
        s.close()


def cmd_dns_closed(args: list[str]) -> None:
    if len(args) != 3:
        die("usage: dns-closed <host> <port> <qname>")
    host, port, qname = args[0], int(args[1]), args[2]
    txid = random.randrange(1, 65535)
    pkt = build_dns_query(txid, qname)
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    family, socktype, proto, _, sa = infos[0]
    s = socket.socket(family, socktype, proto)
    try:
        s.settimeout(2.0)
        s.connect(sa)
        s.send(pkt)
        try:
            resp = s.recv(4096)
        except (socket.timeout, ConnectionRefusedError):
            return
        except OSError as exc:
            if exc.errno == errno.ECONNREFUSED:
                return
            die(f"dns-closed unexpected error: {exc!r}")
        die(f"dns-closed unexpectedly received reply: {resp!r}")
    finally:
        s.close()


COMMANDS = {
    "s3-test": cmd_s3_test,
    "s3-get": cmd_s3_get,
    "s3-denied": cmd_s3_denied,
    "hd-test": cmd_hd_test,
    "proxy-v2-server": cmd_proxy_v2_server,
    "tcp-echo": cmd_tcp_echo,
    "tcp-client": cmd_tcp_client,
    "tcp-client-fail": cmd_tcp_client_fail,
    "udp-echo": cmd_udp_echo,
    "udp-client": cmd_udp_client,
    "dns-query": cmd_dns_query,
    "dns-closed": cmd_dns_closed,
}


def main() -> None:
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        die(f"usage: {sys.argv[0]} {{{'|'.join(COMMANDS)}}} ...")
    COMMANDS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
