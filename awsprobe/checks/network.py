"""Network-reachability checks for managed data stores (RDS, ElastiCache, ...).

A managed database endpoint that answers a TCP connection from the public
internet is one of the highest-value AWS misconfigurations, and it is also one
of the easiest to test without ambiguity: either the engine speaks its wire
protocol to an anonymous caller or it does not.

Nothing here sends credentials or attempts authentication. Each probe exchanges
the minimum bytes required for the engine to identify itself, which is enough to
prove reachability and to distinguish "exposed but authenticated" from "exposed
and unauthenticated".
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from ..evidence import Evidence
from ..findings import Confidence, Finding, cvss31_score, severity_from_score
from .base import CheckContext, Outcome, TargetReport

# (port, engine label, probe function name)
DATABASE_PORTS: Tuple[Tuple[int, str], ...] = (
    (3306, "MySQL / Aurora MySQL"),
    (5432, "PostgreSQL / Aurora PostgreSQL"),
    (1433, "Microsoft SQL Server"),
    (1521, "Oracle"),
    (27017, "DocumentDB / MongoDB"),
    (6379, "ElastiCache Redis"),
    (11211, "ElastiCache Memcached"),
    (9200, "OpenSearch / Elasticsearch"),
)


@dataclass
class PortResult:
    port: int
    engine: str
    open: bool = False
    protocol_confirmed: bool = False
    unauthenticated: bool = False
    banner: str = ""
    detail: str = ""
    error: str = ""
    evidence: List[Evidence] = field(default_factory=list)


def _connect(host: str, port: int, timeout: float) -> Optional[socket.socket]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        return sock
    except OSError:
        return None


def _probe_mysql(sock: socket.socket, result: PortResult) -> None:
    """MySQL sends its handshake unsolicited; no bytes need to be written."""
    data = sock.recv(256)
    if len(data) < 5:
        return
    payload = data[4:]
    if payload[:1] == b"\x0a":
        version = payload[1:].split(b"\x00", 1)[0].decode("latin-1", "replace")
        result.protocol_confirmed = True
        result.banner = f"MySQL protocol 10, server version {version}"
        result.detail = "the server sent a MySQL handshake to an anonymous connection"
    elif payload[:1] == b"\xff":
        message = payload[3:].decode("latin-1", "replace").strip()
        result.protocol_confirmed = True
        result.banner = f"MySQL error packet: {message[:160]}"
        result.detail = (
            "the server answered with a MySQL error packet, which still confirms the "
            "engine is reachable from this network position"
        )


def _probe_postgres(sock: socket.socket, result: PortResult) -> None:
    """PostgreSQL SSLRequest: the reply is a single S or N byte."""
    sock.sendall(struct.pack(">II", 8, 80877103))
    data = sock.recv(1)
    if data in (b"S", b"N"):
        result.protocol_confirmed = True
        result.banner = f"PostgreSQL SSLRequest reply: {data.decode()}"
        result.detail = (
            "the server answered a PostgreSQL SSLRequest, confirming the engine is "
            "reachable and "
            + ("supports TLS" if data == b"S" else "does NOT offer TLS on this port")
        )
        if data == b"N":
            result.detail += " - traffic to this endpoint would be unencrypted"


def _probe_redis(sock: socket.socket, result: PortResult) -> None:
    """Redis PING: +PONG means no authentication is configured at all."""
    sock.sendall(b"PING\r\n")
    data = sock.recv(128)
    text = data.decode("latin-1", "replace").strip()
    if not text:
        return
    result.protocol_confirmed = text.startswith(("+", "-"))
    result.banner = f"Redis reply to PING: {text[:120]}"
    if text.startswith("+PONG"):
        result.unauthenticated = True
        result.detail = "the server executed PING for an unauthenticated client"
    elif "NOAUTH" in text or "unauthenticated" in text.lower():
        result.detail = "the server requires AUTH, but the port itself is reachable"
    else:
        result.detail = "the server responded in the Redis protocol"


def _probe_memcached(sock: socket.socket, result: PortResult) -> None:
    sock.sendall(b"version\r\n")
    data = sock.recv(128)
    text = data.decode("latin-1", "replace").strip()
    if text.upper().startswith("VERSION"):
        result.protocol_confirmed = True
        result.unauthenticated = True
        result.banner = f"Memcached {text[:80]}"
        result.detail = "the server executed a command for an unauthenticated client"


def _probe_http_json(sock: socket.socket, result: PortResult, host: str) -> None:
    """OpenSearch and Elasticsearch answer a plain HTTP GET on / with cluster info."""
    request = (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AWSProbe\r\nConnection: close\r\n\r\n"
    )
    sock.sendall(request.encode())
    data = sock.recv(2048).decode("latin-1", "replace")
    if not data.startswith("HTTP/"):
        return
    status_line = data.split("\r\n", 1)[0]
    result.protocol_confirmed = True
    result.banner = status_line
    if " 200 " in status_line and ("cluster_name" in data or "lucene_version" in data):
        result.unauthenticated = True
        result.detail = "the cluster returned its metadata to an unauthenticated request"
    elif " 401 " in status_line or " 403 " in status_line:
        result.detail = "the service requires authentication, but the port is reachable"
    else:
        result.detail = f"HTTP service reachable ({status_line})"


_PROBES = {
    3306: _probe_mysql,
    5432: _probe_postgres,
    6379: _probe_redis,
    11211: _probe_memcached,
}


def probe_port(host: str, port: int, engine: str, timeout: float) -> PortResult:
    result = PortResult(port=port, engine=engine)
    sock = _connect(host, port, timeout)
    if sock is None:
        result.error = "connection refused, filtered or timed out"
        return result
    result.open = True
    try:
        if port == 9200:
            _probe_http_json(sock, result, host)
        elif port in _PROBES:
            _PROBES[port](sock, result)
        else:
            try:
                banner = sock.recv(128)
                if banner:
                    result.banner = banner[:80].decode("latin-1", "replace")
            except OSError:
                pass
            result.detail = "TCP connection accepted; no protocol probe is implemented for this port"
    except OSError as exc:
        result.detail = f"connected, then {type(exc).__name__}: {exc}"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


def check_database_exposure(ctx: CheckContext, report: TargetReport) -> None:
    """Test whether a managed data-store endpoint answers from the internet."""
    target = ctx.target
    host = target.host
    report.service = report.service or "RDS"
    report.resource = host

    results: List[PortResult] = []
    for port, engine in DATABASE_PORTS:
        outcome = probe_port(host, port, engine, timeout=5.0)
        if outcome.open:
            results.append(outcome)

    if not results:
        report.record(
            "network:database-exposure",
            Outcome.NOT_VULNERABLE,
            f"none of the {len(DATABASE_PORTS)} common data-store ports accepted a "
            f"connection from this network position",
        )
        return

    report.facts["open_ports"] = [
        {"port": item.port, "engine": item.engine, "banner": item.banner} for item in results
    ]

    for item in results:
        if item.unauthenticated:
            _report_unauthenticated_store(ctx, report, item)
        elif item.protocol_confirmed:
            _report_reachable_store(ctx, report, item, Confidence.CONFIRMED)
        else:
            _report_reachable_store(ctx, report, item, Confidence.PROBABLE)


def _report_unauthenticated_store(ctx: CheckContext, report: TargetReport, item: PortResult) -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    report.add(
        Finding(
            check_id="DATASTORE-PUBLIC-NOAUTH",
            title=f"{item.engine} is reachable from the internet with no authentication",
            target=ctx.target.raw,
            resource=f"{ctx.target.host}:{item.port}",
            service=report.service,
            severity=severity_from_score(cvss31_score(vector)),
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"{ctx.target.host}:{item.port} accepted a connection from the public "
                f"internet and executed a command without any credentials. {item.detail}."
            ),
            impact=(
                "There is no authentication boundary in front of this data store. Anyone "
                "who can reach the port reads and writes every record it holds, which is "
                "an immediate and complete confidentiality and integrity loss for the data "
                "set, and a denial-of-service risk because the same access can flush or "
                "delete it. For Redis and Memcached specifically, unauthenticated access "
                "is also a routine path to remote code execution on the host and to "
                "poisoning whatever application caches its session or authorisation data "
                "here - which converts the exposure into application-level account "
                "takeover."
            ),
            poc="\n".join(
                [
                    f"# Reached from an ordinary internet host, no credentials involved:",
                    f"nc {ctx.target.host} {item.port}",
                    f"#   sent: PING / version",
                    f"#   received: {item.banner}",
                ]
            ),
            validation_steps=[
                f"a TCP connection to port {item.port} was accepted from the public internet",
                "a protocol-level command was executed without authentication and returned "
                "a valid engine response",
            ],
            remediation=(
                "Remove the public route immediately: set the instance or cluster to "
                "not publicly accessible, move it to private subnets, and restrict the "
                "security group to the specific application security group rather than "
                "0.0.0.0/0. Then enable authentication (Redis AUTH / ACLs, SASL for "
                "Memcached), require TLS in transit, and treat the stored data as "
                "compromised until logs prove otherwise."
            ),
            evidence=[],
            references=[
                "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
                "https://docs.aws.amazon.com/AmazonElastiCache/latest/red-ug/auth.html",
            ],
            details={"port": item.port, "engine": item.engine, "banner": item.banner},
        )
    )
    report.record(
        "network:database-exposure",
        Outcome.VULNERABLE,
        f"{item.engine} on port {item.port} answered an unauthenticated command",
    )


def _report_reachable_store(
    ctx: CheckContext, report: TargetReport, item: PortResult, confidence: Confidence
) -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
    report.add(
        Finding(
            check_id="DATASTORE-PUBLICLY-REACHABLE",
            title=f"{item.engine} endpoint is reachable from the public internet",
            target=ctx.target.raw,
            resource=f"{ctx.target.host}:{item.port}",
            service=report.service,
            severity=severity_from_score(cvss31_score(vector)),
            confidence=confidence,
            cvss_vector=vector,
            summary=(
                f"{ctx.target.host}:{item.port} accepted a TCP connection from an "
                f"arbitrary internet host. {item.detail or 'The port is open.'}"
                + (f" Banner: {item.banner}" if item.banner else "")
            ),
            impact=(
                "A managed database should only be reachable from the application tier. "
                "Direct internet exposure removes the outermost control and leaves engine "
                "authentication as the only barrier, which means unlimited offline-speed "
                "credential guessing against database users, immediate exposure to any "
                "pre-authentication vulnerability in the engine, and disclosure of the "
                "exact engine and version to anyone who asks. It also means a leaked "
                "connection string - from a public bucket, a mobile app bundle or a "
                "repository - is directly usable instead of being blocked by the network."
                + (
                    ""
                    if confidence is Confidence.CONFIRMED
                    else " The engine did not answer a protocol probe, so the service "
                    "behind the port is inferred from the port number and the endpoint "
                    "name rather than confirmed; verify the service before reporting."
                )
            ),
            poc="\n".join(
                [
                    f"nc -vz {ctx.target.host} {item.port}",
                    f"#   -> connection succeeded",
                ]
                + ([f"#   -> {item.banner}"] if item.banner else [])
            ),
            validation_steps=[
                f"TCP connect to {ctx.target.host}:{item.port} succeeded from a public host",
            ]
            + (
                ["the service replied in the expected wire protocol for this engine"]
                if item.protocol_confirmed
                else ["no protocol confirmation was obtained; reported at reduced confidence"]
            ),
            remediation=(
                "Set PubliclyAccessible to false, place the instance in private subnets "
                "with no internet gateway route, and scope the security group to the "
                "application tier. Reach the database through a bastion, SSM Session "
                "Manager or a VPN rather than from the internet."
            ),
            evidence=[],
            references=[
                "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"
            ],
            details={
                "port": item.port,
                "engine": item.engine,
                "banner": item.banner,
                "protocol_confirmed": item.protocol_confirmed,
            },
        )
    )
    report.record(
        "network:database-exposure",
        Outcome.VULNERABLE,
        f"port {item.port} ({item.engine}) is open to the internet",
    )
