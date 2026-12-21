"""Local loopback HTTPS CONNECT egress proxy enforcing network-level anti-SSRF & DNS pinning.

Defense-in-depth for Playwright Chromium:
- `page.route()` alone can miss server-side 30x redirects or suffer DNS rebinding TOCTOU.
- Routing Chromium traffic through this loopback proxy guarantees that EVERY outbound TCP
  connection (initial page, 30x redirect target, subresources, WebSockets, workers) is validated
  via `SSRFGuard.validate_url()` and connected directly to the verified public IP address.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

import structlog

from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard, is_ip_blocked

logger = structlog.get_logger(__name__)

_HEADER_READ_LIMIT = 16_384
_CONNECT_TIMEOUT_SECONDS = 5.0


def _parse_connect_authority(authority: str) -> tuple[str, int] | None:
    raw = authority.strip()
    if not raw:
        return None
    if raw.startswith("["):
        closing = raw.find("]")
        if closing == -1:
            return None
        host = raw[1:closing]
        rest = raw[closing + 1 :]
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        if ":" not in raw:
            return None
        host, port_str = raw.rsplit(":", 1)
    if not host or not port_str.isdigit():
        return None
    return host, int(port_str)


async def _pipe_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    try:
        while True:
            chunk = await reader.read(32_768)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
        if writer.can_write_eof():
            with suppress(OSError):
                writer.write_eof()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass


class SSRFEgressProxy:
    """Loopback HTTP CONNECT proxy pinning every Chromium TLS tunnel to a validated public IP."""

    def __init__(self, ssrf_guard: SSRFGuard) -> None:
        self._ssrf_guard = ssrf_guard
        self._server: asyncio.AbstractServer | None = None
        self._port: int | None = None
        self._client_tasks: set[asyncio.Task[None]] = set()
        self.blocked_targets: list[tuple[str, str]] = []

    @property
    def server_url(self) -> str:
        if self._port is None:
            raise RuntimeError("SSRFEgressProxy has not been started.")
        return f"http://127.0.0.1:{self._port}"

    async def start(self) -> str:
        if self._server is not None and self._port is not None:
            return self.server_url
        self._server = await asyncio.start_server(
            self._on_client_connected,
            host="127.0.0.1",
            port=0,
        )
        sockets = self._server.sockets
        if not sockets:
            raise RuntimeError("SSRFEgressProxy failed to bind a loopback socket.")
        self._port = int(sockets[0].getsockname()[1])
        return self.server_url

    def _on_client_connected(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_client(client_reader, client_writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            for task in list(self._client_tasks):
                task.cancel()
            if self._client_tasks:
                await asyncio.gather(*self._client_tasks, return_exceptions=True)
                self._client_tasks.clear()
            with suppress(TimeoutError, OSError):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            self._server = None
            self._port = None

    @asynccontextmanager
    async def running(self) -> AsyncIterator[str]:
        """Context manager starting the loopback egress proxy and stopping it cleanly on exit."""
        url = await self.start()
        try:
            yield url
        finally:
            await self.stop()

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status_line: str,
        message: str,
    ) -> None:
        body = message.encode("utf-8")
        response = (
            f"HTTP/1.1 {status_line}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        with suppress(OSError):
            writer.write(response)
            await writer.drain()

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            raw_head = await asyncio.wait_for(
                client_reader.readuntil(b"\r\n\r\n"),
                timeout=5.0,
            )
            if len(raw_head) > _HEADER_READ_LIMIT:
                await self._send_error(client_writer, "431 Request Header Fields Too Large", "Too large")
                return

            request_line = raw_head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = request_line.split()
            if len(parts) < 2:
                await self._send_error(client_writer, "400 Bad Request", "Malformed proxy request")
                return

            method, target = parts[0].upper(), parts[1]
            # Only HTTPS CONNECT tunnels are allowed; plain HTTP proxy requests are strictly rejected
            if method != "CONNECT":
                self.blocked_targets.append((target, "non_https_proxy_method"))
                await self._send_error(
                    client_writer,
                    "403 Forbidden",
                    "Only HTTPS CONNECT tunnels are allowed by ScriptSentinel SSRF policy.",
                )
                return

            parsed_auth = _parse_connect_authority(target)
            if parsed_auth is None:
                self.blocked_targets.append((target, "invalid_authority"))
                await self._send_error(client_writer, "400 Bad Request", "Invalid CONNECT authority")
                return

            host, port = parsed_auth
            formatted_host = f"[{host}]" if ":" in host else host
            candidate_url = f"https://{formatted_host}:{port}/"

            try:
                validated = await self._ssrf_guard.validate_url(candidate_url)
            except SSRFBlockedError as exc:
                self.blocked_targets.append((target, exc.reason))
                logger.warning(
                    "egress_proxy_ssrf_blocked",
                    target=target,
                    reason=exc.reason,
                )
                await self._send_error(
                    client_writer,
                    "403 Forbidden",
                    f"SSRF blocked: {exc.reason}",
                )
                return

            # Connect directly to a validated public IP (IPv4-first, eliminates DNS rebinding TOCTOU!)
            upstream_reader: asyncio.StreamReader | None = None
            opened_writer: asyncio.StreamWriter | None = None
            last_connect_exc: Exception | None = None
            for pinned_ip in validated.resolved_ips:
                try:
                    upstream_reader, opened_writer = await asyncio.wait_for(
                        asyncio.open_connection(pinned_ip, validated.port),
                        timeout=_CONNECT_TIMEOUT_SECONDS,
                    )
                    break
                except (TimeoutError, OSError) as exc:
                    last_connect_exc = exc
                    continue
            if upstream_reader is None or opened_writer is None:
                await self._send_error(
                    client_writer, "502 Bad Gateway", f"Upstream failed: {last_connect_exc}"
                )
                return
            upstream_writer = opened_writer

            peername = opened_writer.get_extra_info("peername")
            if isinstance(peername, tuple) and peername:
                peer_ip = str(peername[0]).split("%", 1)[0]
                blocked, reason = is_ip_blocked(peer_ip)
                if blocked:
                    self.blocked_targets.append((target, reason or "blocked_peer_ip"))
                    await self._send_error(
                        client_writer,
                        "403 Forbidden",
                        "Connected peer IP blocked by SSRF policy.",
                    )
                    return

            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()

            t1 = asyncio.create_task(_pipe_stream(client_reader, opened_writer))
            t2 = asyncio.create_task(_pipe_stream(upstream_reader, client_writer))
            try:
                _, pending = await asyncio.wait(
                    {t1, t2},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            except asyncio.CancelledError:
                t1.cancel()
                t2.cancel()
                await asyncio.gather(t1, t2, return_exceptions=True)
        except (
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            asyncio.CancelledError,
            TimeoutError,
            OSError,
        ):
            pass
        finally:
            if upstream_writer is not None:
                with suppress(OSError):
                    upstream_writer.close()
            with suppress(OSError):
                client_writer.close()
