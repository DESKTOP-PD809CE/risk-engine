"""测试用的极简 RESP2 服务器（仅实现本项目用到的 Redis 命令）。

目的：在没有真实 Redis 的环境下，验证 redis-py 客户端、pipeline、会话列表、
滑动窗口 ZSET 与降级/恢复逻辑，而不是只验证内存降级路径。

支持命令：PING、CLIENT、SELECT、RPUSH、LTRIM、EXPIRE、LRANGE、ZADD、
ZREMRANGEBYSCORE、ZCARD、QUIT（未知命令返回 -ERR）。
仅监听 127.0.0.1，供测试使用，不用于生产。
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Any


def _bulk(data: str | bytes) -> bytes:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return b"$" + str(len(raw)).encode() + b"\r\n" + raw + b"\r\n"


def _integer(value: int) -> bytes:
    return b":" + str(int(value)).encode() + b"\r\n"


def _array(items: list[str]) -> bytes:
    out = b"*" + str(len(items)).encode() + b"\r\n"
    for item in items:
        out += _bulk(item)
    return out


class MiniRedis:
    def __init__(self, port: int = 0) -> None:
        self.port = port
        self._lock = threading.RLock()
        self.lists: dict[str, list[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.expires: dict[str, float] = {}
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._conns: list[socket.socket] = []
        self._conn_threads: list[threading.Thread] = []

    # -- 生命周期 -----------------------------------------------------------
    def start(self) -> "MiniRedis":
        self._stop.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        self.port = sock.getsockname()[1]
        sock.listen(32)
        sock.settimeout(0.15)
        self._sock = sock
        self._thread = threading.Thread(target=self._accept_loop, name="mini-redis", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.5)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(0.25)
            with self._lock:
                self._conns.append(conn)
            thread = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            self._conn_threads.append(thread)
            thread.start()

    # -- 连接处理 -----------------------------------------------------------
    @staticmethod
    def _read_command(rfile: Any) -> list[str] | None:
        line = rfile.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            return []
        if line.startswith(b"*"):
            try:
                count = int(line[1:])
            except ValueError:
                return None
            args: list[str] = []
            for _ in range(count):
                header = rfile.readline()
                if not header:
                    return None
                header = header.strip()
                if header.startswith(b"$"):
                    try:
                        length = int(header[1:])
                    except ValueError:
                        return None
                    if length < 0:
                        args.append("")
                        continue
                    data = rfile.read(length)
                    rfile.read(2)  # CRLF
                    args.append(data.decode("utf-8", errors="replace"))
                else:
                    args.append(header.decode("utf-8", errors="replace"))
            return args
        return line.decode("utf-8", errors="replace").split()

    def _handle_conn(self, conn: socket.socket) -> None:
        rfile = conn.makefile("rb")
        try:
            while not self._stop.is_set():
                try:
                    args = self._read_command(rfile)
                except (OSError, socket.timeout):
                    break
                if args is None:
                    break
                if not args:
                    continue
                response, close = self._dispatch(args)
                try:
                    conn.sendall(response)
                except OSError:
                    break
                if close:
                    break
        finally:
            try:
                rfile.close()
            except Exception:
                pass
            try:
                conn.close()
            except OSError:
                pass
            with self._lock:
                if conn in self._conns:
                    self._conns.remove(conn)

    # -- 命令实现 -----------------------------------------------------------
    def _expired(self, key: str) -> bool:
        expires = self.expires.get(key)
        if expires is not None and expires <= time.time():
            self.expires.pop(key, None)
            self.lists.pop(key, None)
            self.zsets.pop(key, None)
            return True
        return False

    def _dispatch(self, args: list[str]) -> tuple[bytes, bool]:
        cmd = args[0].upper()
        rest = args[1:]
        with self._lock:
            if cmd == "PING":
                return b"+PONG\r\n", False
            if cmd in {"CLIENT", "SELECT"}:
                return b"+OK\r\n", False
            if cmd == "QUIT":
                return b"+OK\r\n", True
            if cmd == "RPUSH":
                if len(rest) < 2:
                    return b"-ERR wrong number of arguments\r\n", False
                key = rest[0]
                self._expired(key)
                lst = self.lists.setdefault(key, [])
                lst.extend(rest[1:])
                return _integer(len(lst)), False
            if cmd == "LTRIM":
                if len(rest) != 3:
                    return b"-ERR wrong number of arguments\r\n", False
                key, start, stop = rest[0], int(rest[1]), int(rest[2])
                self._expired(key)
                lst = self.lists.get(key, [])
                size = len(lst)
                begin = start if start >= 0 else max(0, size + start)
                end = stop if stop >= 0 else size + stop
                end = min(end, size - 1)
                self.lists[key] = lst[begin : end + 1] if begin <= end else []
                return b"+OK\r\n", False
            if cmd == "EXPIRE":
                if len(rest) != 2:
                    return b"-ERR wrong number of arguments\r\n", False
                self.expires[rest[0]] = time.time() + int(rest[1])
                return _integer(1), False
            if cmd == "LRANGE":
                if len(rest) != 3:
                    return b"-ERR wrong number of arguments\r\n", False
                key, start, stop = rest[0], int(rest[1]), int(rest[2])
                self._expired(key)
                lst = self.lists.get(key, [])
                size = len(lst)
                begin = start if start >= 0 else max(0, size + start)
                end = stop if stop >= 0 else size + stop
                end = min(end, size - 1)
                items = lst[begin : end + 1] if begin <= end else []
                return _array(items), False
            if cmd == "ZADD":
                if len(rest) < 3 or (len(rest) - 1) % 2 != 0:
                    return b"-ERR wrong number of arguments\r\n", False
                key = rest[0]
                self._expired(key)
                zset = self.zsets.setdefault(key, {})
                added = 0
                for idx in range(1, len(rest), 2):
                    score = float(rest[idx])
                    member = rest[idx + 1]
                    if member not in zset:
                        added += 1
                    zset[member] = score
                return _integer(added), False
            if cmd == "ZREMRANGEBYSCORE":
                if len(rest) != 3:
                    return b"-ERR wrong number of arguments\r\n", False
                key = rest[0]
                minimum, maximum = float(rest[1]), float(rest[2])
                self._expired(key)
                zset = self.zsets.get(key, {})
                remove = [member for member, score in zset.items() if minimum <= score <= maximum]
                for member in remove:
                    zset.pop(member, None)
                return _integer(len(remove)), False
            if cmd == "ZCARD":
                if len(rest) != 1:
                    return b"-ERR wrong number of arguments\r\n", False
                self._expired(rest[0])
                return _integer(len(self.zsets.get(rest[0], {}))), False
            if cmd == "DEL":
                removed = 0
                for key in rest:
                    for store in (self.lists, self.zsets, self.expires):
                        if key in store:
                            store.pop(key, None)
                            removed += 1
                return _integer(removed), False
            return f"-ERR unknown command '{cmd}'\r\n".encode(), False
