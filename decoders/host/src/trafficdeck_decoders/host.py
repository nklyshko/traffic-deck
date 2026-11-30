"""Launch with trafficdeck-decoder-host or python -m trafficdeck_decoders.host."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import ipaddress
import json
import logging
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import threading

import grpc
from google.protobuf.json_format import MessageToDict
from traffic.v1 import decoder_pb2 as pb, decoder_pb2_grpc as rpc

from .discovery import Registry, default_home, safe_error
from .service import DecoderService, MAX_MESSAGE_BYTES

GRPC_OPTIONS = (
    ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
    ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
)


def bind_address(address: str) -> tuple[str, Path | None]:
    if address.startswith("/"):
        address = "unix:" + address
    if address.startswith("unix:"):
        path = Path(address[5:])
        if not path.is_absolute():
            raise ValueError("Unix socket path must be absolute")
        return "unix:" + str(path), path
    if address.startswith("["):
        closing = address.find("]")
        if closing < 0 or address[closing + 1:closing + 2] != ":":
            raise ValueError("expected loopback host:port")
        host, port = address[1:closing], address[closing + 2:]
    else:
        host, separator, port = address.rpartition(":")
        if not separator:
            raise ValueError("expected loopback host:port")
    if host != "localhost" and not ipaddress.ip_address(host).is_loopback:
        raise ValueError("decoder host must listen on loopback, not a public interface")
    if not port.isascii() or not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ValueError("invalid decoder host port")
    return address, None


def _prepare_socket(path: Path) -> None:
    try:
        before = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(before.st_mode) or before.st_uid != os.getuid():
        raise ValueError("decoder socket path is occupied by a non-socket or another owner")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.2)
        try:
            connection.connect(str(path))
        except (ConnectionRefusedError, FileNotFoundError):
            # SIGKILL leaves the inode behind; restart must reclaim only an unchanged,
            # unreachable socket, never an active host or a symlink/regular file.
            try:
                after = path.lstat()
            except FileNotFoundError:
                return
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError("decoder socket changed during startup")
            path.unlink()
        else:
            raise ValueError("decoder socket is already in use")


def create_server(service: DecoderService, address: str):
    address, path = bind_address(address)
    if path:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _prepare_socket(path)
    server = grpc.server(ThreadPoolExecutor(max_workers=8), options=GRPC_OPTIONS,
                         maximum_concurrent_rpcs=32)
    rpc.add_DecoderServiceServicer_to_server(service, server)
    old_umask = os.umask(0o077) if path else None
    try:
        port = server.add_insecure_port(address)
    finally:
        if old_umask is not None:
            os.umask(old_umask)
    if not port:
        raise RuntimeError("could not bind decoder host address")
    if path:
        path.chmod(0o600)
    return server, port


def probe(service: DecoderService) -> int:
    result = service.ListDecoders(pb.DecoderEmpty(), None)
    document = MessageToDict(result, preserving_proto_field_name=True,
                             use_integers_for_enums=True, always_print_fields_with_no_presence=True)
    print(json.dumps(document, sort_keys=True))
    return 1 if result.diagnostics else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TrafficDeck's local Python decoder host")
    parser.add_argument("--probe", action="store_true", help="print discovery JSON and fail on diagnostics")
    parser.add_argument("--addr", default=os.environ.get("DECODER_HOST_ADDR"), help="Unix socket or loopback host:port")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    try:
        # Plugin prints are not an RPC protocol; keep stdout exclusively for probe JSON.
        with redirect_stdout(sys.stderr):
            service = DecoderService(Registry())
        if args.probe:
            return probe(service)
        address = args.addr or str(default_home() / "run" / "decoders.sock")
        server, _ = create_server(service, address)
        stopped = threading.Event()

        def stop(signum, frame):
            stopped.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        server.start()
        logging.getLogger(__name__).info("decoder host running (%d decoders)", len(service.registry.decoders))
        try:
            stopped.wait()
        finally:
            server.stop(grace=2).wait()
        return 0
    except Exception as exc:
        if args.probe:
            print(json.dumps({"api_version": 1, "decoders": [], "diagnostics": [
                {"source": "host", "name": "", "error": safe_error(exc)}
            ], "runtime_id": os.environ.get("DECODER_RUNTIME_ID", ""),
                "generation": os.environ.get("DECODER_GENERATION", ""), "running": False, "status": "failed"}))
        else:
            logging.getLogger(__name__).error("decoder host failed: %s", safe_error(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
