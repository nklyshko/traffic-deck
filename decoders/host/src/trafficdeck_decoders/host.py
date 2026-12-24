"""Launch with trafficdeck-decoder-host or python -m trafficdeck_decoders.host."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import importlib.metadata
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

from .discovery import Registry, _normalize_dist_name, default_home, safe_error
from .service import DecoderService, HOST_RPC_API_VERSION, MAX_MESSAGE_BYTES

GRPC_OPTIONS = (
    ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
    ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
)


def bind_address(address: str) -> tuple[str, Path]:
    if address.startswith("/"):
        address = "unix:" + address
    if not address.startswith("unix:"):
        raise ValueError("decoder host requires an absolute Unix socket path")
    path = Path(address[5:])
    if not path.is_absolute():
        raise ValueError("Unix socket path must be absolute")
    return "unix:" + str(path), path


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
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _prepare_socket(path)
    server = grpc.server(ThreadPoolExecutor(max_workers=8), options=GRPC_OPTIONS,
                         maximum_concurrent_rpcs=32)
    rpc.add_DecoderServiceServicer_to_server(service, server)
    old_umask = os.umask(0o077)
    try:
        port = server.add_insecure_port(address)
    finally:
        os.umask(old_umask)
    if not port:
        raise RuntimeError("could not bind decoder host address")
    path.chmod(0o600)
    return server, port


def _installed_packages() -> list[str]:
    names: set[str] = set()
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name")
        if name:
            names.add(_normalize_dist_name(name))
    return sorted(names)


def probe(service: DecoderService) -> int:
    result = service.ListDecoders(pb.DecoderEmpty(), None)
    document = MessageToDict(result, preserving_proto_field_name=True,
                             use_integers_for_enums=True, always_print_fields_with_no_presence=True)
    document["decoder_names"] = [d.name for d in result.decoders]
    document["entry_point_packages"] = sorted(service.registry.loaded_packages)
    document["installed_packages"] = _installed_packages()
    print(json.dumps(document, sort_keys=True))
    return 1 if result.diagnostics else 0


def _watch_parent_fd(fd_str: str, stopped: threading.Event, ready: threading.Event) -> None:
    fd = int(fd_str)

    def watch() -> None:
        try:
            while os.read(fd, 1):
                pass
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            if not ready.is_set():
                # Parent died during startup/discovery before serving; exit immediately
                # so a blocked third-party import cannot linger as an orphan.
                os._exit(0)
            stopped.set()

    threading.Thread(target=watch, name="parent-watch", daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TrafficDeck's local Python decoder host")
    parser.add_argument("--probe", action="store_true", help="print discovery JSON and fail on diagnostics")
    parser.add_argument("--addr", default=os.environ.get("DECODER_HOST_ADDR"), help="Unix socket path")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    stopped = threading.Event()
    ready = threading.Event()
    try:
        # Start the parent-death watcher before importing third-party decoder code
        # so startup or probe interruption cannot leave an orphan process.
        if parent_fd := os.environ.get("DECODER_HOST_PARENT_FD"):
            _watch_parent_fd(parent_fd, stopped, ready)
        # Decoder prints are not an RPC protocol; keep stdout exclusively for probe JSON.
        with redirect_stdout(sys.stderr):
            service = DecoderService(Registry())
        if args.probe:
            return probe(service)
        address = args.addr or str(default_home() / "run" / "decoders.sock")
        server, _ = create_server(service, address)

        def stop(signum, frame):
            stopped.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        server.start()
        ready.set()
        logging.getLogger(__name__).info("decoder host running (%d decoders)", len(service.registry.decoders))
        try:
            stopped.wait()
        finally:
            server.stop(grace=2).wait()
        return 0
    except Exception as exc:
        if args.probe:
            print(json.dumps({"api_version": HOST_RPC_API_VERSION, "decoders": [], "decoder_names": [],
                              "entry_point_packages": [], "installed_packages": [], "diagnostics": [
                {"source": "host", "name": "", "error": safe_error(exc)}
            ], "version": os.environ.get("TRAFFICDECK_VERSION", ""),
                "running": False, "status": "failed"}))
        else:
            logging.getLogger(__name__).error("decoder host failed: %s", safe_error(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
