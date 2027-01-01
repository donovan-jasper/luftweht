#!/usr/bin/env python3
"""Real Nmap/CLI/viewer check, restricted to services on 127.0.0.1.

Build both binaries first. Requires Python 3 and Nmap; no root or containers.
Keeps results in --output for inspection; never reuses an existing scan database.
"""
import argparse
import contextlib
import http.server
import json
import pathlib
import signal
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SimpleHTTP/0.6"

    def do_GET(self):
        body = b"<html><title>Luftweht loopback fixture</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # Scan probes intentionally close connections without HTTP.


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    db = output / "scan.db"
    if db.exists():
        raise SystemExit("Use a new --output directory; existing results are preserved.")

    with contextlib.ExitStack() as stack:
        # Both are outside the privileged range; only these fixtures answer HTTP.
        for port in (8080, 18080):
            server = Server(("127.0.0.1", port), Handler)
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        command = [str(ROOT / "luftweht"), "127.0.0.1", "--skip-discovery",
                   "--tcp-ports", "8080,18080-18179", "--tcp-chunks", "2",
                   "--max-workers", "1", "--db", str(db)]
        with (output / "interrupted.log").open("w") as log:
            first = subprocess.Popen(command + ["--timing", "T2"], stdout=log, stderr=log)
            stack.callback(stop, first)
            deadline = time.monotonic() + 30
            preserved = None
            while time.monotonic() < deadline:
                if first.poll() is not None:
                    raise AssertionError("Scanner exited before cancellation; see interrupted.log")
                if db.exists():
                    with sqlite3.connect(db) as conn:
                        try:
                            rows = conn.execute("SELECT port_start,status,completed_at FROM scan_progress ORDER BY port_start").fetchall()
                        except sqlite3.OperationalError:
                            rows = []
                    if len(rows) > 1 and rows[0][1] == "complete" and any(row[1] == "running" for row in rows[1:]):
                        preserved = rows[0]
                        break
                time.sleep(0.01)
            if preserved is None:
                raise AssertionError("Did not observe a completed chunk followed by active work")
            first.send_signal(signal.SIGINT)
            assert first.wait(timeout=10) != 0, "Interrupted scan reported success"
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT status FROM hosts").fetchone()[0] != "complete"
            assert conn.execute("SELECT COUNT(*) FROM scan_progress WHERE status='running'").fetchone()[0] == 0
        print("PASS: SIGINT stopped real Nmap and preserved unfinished work", flush=True)

        started = time.monotonic()
        with (output / "resumed.log").open("w") as log:
            resumed = subprocess.run(command + ["--timing", "T4"], input="y\n", text=True,
                                     stdout=log, stderr=log, timeout=180)
        assert resumed.returncode == 0, "Resume failed; see resumed.log"
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT status FROM hosts").fetchone()[0] == "complete"
            assert conn.execute("SELECT port_start,status,completed_at FROM scan_progress ORDER BY port_start LIMIT 1").fetchone() == preserved
            ports = conn.execute("SELECT port,service,version FROM ports WHERE state='open' ORDER BY port").fetchall()
            assert {row[0] for row in ports} == {8080, 18080}, ports
            assert all(row[1] == "http" and row[2] for row in ports), ports
        print(f"PASS: resumed in {time.monotonic()-started:.1f}s, retained completed chunk, detected both HTTP services: {ports}", flush=True)

        # Discovery and port selection also run through the actual CLI.
        with (output / "discovery.log").open("w") as log:
            discovered = subprocess.run([str(ROOT / "luftweht"), "127.0.0.1",
                "--tcp-ports", "18080", "--skip-service", "--max-workers", "1",
                "--db", str(output / "discovery.db")], stdout=log, stderr=log, timeout=60)
        assert discovered.returncode == 0, "Discovery run failed; see discovery.log"
        with sqlite3.connect(output / "discovery.db") as conn:
            assert conn.execute("SELECT ip,status FROM hosts").fetchall() == [("127.0.0.1", "complete")]
            assert conn.execute("SELECT port FROM ports WHERE state='open'").fetchall() == [(18080,)]
        print("PASS: real discovery finds loopback; restricted scope scans only requested TCP port", flush=True)

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            viewer_port = sock.getsockname()[1]
        viewer_log = stack.enter_context((output / "viewer.log").open("w"))
        viewer = subprocess.Popen([str(ROOT / "luftweht-viewer"), "-db", str(db),
                                   "-port", str(viewer_port)], stdout=viewer_log, stderr=viewer_log)
        stack.callback(stop, viewer)
        base = f"http://127.0.0.1:{viewer_port}"
        deadline = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen(base + "/api/stats", timeout=2) as response:
                    stats = json.load(response)
                break
            except (OSError, ValueError):
                if time.monotonic() > deadline:
                    raise AssertionError("Viewer did not start")
                time.sleep(0.1)
        assert stats["scans_completed"] == 1 and stats["total_open_ports"] == 2, stats
        with urllib.request.urlopen(base + "/api/hosts?port=18080") as response:
            assert len(json.load(response)) == 1
        with urllib.request.urlopen(base + "/api/hosts?port=18179") as response:
            assert json.load(response) == []
        # Keep a writer open so this new note remains in WAL during download.
        with sqlite3.connect(db) as writer:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("INSERT INTO comments(content,author) VALUES('live backup fixture','smoke')")
            writer.commit()
            with urllib.request.urlopen(base + "/api/backup") as response:
                (output / "download.db").write_bytes(response.read())
            with sqlite3.connect(output / "download.db") as backup:
                assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert backup.execute("SELECT COUNT(*) FROM comments WHERE content='live backup fixture'").fetchone()[0] == 1
        print("PASS: real viewer port filters and live backup preserve scan data and fresh notes", flush=True)
    print(f"Logs and databases: {output}")


if __name__ == "__main__":
    main()
