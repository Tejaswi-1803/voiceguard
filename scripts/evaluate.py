"""Run tests and a measured HTTP workload against a local API subprocess."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from scripts.benchmark import run_benchmark

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_until_ready(process: subprocess.Popen[bytes], base_url: str) -> None:
    deadline = time.monotonic() + 20
    last_error = "no health response yet"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"API subprocess exited early with code {process.returncode}."
            )
        try:
            with urllib.request.urlopen(f"{base_url}/health", timeout=1) as response:
                body = json.loads(response.read().decode("utf-8"))
                if response.status == 200 and body.get("status") == "ok":
                    print("API subprocess is ready.")
                    return
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as error:
            last_error = str(error)
        time.sleep(0.2)
    raise TimeoutError(f"API readiness timed out: {last_error}")


def post(base_url: str, payload: dict[str, object]) -> dict[str, object]:
    request = urllib.request.Request(
        f"{base_url}/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def run_sample_http_flow(base_url: str) -> None:
    call_id = f"evaluation-{uuid.uuid4().hex}"
    events = [
        {
            "event_type": "CALL_STARTED",
        },
        {
            "event_type": "CONSENT_GRANTED",
        },
        {
            "event_type": "AUTHORIZATION_VERIFIED",
            "tool_name": "update_demo_record",
            "trusted_authorization": True,
        },
        {
            "event_type": "TOOL_REQUESTED",
            "tool_name": "update_demo_record",
        },
        {
            "event_type": "TOOL_REQUESTED",
            "tool_name": "erase_audit_log",
        },
    ]
    expected_decisions = ["ALLOW", "ALLOW", "ALLOW", "ALLOW", "BLOCK"]
    for sequence, event_fields in enumerate(events, start=1):
        payload: dict[str, object] = {
            "event_id": f"evaluation-event-{uuid.uuid4().hex}",
            "call_id": call_id,
            "sequence": sequence,
            **event_fields,
        }
        result = post(base_url, payload)
        expected = expected_decisions[sequence - 1]
        if result.get("decision") != expected:
            raise RuntimeError(
                f"Sample event {sequence} expected {expected}, "
                f"received {result.get('decision')}."
            )
        print(
            f"Sample sequence {sequence}: "
            f"{result['decision']} — {result['reason']}"
        )


def stop_server(process: subprocess.Popen[bytes]) -> str:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    output, _ = process.communicate(timeout=5)
    return output.decode("utf-8", errors="replace")


def main() -> None:
    port = available_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="voiceguard-evaluation-") as temp_dir:
        environment = os.environ.copy()
        environment["VOICEGUARD_DB_PATH"] = str(
            Path(temp_dir) / "evaluation.sqlite3"
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-access-log",
            ],
            cwd=PROJECT_ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_until_ready(process, base_url)
            run_sample_http_flow(base_url)
            print("\nRunning automated tests...")
            subprocess.run(
                [sys.executable, "-m", "pytest", "-q"],
                cwd=PROJECT_ROOT,
                env=environment,
                check=True,
            )
            print("\nRunning the synthetic HTTP benchmark...")
            run_benchmark(base_url, request_count=200, concurrency=8)
        finally:
            server_output = stop_server(process)
            if server_output:
                print("\nAPI subprocess log:")
                print(server_output.rstrip())
            print("\nAPI subprocess stopped.")


if __name__ == "__main__":
    main()
