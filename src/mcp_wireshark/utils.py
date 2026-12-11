"""Utility functions for Wireshark integration."""

import asyncio
import shutil
import subprocess
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import cast

from .types import PacketInfo


class WiresharkNotFoundError(Exception):
    """Raised when tshark or dumpcap is not found."""


def check_wireshark_installed() -> dict[str, str | None]:
    """
    Check if Wireshark tools are installed.

    Returns:
        Dictionary with paths to tshark and dumpcap (None if not found)
    """
    return {
        "tshark": shutil.which("tshark"),
        "dumpcap": shutil.which("dumpcap"),
    }


async def run_tshark(args: list[str], timeout: float = 30, input_data: str | None = None) -> str:
    """
    Run tshark command asynchronously.

    Args:
        args: Command arguments
        timeout: Timeout in seconds
        input_data: Optional stdin data

    Returns:
        Command output

    Raises:
        WiresharkNotFoundError: If tshark is not found
        subprocess.TimeoutExpired: If command times out
    """
    tshark_path = shutil.which("tshark")
    if not tshark_path:
        raise WiresharkNotFoundError("tshark not found. Please install Wireshark/tshark.")

    cmd = [tshark_path] + args

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.PIPE if input_data else None,
    )

    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=input_data.encode() if input_data else None),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise subprocess.TimeoutExpired(cmd, timeout)

    if proc.returncode != 0:
        error_msg = stderr.decode() if stderr else "Unknown error"
        raise RuntimeError(f"tshark failed: {error_msg}")

    return stdout.decode()


async def stream_tshark(
    args: list[str], consume: Callable[[bytes], None], timeout: int = 30
) -> None:
    tshark_path = shutil.which("tshark")
    if not tshark_path:
        raise WiresharkNotFoundError("tshark not found. Please install Wireshark/tshark.")

    cmd = [tshark_path, *args]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    assert proc.stdout is not None
    assert proc.stderr is not None

    async def read_stdout(stdout: asyncio.StreamReader) -> None:
        while chunk := await stdout.read(65536):
            consume(chunk)

    async def read_stderr(stderr: asyncio.StreamReader) -> bytes:
        message = bytearray()
        while chunk := await stderr.read(65536):
            message.extend(chunk[: 16384 - len(message)])
        return bytes(message)

    stdout_task = asyncio.create_task(read_stdout(proc.stdout))
    stderr_task = asyncio.create_task(read_stderr(proc.stderr))
    try:
        _, stderr, returncode = await asyncio.wait_for(
            asyncio.gather(stdout_task, stderr_task, proc.wait()), timeout
        )
    except BaseException as exc:
        stdout_task.cancel()
        stderr_task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        if proc.returncode is None:
            with suppress(ProcessLookupError):
                proc.kill()
        # Drain paused pipes so the killed process can finish shutting down.
        await proc.communicate()
        if isinstance(exc, asyncio.TimeoutError):
            raise subprocess.TimeoutExpired(cmd, timeout) from exc
        raise

    if returncode:
        error = stderr.decode(errors="replace").strip() or "Unknown error"
        raise RuntimeError(f"tshark failed: {error}")


async def run_dumpcap(args: list[str], timeout: float = 30) -> str:
    """
    Run dumpcap command asynchronously.

    Args:
        args: Command arguments
        timeout: Timeout in seconds

    Returns:
        Command output

    Raises:
        WiresharkNotFoundError: If dumpcap is not found
    """
    dumpcap_path = shutil.which("dumpcap")
    if not dumpcap_path:
        # Fallback to tshark if dumpcap not available
        return await run_tshark(args, timeout)

    cmd = [dumpcap_path] + args

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise subprocess.TimeoutExpired(cmd, timeout)

    if proc.returncode != 0:
        error_msg = stderr.decode() if stderr else "Unknown error"
        raise RuntimeError(f"dumpcap failed: {error_msg}")

    return stdout.decode()


def parse_packet_json(packet_json: Mapping[str, object]) -> PacketInfo:
    """
    Parse packet JSON from tshark into PacketInfo.

    Args:
        packet_json: Raw packet JSON from tshark

    Returns:
        Parsed packet information
    """
    source = cast(dict[str, object], packet_json.get("_source", {}))
    layers = cast(dict[str, object], source.get("layers", {}))
    frame = cast(dict[str, object], layers.get("frame", {}))

    # Extract basic info
    info: PacketInfo = {
        "number": int(cast("int | str", frame.get("frame.number", 0))),
        "timestamp": cast(str, frame.get("frame.time", "")),
        "length": int(cast("int | str", frame.get("frame.len", 0))),
        "protocol": "",
        "source": "",
        "destination": "",
        "info": "",
        "layers": layers,
    }

    # Try to extract protocol info
    if "ip" in layers:
        ip_layer = cast(dict[str, object], layers["ip"])
        info["source"] = cast(str, ip_layer.get("ip.src", ""))
        info["destination"] = cast(str, ip_layer.get("ip.dst", ""))
    elif "ipv6" in layers:
        ipv6_layer = cast(dict[str, object], layers["ipv6"])
        info["source"] = cast(str, ipv6_layer.get("ipv6.src", ""))
        info["destination"] = cast(str, ipv6_layer.get("ipv6.dst", ""))

    # Get highest layer protocol
    if "tcp" in layers:
        info["protocol"] = "TCP"
    elif "udp" in layers:
        info["protocol"] = "UDP"
    elif "icmp" in layers:
        info["protocol"] = "ICMP"
    elif "arp" in layers:
        info["protocol"] = "ARP"
    else:
        # Use frame protocols field
        protocols = cast(str, frame.get("frame.protocols", ""))
        if protocols:
            info["protocol"] = protocols.split(":")[-1].upper()

    return info
