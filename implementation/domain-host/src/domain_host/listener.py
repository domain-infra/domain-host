"""Observe an installed listener using a single, read-only systemd query."""

import json
import re
import subprocess
from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class Listener:
    unit: str
    memory_bytes: int
    tasks: int
    cpu_seconds: int

    def __post_init__(self) -> None:
        if type(self.unit) is not str or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.service", self.unit
        ):
            raise ValueError("Invalid service unit")
        for value in (self.memory_bytes, self.tasks, self.cpu_seconds):
            if type(value) is not int or value < 1:
                raise ValueError("Invalid service limit")

    def encode(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True).encode()

    @classmethod
    def decode(cls, wire: bytes) -> "Listener":
        try:
            listener = cls(**json.loads(wire))
        except (TypeError, ValueError, RecursionError):
            raise ValueError("Invalid listener profile") from None
        if listener.encode() != wire:
            raise ValueError("Noncanonical listener profile")
        return listener

    def healthy(self) -> bool:
        expected = {
            "FragmentPath": f"/etc/systemd/system/{self.unit}",
            "NeedDaemonReload": "no",
            "UnitFileState": "enabled",
            "ActiveState": "active",
            "MemoryMax": str(self.memory_bytes),
            "TasksMax": str(self.tasks),
            "CPUQuotaPerSecUSec": f"{self.cpu_seconds}s",
        }
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", self.unit, "--property=" + ",".join(expected)],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
            text=True,
            check=True,
        )
        return sorted(result.stdout.splitlines()) == sorted(
            f"{name}={value}" for name, value in expected.items()
        )
