from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable

from pqprobe import __version__
from pqprobe.models.enums import Severity, TargetType
from pqprobe.models.report import ScanReport, TargetResult
from pqprobe.services.host_audit import audit_linux_host
from pqprobe.services.ssh_probe import probe_ssh
from pqprobe.services.tls_probe import probe_tls
from pqprobe.utils.network import TargetEndpoint, expand_target
from pqprobe.utils.starttls import STARTTLS_DEFAULT_PORTS

_MAX_WORKERS_CAP = 32


ProgressCallback = Callable[[int, int, str], None]


class ScanController:
    """Coordinates concurrent TLS/SSH probes and local Linux host audits."""

    def __init__(
        self,
        timeout: float = 5.0,
        workers: int = 8,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        self.timeout = max(0.5, min(timeout, 60.0))
        self.workers = max(1, min(workers, _MAX_WORKERS_CAP))
        self.on_progress = on_progress

    def scan_tls(
        self,
        targets: list[str],
        all_groups: bool = False,
        starttls: str | None = None,
    ) -> ScanReport:
        default_port = STARTTLS_DEFAULT_PORTS.get(starttls.lower(), 443) if starttls else 443
        return self._run_network_scan(
            targets=targets,
            default_port=default_port,
            target_type=TargetType.TLS,
            probe_fn=lambda ep, to: probe_tls(ep, timeout=to, all_groups=all_groups, starttls=starttls),
        )

    def scan_ssh(self, targets: list[str]) -> ScanReport:
        return self._run_network_scan(
            targets=targets,
            default_port=22,
            target_type=TargetType.SSH,
            probe_fn=probe_ssh,
        )

    def scan_host(
        self,
        root: Path = Path("/"),
        extra_cert_dirs: list[Path] | None = None,
    ) -> ScanReport:
        if self.on_progress:
            self.on_progress(0, 1, f"host {root}")
        result = audit_linux_host(root=root, extra_cert_dirs=extra_cert_dirs)
        if self.on_progress:
            self.on_progress(1, 1, result.target)
        return ScanReport(tool_version=__version__, results=[result])

    def scan_combined(
        self,
        tls_targets: list[str] | None = None,
        ssh_targets: list[str] | None = None,
        include_host: bool = False,
        root: Path = Path("/"),
        extra_cert_dirs: list[Path] | None = None,
        all_groups: bool = False,
        starttls: str | None = None,
    ) -> ScanReport:
        combined: list[TargetResult] = []
        if include_host:
            combined.extend(self.scan_host(root=root, extra_cert_dirs=extra_cert_dirs).results)
        if tls_targets:
            combined.extend(self.scan_tls(tls_targets, all_groups=all_groups, starttls=starttls).results)
        if ssh_targets:
            combined.extend(self.scan_ssh(ssh_targets).results)
        return ScanReport(tool_version=__version__, results=combined)

    def _run_network_scan(
        self,
        targets: list[str],
        default_port: int,
        target_type: TargetType,
        probe_fn: Callable[[TargetEndpoint, float], TargetResult],
    ) -> ScanReport:
        endpoints: list[TargetEndpoint] = []
        results: list[TargetResult] = []
        seen: set[str] = set()

        for raw in targets:
            cleaned = raw.strip()
            if not cleaned or cleaned.startswith("#"):
                continue
            try:
                expanded = expand_target(cleaned, default_port=default_port)
            except ValueError as exc:
                results.append(
                    TargetResult(
                        target=cleaned,
                        target_type=target_type,
                        score=0,
                        grade="F",
                        error=str(exc),
                    )
                )
                continue
            for ep in expanded:
                if ep.label not in seen:
                    seen.add(ep.label)
                    endpoints.append(ep)

        if endpoints:
            total = len(endpoints)
            done = 0
            if self.on_progress:
                self.on_progress(0, total, f"{target_type.value} {endpoints[0].label}")
            pool_size = min(self.workers, total)
            ordered: dict[str, TargetResult] = {}
            with ThreadPoolExecutor(max_workers=pool_size) as pool:
                future_map = {
                    pool.submit(probe_fn, ep, self.timeout): ep.label for ep in endpoints
                }
                for fut in as_completed(future_map):
                    label = future_map[fut]
                    try:
                        ordered[label] = fut.result()
                    except Exception as exc:  # pragma: no cover - defensive guard
                        ordered[label] = TargetResult(
                            target=label,
                            target_type=target_type,
                            score=0,
                            grade="F",
                            error=f"unexpected probe failure: {exc}",
                        )
                    done += 1
                    if self.on_progress:
                        self.on_progress(done, total, f"{target_type.value} {label}")
            for ep in endpoints:
                results.append(ordered[ep.label])

        return ScanReport(tool_version=__version__, results=results)

    @staticmethod
    def should_fail(report: ScanReport, fail_on: Severity | None) -> bool:
        if fail_on is None:
            return False
        return report.max_severity.rank >= fail_on.rank
