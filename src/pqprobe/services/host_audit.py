from __future__ import annotations

import platform
from pathlib import Path

from pqprobe.models.enums import TargetType
from pqprobe.models.report import TargetResult
from pqprobe.services.host_ssh import audit_host_ssh
from pqprobe.services.host_system import audit_host_system
from pqprobe.services.host_tls import audit_host_tls
from pqprobe.services.host_vpn import audit_host_vpn
from pqprobe.services.scoring import finalize_target_result


def audit_linux_host(
    root: Path = Path("/"),
    extra_cert_dirs: list[Path] | None = None,
) -> TargetResult:
    resolved_root = root.resolve()
    label = f"host:{platform.node() or 'local'}" if str(root) == "/" else f"host:{resolved_root}"
    result = TargetResult(target=label, target_type=TargetType.HOST)

    if not resolved_root.exists():
        result.error = f"Root path does not exist: {resolved_root}"
        result.score = 0
        result.grade = "F"
        return result

    ssh_assets, ssh_findings, ssh_meta, ssh_pqc = audit_host_ssh(resolved_root)
    tls_assets, tls_findings, tls_meta, tls_pqc = audit_host_tls(
        resolved_root,
        extra_cert_dirs=extra_cert_dirs,
    )
    vpn_assets, vpn_findings, vpn_meta, vpn_pqc = audit_host_vpn(resolved_root)
    sys_assets, sys_findings, sys_meta, sys_pqc = audit_host_system(resolved_root)

    result.assets.extend(ssh_assets)
    result.assets.extend(tls_assets)
    result.assets.extend(vpn_assets)
    result.assets.extend(sys_assets)

    result.findings.extend(ssh_findings)
    result.findings.extend(tls_findings)
    result.findings.extend(vpn_findings)
    result.findings.extend(sys_findings)

    result.metadata = {
        "root": str(resolved_root),
        **ssh_meta,
        **tls_meta,
        **vpn_meta,
        **sys_meta,
    }

    any_pqc = ssh_pqc or tls_pqc or vpn_pqc or sys_pqc
    return finalize_target_result(result, pqc_kex_present=any_pqc)
