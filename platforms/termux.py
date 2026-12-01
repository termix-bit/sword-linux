"""Android / Termux platform: keeps the original project-relative layout and Termux:API integration."""
from __future__ import annotations

from pathlib import Path
from typing import Mapping, Sequence

from platforms.base import NetworkInfo, NetworkInfoUnavailable, PathLayout, Platform


class TermuxPlatform(Platform):
    name = "termux"
    display_name = "Termux (Android)"
    subtitle = "Termux Security Framework"

    def path_layout(self, env: Mapping[str, str], home: Path, project_dir: Path) -> PathLayout:
        return PathLayout(
            config_dir=project_dir / "core",
            data_dir=project_dir,
            cache_dir=home / ".cache" / "sword",
            state_dir=home / ".local" / "state" / "sword",
            settings_file=project_dir / "core" / "settings.json",
            reports_dir=project_dir / "reports",
            plugins_dir=project_dir / "custom_scripts",
            wireless_dir=project_dir / "wireless_data",
            legacy=True,
        )

    def url_open_commands(self) -> Sequence[Sequence[str]]:
        return (("termux-open-url",),)

    def install_hint(self, tool_key: str) -> str:
        from core import tools

        try:
            return tools.install_hint_for(tools.get_spec(tool_key), "pkg")
        except ValueError:
            return f"pkg install {tool_key}"

    def package_manager_label(self) -> str:
        return "pkg"

    def network_info(self) -> NetworkInfo:
        from platforms.termux_wifi import TermuxApiError, TermuxWifiBackend

        try:
            info = TermuxWifiBackend().connection_raw()
        except TermuxApiError as exc:
            raise NetworkInfoUnavailable(exc.message) from exc
        if not isinstance(info, dict) or "error" in info:
            raise NetworkInfoUnavailable(f"Error: {info.get('error')}" if isinstance(info, dict) else "Invalid response from Termux API.")
        ip = info.get("ip") or info.get("IP") or ""
        # B104 false positive: comparing the reported IP, never binding a socket.
        if not ip or ip in ("0.0.0.0", "Unknown"):  # nosec B104
            raise NetworkInfoUnavailable("Not connected to Wi-Fi.")
        return NetworkInfo(ipv4=str(ip), ssid=str(info.get("ssid") or info.get("SSID") or ""), source="termux-wifi-connectioninfo")

    def wifi_backend(self):
        from platforms.termux_wifi import TermuxWifiBackend

        return TermuxWifiBackend()
