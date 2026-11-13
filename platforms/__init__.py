"""Platform back-ends: everything that differs between Termux and desktop Linux.

Shared modules never talk to Android- or distribution-specific commands directly;
they ask the active ``Platform`` (see ``core.platform_manager.get_platform``).
"""
from platforms.base import (
    NetworkInfo,
    NetworkInfoUnavailable,
    NetworkInterface,
    OpenResult,
    PathLayout,
    Platform,
)

__all__ = ["NetworkInfo", "NetworkInfoUnavailable", "NetworkInterface", "OpenResult", "PathLayout", "Platform"]
