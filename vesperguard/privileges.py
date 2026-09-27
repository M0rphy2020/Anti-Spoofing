from __future__ import annotations

import ctypes
import os
import sys


def is_elevated() -> bool:
    """Paket dinleme için sürecin yükseltilmiş yetkiyle çalışıp çalışmadığını döndürür."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def platform_name() -> str:
    return sys.platform
