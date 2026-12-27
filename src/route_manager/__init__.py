"""FLURUX desktop client for Windows."""

import os

from route_manager.operation_detail import BUILD, BUILD_ID

VERSION = "1.1.0"
FOLDER = "FLURUX"


def profile_name(marker: str, override: str = "") -> str:
    """Use the stable profile only for a matching packaged release."""
    if (
        BUILD.fullmatch(marker)
        and marker.startswith(f"stable-{VERSION}-")
        and (not override or marker == override)
    ):
        return FOLDER
    return f"FLURUX Dev {VERSION}"


PROFILE = profile_name(BUILD_ID, os.environ.get("FLURUX_BUILD_ID", ""))
ADMIN_PROFILE = "AdminData" if PROFILE == FOLDER else f"AdminData-Dev-{VERSION}"
PRODUCT = "{670D8AC3-5471-5723-97EF-D5CF18A9614E}"
