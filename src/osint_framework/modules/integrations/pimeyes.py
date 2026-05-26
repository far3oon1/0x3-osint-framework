"""PimEyes integration stub.

PimEyes does NOT expose a public REST API.  Their official integration is the
web app + browser extension.  This stub exists so the registry-driven UI
behaves correctly: with no key, the frontend renders the API-key prompt; with
a key (custom internal endpoint) the user can wire their own implementation
here later.
"""

from __future__ import annotations

import os
from typing import Any

from ...core.base import BaseOSINTModule


class PimeyesModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("pimeyes", config)
        self.api_key = (
            getattr(config, "pimeyes_api_key", None)
            or os.getenv("PIMEYES_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result(
                {},
                ["PIMEYES_API_KEY not set. PimEyes has no public REST API; "
                 "set this only if you have a private/enterprise endpoint."],
            )
        return self.format_result({
            "note": ("PimEyes provides no documented public API. Implement a "
                     "vendor-specific HTTP call here when you have access "
                     "details."),
            "target": target,
        })
