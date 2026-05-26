"""DeepL translation API."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class DeeplModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("deepl", config)
        self.api_key = (
            getattr(config, "deepl_api_key", None) or os.getenv("DEEPL_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["DEEPL_API_KEY not set"])
        target_lang = kwargs.get("target_lang", "EN")
        # Free-tier keys end with ":fx" and use the free endpoint.
        base = ("https://api-free.deepl.com/v2/translate"
                if self.api_key.endswith(":fx")
                else "https://api.deepl.com/v2/translate")
        try:
            async with httpx.AsyncClient(timeout=20) as c:
                r = await c.post(
                    base,
                    data={"text": target, "target_lang": target_lang},
                    headers={"Authorization": f"DeepL-Auth-Key {self.api_key}"},
                )
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"DeepL HTTP {r.status_code}"]
                    )
                return self.format_result(r.json())
        except Exception as e:
            return self.format_result({}, [f"DeepL request failed: {e}"])
