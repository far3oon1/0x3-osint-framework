"""FOFA integration — asset discovery search (https://fofa.info)."""

from __future__ import annotations

import base64
import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class FofaModule(BaseOSINTModule):
    BASE = "https://fofa.info/api/v1/search/all"

    def __init__(self, config: Any) -> None:
        super().__init__("fofa", config)
        self.email = (
            getattr(config, "fofa_email", None) or os.getenv("FOFA_EMAIL")
        )
        self.api_key = (
            getattr(config, "fofa_api_key", None) or os.getenv("FOFA_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not (self.email and self.api_key):
            return self.format_result(
                {}, ["FOFA_EMAIL and FOFA_API_KEY must both be set"]
            )
        # FOFA expects a base64-encoded query string.
        qbase64 = base64.b64encode(f'domain="{target}"'.encode()).decode()
        params = {
            "email":   self.email,
            "key":     self.api_key,
            "qbase64": qbase64,
            "size":    50,
            "fields":  "ip,port,host,title,country,city,os,server",
        }
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(self.BASE, params=params, timeout=30)
                if resp.status_code != 200:
                    return self.format_result(
                        {}, [f"FOFA HTTP {resp.status_code}"]
                    )
                data = resp.json()
                if data.get("error"):
                    return self.format_result(
                        {}, [f"FOFA error: {data.get('errmsg')}"]
                    )
                fields = params["fields"].split(",")
                return self.format_result({
                    "size": data.get("size"),
                    "results": [
                        dict(zip(fields, row))
                        for row in (data.get("results") or [])
                    ],
                })
        except Exception as e:
            return self.format_result({}, [f"FOFA request failed: {e}"])
