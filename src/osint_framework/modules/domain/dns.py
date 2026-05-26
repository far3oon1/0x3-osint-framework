"""DNS enumeration module with comprehensive record analysis."""

from __future__ import annotations

from typing import Any

import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone
from dns.exception import DNSException

from ...core.base import BaseOSINTModule


class DNSModule(BaseOSINTModule):
    """Full DNS enumeration including AXFR zone transfer checks."""

    RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV", "PTR", "CAA"]

    def __init__(self, config: Any) -> None:
        super().__init__("domain_dns", config)
        self.resolver = dns.resolver.Resolver()
        self.resolver.nameservers = config.modules.get('domain', {}).get('dns_servers', ['8.8.8.8', '1.1.1.1', '9.9.9.9'])

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid domain target"])

        results = {
            "domain": target,
            "records": {},
            "zone_transfer": {"vulnerable": False, "records": []},
            "dnssec": {"enabled": False, "details": None},
        }

        errors = []

        # Query each record type
        for rtype in self.RECORD_TYPES:
            try:
                answers = self.resolver.resolve(target, rtype)
                records = []
                for rdata in answers:
                    records.append(str(rdata))
                results["records"][rtype] = records
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                return self.format_result({}, [f"Domain {target} does not exist"])
            except Exception as e:
                errors.append(f"{rtype}: {str(e)}")

        # Check zone transfer (AXFR)
        try:
            ns_records = self.resolver.resolve(target, "NS")
            for ns in ns_records:
                try:
                    z = dns.zone.from_xfr(dns.query.xfr(str(ns), target, timeout=10))
                    results["zone_transfer"]["vulnerable"] = True
                    for name, node in z.nodes.items():
                        for rdataset in node.rdatasets:
                            results["zone_transfer"]["records"].append({
                                "name": str(name),
                                "type": dns.rdatatype.to_text(rdataset.rdtype),
                                "data": [str(r) for r in rdataset],
                            })
                except Exception:
                    pass
        except Exception as e:
            errors.append(f"AXFR check: {str(e)}")

        # Check DNSSEC
        try:
            answers = self.resolver.resolve(target, "DNSKEY")
            results["dnssec"]["enabled"] = True
            results["dnssec"]["details"] = [str(r) for r in answers]
        except dns.resolver.NoAnswer:
            pass
        except Exception as e:
            errors.append(f"DNSSEC: {str(e)}")

        return self.format_result(results, errors if errors else None)
