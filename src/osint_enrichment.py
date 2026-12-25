import ipaddress
import json
import os
import urllib.parse
import urllib.request


class OSINTEnricher:
    """Enriquece IPs atacantes: identifica redes privadas o consulta AbuseIPDB."""

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.cache: dict[str, dict] = {}

    def enrich_ip(self, ip: str) -> dict:
        if ip in self.cache:
            return self.cache[ip]

        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback:
                result = {
                    "scope": "Red Privada (LAN / Lab)",
                    "abuse_score": "N/A",
                    "country": "Local",
                    "isp": "Red Interna",
                }
                self.cache[ip] = result
                return result
        except ValueError:
            pass

        if not self.api_key:
            result = {
                "scope": "IP Pública",
                "abuse_score": "Sin API Key",
                "country": "N/A",
                "isp": "N/A",
            }
            self.cache[ip] = result
            return result

        try:
            params = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
            req = urllib.request.Request(
                f"https://api.abuseipdb.com/api/v2/check?{params}",
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8")).get("data", {})
                result = {
                    "scope": "IP Pública (AbuseIPDB)",
                    "abuse_score": f"{data.get('abuseConfidenceScore', 0)}%",
                    "country": data.get("countryCode") or "Desconocido",
                    "isp": data.get("isp") or "Desconocido",
                }
        except Exception:
            result = {
                "scope": "IP Pública",
                "abuse_score": "Error consulta",
                "country": "N/A",
                "isp": "N/A",
            }

        self.cache[ip] = result
        return result
