"""Network fetchers for a manual CVE sync (never used by the unit tests)."""

import gzip
import json
import urllib.request

from app import db
from app.config import Settings
from app.cve.sync import sync

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def fetch_bytes(url: str, timeout: int = 60) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "soc-center"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def fetch_json(url: str) -> dict:
    return json.loads(fetch_bytes(url))


def fetch_text(url: str) -> str:
    data = fetch_bytes(url)
    if url.endswith(".gz"):
        data = gzip.decompress(data)
    return data.decode("utf-8")


def main() -> None:
    settings = Settings.from_env()
    session_factory = db.session_factory(settings.database_url)
    with session_factory() as session:
        counts = sync(
            session,
            nvd_payload=fetch_json(NVD_URL),
            kev_payload=fetch_json(KEV_URL),
            epss_text=fetch_text(EPSS_URL),
        )
    print(counts)


if __name__ == "__main__":
    main()
