"""Download the NIST ACVP test vectors used by tests/test_acvp.py.

The files are large (about 85 MB in total), so they are fetched on demand
into tests/vectors/acvp/ rather than stored in the repository.

    python tests/fetch_acvp.py
"""

import os
import time
import urllib.error
import urllib.request

ACVP_VERSION = "v1.1.0.40"
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files" % ACVP_VERSION
NAMES = [
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigVer-FIPS205",
]
DEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "acvp")
ATTEMPTS = 5


def download(url: str, path: str) -> None:
    """Download url to path, retrying when the server is busy.

    raw.githubusercontent.com answers 429 or 5xx when many downloads start
    at once (e.g. parallel test jobs), so wait and try again. The file is
    written under a temporary name first, so a failed download never leaves
    a partial file behind.
    """
    partial = path + ".part"
    for attempt in range(1, ATTEMPTS + 1):
        try:
            urllib.request.urlretrieve(url, partial)
            os.replace(partial, path)
            return
        except (urllib.error.HTTPError, urllib.error.URLError) as error:
            retryable = not isinstance(error, urllib.error.HTTPError) or error.code == 429 or error.code >= 500
            if not retryable or attempt == ATTEMPTS:
                raise
            wait = 5 * 2 ** (attempt - 1)
            print("retry   after %ds (%s)" % (wait, error))
            time.sleep(wait)
        finally:
            if os.path.exists(partial):
                os.remove(partial)


def main() -> None:
    os.makedirs(DEST, exist_ok=True)
    for name in NAMES:
        path = os.path.join(DEST, name + ".json")
        if os.path.exists(path):
            print("have   ", name)
            continue
        print("fetch  ", name)
        download("%s/%s/internalProjection.json" % (BASE, name), path)


if __name__ == "__main__":
    main()
