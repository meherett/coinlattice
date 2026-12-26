"""Download the NIST ACVP test vectors used by tests/test_acvp.py.

The files are large (about 14 MB in total), so they are fetched on demand
into tests/vectors/acvp/ rather than stored in the repository.

    python tests/fetch_acvp.py
"""

import os
import urllib.request

ACVP_VERSION = "v1.1.0.40"
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files" % ACVP_VERSION
NAMES = [
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
]
DEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "acvp")


def main() -> None:
    os.makedirs(DEST, exist_ok=True)
    for name in NAMES:
        path = os.path.join(DEST, name + ".json")
        if os.path.exists(path):
            print("have   ", name)
            continue
        print("fetch  ", name)
        urllib.request.urlretrieve("%s/%s/internalProjection.json" % (BASE, name), path)


if __name__ == "__main__":
    main()
