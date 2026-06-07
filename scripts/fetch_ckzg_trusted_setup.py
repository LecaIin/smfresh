from _bootstrap import add_project_root

add_project_root()

from pathlib import Path
from urllib.request import urlopen

URL = "https://raw.githubusercontent.com/ethereum/c-kzg-4844/main/src/trusted_setup.txt"
OUT = Path("data/trusted_setup/trusted_setup.txt")


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    print(f"[info] downloading trusted setup from {URL}")
    with urlopen(URL, timeout=60) as r:
        data = r.read()
    OUT.write_bytes(data)
    print(f"[ok] wrote {OUT} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
