"""Local, metadata-only source-file check; no account or network access."""
import argparse

from .crypto import VaultError
from .source_files import check_source


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check an upload source without opening its contents.")
    parser.add_argument("source", help="Path to the source file, not the TeleDrive destination")
    args = parser.parse_args(argv)
    try:
        check_source(args.source)
    except VaultError as exc:
        print(str(exc))
        return 1
    except OSError:
        print("Could not inspect source metadata. Check that the file exists and is accessible.")
        return 1
    print("Source metadata looks local and regular. This does not guarantee that every byte is readable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
