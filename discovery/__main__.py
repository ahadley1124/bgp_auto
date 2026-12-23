import sys

sys.dont_write_bytecode = True      # leave nothing behind but the report
from discovery.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
