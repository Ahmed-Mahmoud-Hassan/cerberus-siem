"""PyInstaller entry point for Cerberus.exe — runs the same main() as ``python -m src.main``."""
import sys

from src.main import main

if __name__ == "__main__":
    sys.exit(main())
