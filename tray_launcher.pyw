"""Absolute-path launcher usable from Windows Startup Apps."""
import os
from pathlib import Path
from teledrive.tray import main

if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parent)
    main()
