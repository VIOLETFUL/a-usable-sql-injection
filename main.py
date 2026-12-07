#!/usr/bin/env python3
"""SQL 注入检测工具入口。

用法::

    venv/Scripts/python.exe main.py --help
"""

from sqlscan.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
