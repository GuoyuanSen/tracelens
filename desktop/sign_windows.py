"""Opt-in Authenticode signing of the fixed TraceLens desktop outputs."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit


def commands(root, version, phase, tool, thumbprint, timestamp):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Invalid version')
    if not re.fullmatch(r'[0-9A-Fa-f]{40}', thumbprint):
        raise ValueError('Provide the 40-character certificate thumbprint')
    endpoint = urlsplit(timestamp)
    if (endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username is not None or
            endpoint.password is not None or endpoint.fragment or endpoint.query or
            any(c.isspace() or c == '\\' for c in timestamp)):
        raise ValueError('Choose an authorized HTTPS timestamp endpoint without credentials')
    if not tool.is_absolute() or tool.name.lower() != 'signtool.exe' or not tool.is_file() or tool.is_symlink():
        raise ValueError('Specify the full path to the trusted Windows SDK SignTool')
    if phase == 'app':
        files = [root/'dist'/'TraceLens'/name for name in ('TraceLens.exe', 'TraceLens-MCP.exe')]
    elif phase == 'installer':
        files = [root/'installers'/('TraceLens-Windows-x64-v' + version + '-Setup.exe')]
    else:
        raise ValueError('Unknown phase')
    plan = []
    for f in files:
        if (not f.is_file() or f.is_symlink() or f.resolve() != f or
                not f.resolve().is_relative_to(root.resolve())):
            raise ValueError('Expected unredirected output ' + f.name)
        # /sha1 selects an existing certificate. File and timestamp use SHA-256.
        plan.append([str(tool),'sign','/sha1',thumbprint,'/fd','SHA256',
                     '/tr',timestamp,'/td','SHA256',str(f)])
        plan.append([str(tool),'verify','/pa','/all',str(f)])
    return plan


def main():
    root = Path(__file__).resolve().parents[1]
    version = re.search(r"__version__ = '([^']+)'", (root/'tracelens/__init__.py').read_text()).group(1)
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('phase', choices=['app','installer'])
    arg.add_argument('--tool', required=True, type=Path)
    arg.add_argument('--thumbprint', required=True)
    arg.add_argument('--timestamp', required=True)
    arg.add_argument('--apply', action='store_true', help='Sign in place and contact the timestamp authority')
    opts = arg.parse_args()
    if sys.platform != 'win32':
        arg.error('Windows build host required')
    plan = commands(root, version, opts.phase, opts.tool, opts.thumbprint, opts.timestamp)
    for cmd in plan:
        print(('Applying' if opts.apply else 'Preview'), cmd[1], Path(cmd[-1]).name)
        if opts.apply:
            subprocess.run(cmd, shell=False, check=True, timeout=120)


if __name__ == '__main__':
    main()
