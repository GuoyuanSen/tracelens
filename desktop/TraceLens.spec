# Build from the repository root. Only the Local edition and its static assets are bundled.
from pathlib import Path
import os
import re
import sys

root = Path(SPECPATH).parent
sys.path.insert(0, str(root))
from tracelens import __version__

identity = None
if sys.platform == 'darwin' and 'TRACELENS_MAC_SIGN_IDENTITY' in os.environ:
    identity = os.environ['TRACELENS_MAC_SIGN_IDENTITY'].strip()
    if not re.fullmatch(r'Developer ID Application: [^\r\n]+ \([A-Z0-9]{10}\)', identity):
        raise ValueError('A complete Developer ID Application identity is required')
    # Do not silently produce an ad-hoc build when a distribution identity was requested.
    os.environ['PYINSTALLER_STRICT_BUNDLE_CODESIGN_ERROR'] = '1'

icon = str(root / 'build' / 'icon.png')
if sys.platform == 'win32':
    from PIL import Image
    with Image.open(icon) as image:
        image.save(root / 'build' / 'TraceLens.ico', sizes=[(s,s) for s in (16,24,32,48,64,128,256)])
a = Analysis([str(root / 'desktop' / 'launcher.py')], pathex=[str(root)],
             datas=[(str(root / 'tracelens' / 'static'), 'tracelens/static')], excludes=['tracelens.team'])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [('X utf8', None, 'OPTION')], exclude_binaries=True, name='TraceLens',
          codesign_identity=identity,
          console=False, upx=False, icon=icon)
executables = [exe]
if sys.platform == 'win32':
    # A windowed Windows bootloader has no standard streams. Ship a separate console entry.
    executables.append(EXE(pyz, a.scripts, [('X utf8', None, 'OPTION')], exclude_binaries=True,
                           name='TraceLens-MCP', console=True, upx=False, icon=icon))
bundle = COLLECT(*executables, a.binaries, a.datas, strip=False, upx=False, name='TraceLens')
if sys.platform == 'darwin':
    app = BUNDLE(bundle, name='TraceLens.app', icon=icon, version=__version__,
                 bundle_identifier='io.github.guoyuansen.tracelens',
                 info_plist={'CFBundleDisplayName': 'TraceLens', 'NSHighResolutionCapable': True})
