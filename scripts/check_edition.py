"""Run the packaged application in an isolated interpreter, never from a checkout."""
from pathlib import Path
import sys


def check(root, edition, version, data):
    root = Path(root).resolve()
    sys.path.insert(0, str(root))
    from tracelens import __version__
    from tracelens.server import Application, FILES, STATIC
    from tracelens.storage import Storage

    if __version__ != version or not STATIC.resolve().is_relative_to(root):
        raise RuntimeError('Wrong release or package root')
    for name, _ in FILES.values():
        if not (STATIC / name).is_file():
            raise FileNotFoundError(name)
    if edition == 'Team':
        from tracelens.team import Team
        if Team.__module__ != 'tracelens.team':
            raise RuntimeError('Team entry point is unavailable')
    app = Application(Storage(Path(data)))
    if app.get('/api/bootstrap')['identity']['actor'] != 'local':
        raise RuntimeError('Unexpected initial workspace')
    app.post('/api/mode', {'mode': 'demo'})
    for path in ('/api/workspace', '/api/inbox', '/api/hub'):
        if not isinstance(app.get(path), dict):
            raise RuntimeError('Could not load ' + path)


if __name__ == '__main__':
    check(*sys.argv[1:])
