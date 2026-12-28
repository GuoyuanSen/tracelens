"""Internal liveness probe; the gateway separately checks readiness and drain state."""
import os
import socket
import psycopg
from .postgres import credentials
from .cluster import OFFLINE, NOW


def main():
    if os.getenv('TEAM_CLUSTER_ROLE')=='web':
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            sock.connect('/run/tracelens/http.sock')
    with psycopg.connect(**credentials()) as conn:
        if not conn.execute(f'SELECT 1 FROM tl.cluster_nodes WHERE name=%s AND heartbeat>{NOW}-%s',
                            (os.environ['TEAM_NODE'],OFFLINE)).fetchone():
            raise SystemExit(1)


if __name__=='__main__':
    main()
