"""Sends a client in this process straight to the fake AWS, with no proxy:
urllib3 dials the fake's address for each host it serves, and TLS still
checks the host name against the fake's CA."""

from urllib3.util import connection


def route_to(ready: dict) -> None:
    """ready: the fake's ready line."""
    ip, port = ready["address"].rsplit(":", 1)
    hosts = set(ready["hosts"])
    dial = connection.create_connection

    def create_connection(target, *args, **kwargs):
        if target[0] in hosts:
            target = (ip, int(port))
        return dial(target, *args, **kwargs)

    connection.create_connection = create_connection
