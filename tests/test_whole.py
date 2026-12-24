"""A site's file while it is being written: git takes it away first."""
import subprocess
import threading

from fastapi.testclient import TestClient

from lcc.load import load_site, put_whole
from lcc.server import Config, create_app
from test_features import root  # noqa: F401


def test_nobody_meets_half_a_site(root):  # noqa: F811
    d = root / "s"
    git = lambda *a: subprocess.run(["git", "-C", str(root), "-c", "user.name=x", "-c", "user.email=x@x", *a], check=True, capture_output=True)   # noqa: E731
    text = (d / "site.yml").read_text()
    put_whole(d / "site.yml", (text + "\n# another one\n").encode())
    git("add", "s")
    git("commit", "-qm", "two")
    client, stop, wrong = TestClient(create_app(Config(sites=root, monitor_interval=0, token="t")), raise_server_exceptions=False), threading.Event(), []
    client.headers["authorization"] = "Bearer t"

    def reader(ask) -> None:
        while not stop.is_set():
            try:
                if (got := ask()):
                    wrong.append(got)
            except Exception as e:  # noqa: BLE001
                wrong.append(repr(e)[:200])
    ways = [lambda: None if (r := client.get("/api/sites/s")).status_code == 200 else r.text,
            lambda: None if load_site(d).name else "no name", lambda: None if "s" in client.app.state.controller.site_names() else "not listed"]
    threads = [threading.Thread(target=reader, args=(w,)) for w in ways]
    for t in threads:
        t.start()
    for i in range(60):
        git("reset", "-q", "--hard", "HEAD~1" if i % 2 == 0 else "HEAD@{1}")
    stop.set()
    for t in threads:
        t.join()
    assert not wrong, (len(wrong), wrong[:3])
