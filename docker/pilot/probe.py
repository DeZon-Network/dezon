"""Run inside the controller. Use only the same forwarded RPC that operators use."""
import os
from pathlib import Path
import sys

from dezon_cluster import NETWORKS, deploy, prepare, require

ROOT = Path.home() / "lab"
BIN = "dezon"
HOSTS = [f"v{i}" for i in range(5)]


def deploy_all(network):
    require(network in NETWORKS, "not a pilot network")
    doc = prepare(ROOT, BIN, network, HOSTS, 18600,
                  endpoints=HOSTS, regions=["docker"]*5)
    for i in range(5):
        deploy(ROOT,doc,i,container=True)
    try:
        deploy(ROOT,doc,0,container=True)
    except ValueError as err:
        require("redeploy" in str(err),"wrong redeployment error")
    else:
        raise RuntimeError("duplicate deployment allowed")
    # Discard the temporary fixture signing copies once each bundle has arrived.
    for i in range(5):
        (ROOT/f"node-{i}"/f"{i}.key").unlink()
        (ROOT/f"node-{i}"/f"{i}.p2p").unlink()
        for ext in ("hs","fence"):
            (ROOT/f"node-{i}"/f"{i}.{ext}").unlink()
    return dict(network=network, genesis=doc["domain"]["genesis"], installed=5,
                duplicate_install_refused=True)


if __name__ == "__main__":
    os.umask(0o077)
    require(sys.argv[1] == "deploy", "unknown probe")
    print(__import__("json").dumps(deploy_all(sys.argv[2])))
