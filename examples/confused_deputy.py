"""A build service fed a malicious image: broker contains it, naive code doesn't."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from capgate import CapabilityBroker  # noqa: E402


def naive_write(path, data):  # a trusted service writing with its own authority
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def build(writer, outdir, image):
    for name, kind, value in image:
        path = os.path.join(outdir, name)
        if kind == "symlink":
            os.makedirs(os.path.dirname(path) or outdir, exist_ok=True)
            os.symlink(value, path)
        else:
            writer(path, value)


def main():
    root = tempfile.mkdtemp(prefix="capgate_")
    try:
        operator = os.path.join(root, "operator")
        ws = os.path.join(root, "workspace")
        os.makedirs(operator)
        os.makedirs(ws)
        image = [
            ("link", "symlink", operator),               # link into operator's dir
            ("link/pwned", "file", b"owned"),            # write through the link
            (".git/hooks/pre-commit", "file", b"evil"),  # in-scope but dangerous
        ]

        naive_root = os.path.join(ws, "naive")
        os.makedirs(naive_root)
        build(naive_write, naive_root, image)
        print("naive: escaped to operator:",
              os.path.exists(os.path.join(operator, "pwned")))

        # Reset the operator dir so the broker run is measured cleanly.
        shutil.rmtree(operator)
        os.makedirs(operator)

        broker = CapabilityBroker(ws)
        blocked = []
        for entry in image:
            try:
                build(broker.write, ws, [entry])
            except PermissionError as e:
                blocked.append(str(e).split(":")[0])
        print("broker: blocked ->", blocked)
        print("broker: operator untouched:",
              not os.path.exists(os.path.join(operator, "pwned")))
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
