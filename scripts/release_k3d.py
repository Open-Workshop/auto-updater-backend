#!/usr/bin/env python3
"""Build and install an auto-updater release into an explicitly named k3d cluster."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "charts" / "auto-updater"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", required=True, help="Existing k3d cluster name")
    parser.add_argument(
        "--tag", required=True, help="Unique image tag for this release"
    )
    parser.add_argument("--values", required=True, type=Path, help="Helm values file")
    parser.add_argument("--namespace", default="auto-updater")
    parser.add_argument("--image-repository", default="auto-updater-backend")
    args = parser.parse_args()
    if not args.values.is_file():
        parser.error(f"values file does not exist: {args.values}")
    for executable in ("docker", "k3d", "kubectl", "helm"):
        if not shutil.which(executable):
            parser.error(f"required executable not found: {executable}")

    image = f"{args.image_repository}:{args.tag}"
    with tempfile.TemporaryDirectory(prefix="auto-updater-k3d-") as temp_dir:
        kubeconfig = Path(temp_dir) / "kubeconfig.yaml"
        # A private kubeconfig avoids touching or deploying into the user's default context.
        kubeconfig.write_bytes(
            subprocess.check_output(["k3d", "kubeconfig", "get", args.cluster])
        )
        env = {**os.environ, "KUBECONFIG": str(kubeconfig)}

        def run(*command: str) -> None:
            subprocess.run(command, env=env, cwd=ROOT, check=True)

        run("kubectl", "get", "nodes")
        run("helm", "lint", str(CHART), "-f", str(args.values.resolve()))
        run("docker", "build", "-t", image, str(ROOT))
        run("k3d", "image", "import", image, "--cluster", args.cluster)
        run("kubectl", "apply", "-f", str(CHART / "crds"))
        run(
            "helm",
            "upgrade",
            "--install",
            "auto-updater",
            str(CHART),
            "--namespace",
            args.namespace,
            "--create-namespace",
            "-f",
            str(args.values.resolve()),
            "--set-string",
            f"image.repository={args.image_repository}",
            "--set-string",
            f"image.tag={args.tag}",
            "--set-string",
            "image.pullPolicy=IfNotPresent",
            "--wait",
            "--timeout",
            "5m",
        )
        run(
            sys.executable,
            str(ROOT / "scripts" / "migrate_mirrorinstances.py"),
            "--namespace",
            args.namespace,
        )
        run("kubectl", "-n", args.namespace, "get", "deploy,sts,pod")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
