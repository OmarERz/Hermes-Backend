"""Each Compose project builds, and removes, only its own images (F15.13).

`docker compose down --rmi local` removes every image the project built, custom-named ones included (Compose 5.7).
A fixed `image:` on a built service would let a throwaway stack (scripts/prepush.sh, the front e2e, the e2e tests)
delete the tag the live `hermes` stack runs on, so every built service takes Compose's default `<project>-<service>`
name. `docker compose config` renders the files the way Compose does (no daemon, no network).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not installed")]

ROOT = Path(__file__).resolve().parents[2]
LIVE = "hermes"
THROWAWAY = "hermes-prepush-e2e-0123abcd-4242-a1b2c3"  # the shape of a gate's project name (scripts/prepush.sh)
# The stacks the Makefile, the gates and the host worker bring up (every profile on).
FILE_SETS = [("compose.yaml",), ("compose.yaml", "compose.ci.yaml"), ("compose.yaml", "compose.host.yaml")]


def compose_config(tmp_path: Path, project: str, files: tuple[str, ...], *args: str) -> str:
    docker = shutil.which("docker")
    assert docker is not None
    clean = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    command = [docker, "compose", "--env-file", os.devnull, "--project-name", project, "--profile", "*"]
    for name in files:
        command += ["-f", str(ROOT / name)]
    result = subprocess.run(  # noqa: S603 - fixed docker compose arguments, no shell, no external input
        [*command, "config", *args],
        env={**clean, "COMPOSE_SECRETS_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def images(tmp_path: Path, project: str) -> set[str]:
    return set(compose_config(tmp_path, project, ("compose.yaml",), "--images").split())


def test_two_projects_build_two_different_db_images(tmp_path: Path) -> None:
    live, throwaway = images(tmp_path, LIVE), images(tmp_path, THROWAWAY)
    assert f"{LIVE}-db" in live
    assert f"{THROWAWAY}-db" in throwaway
    # Nothing shared: a gate's `down --rmi local` cannot reach an image of the live stack.
    assert not live & throwaway


@pytest.mark.parametrize("files", FILE_SETS, ids="+".join)
def test_every_built_service_takes_the_project_image_name(tmp_path: Path, files: tuple[str, ...]) -> None:
    services = json.loads(compose_config(tmp_path, THROWAWAY, files, "--format", "json"))["services"]
    built = {name: service for name, service in services.items() if "build" in service}
    assert {"db", "api", "workers", "embeddings", "auth-emulator"} <= set(built)
    fixed = {
        name: service["image"]
        for name, service in built.items()
        if not service.get("image", f"{THROWAWAY}-").startswith(f"{THROWAWAY}-")
    }
    assert fixed == {}
