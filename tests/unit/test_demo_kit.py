"""Offline logic of the portable demo kit (scripts/demo_kit.py, F15.15): manifest, counts, consistency, secret
stripping and scanning, env file handling. Docker is only used by the compose rendering tests (no daemon needed).

Credential-shaped test values are assembled at run time, so the secret scanners of the gate never see one in the
source.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import demo_kit as kit
import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]

# --- the Hermes data stream ------------------------------------------------------------------------------------

FAKE_BEARER = "Bear" + "er " + "q" * 30


def copy_block(table: str, columns: list[str], rows: list[list[str]]) -> list[str]:
    header = f"COPY public.{table} ({', '.join(columns)}) FROM stdin;\n"
    return [header, *("\t".join(row) + "\n" for row in rows), "\\.\n", "\n"]


def sample_stream() -> list[str]:
    lines = ["--\n", "-- PostgreSQL database dump\n", "SET client_encoding = 'UTF8';\n"]
    lines += copy_block("alembic_version", ["version_num"], [["0005"]])
    lines += copy_block("slack_alembic_version", ["version_num"], [["s0001"]])
    lines += copy_block(
        "ticket",
        ["id", "finding_group_id", "itop_ticket_id", "itop_ref", "status"],
        [
            ["a", "g1", "1", "R-000001", "open"],
            ["b", "g2", "2", "R-000002", "open"],
            ["c", "g3", r"\N", r"\N", "pending_creation"],
        ],
    )
    lines += copy_block(
        "llm_review",
        ["id", "agent", "status"],
        [["1", "judge", "applied"], ["2", "judge", "no_judge_review"], ["3", "cve_analyst", "applied"]],
    )
    lines += copy_block("run", ["id", "kind", "status"], [["1", "scan", "succeeded"], ["2", "nightly", "running"]])
    lines += copy_block("finding", ["id"], [["1"], ["2"], ["3"]])
    lines += copy_block("raw_article", ["id", "clean_text"], [["1", f"a vendor example: {FAKE_BEARER}"]])
    lines += copy_block("audit_log", ["id", "after"], [["1", f'{{"note": "{FAKE_BEARER}"}}']])
    lines += copy_block("epss_score", ["cve_id", "score"], [])
    return lines


def test_parse_hermes_data_counts_links_and_heads() -> None:
    data = kit.parse_hermes_data(sample_stream())
    assert data.alembic == "0005"
    assert data.slack_alembic == "s0001"
    assert data.tickets == {"1": kit.Ticket("R-000001", "open"), "2": kit.Ticket("R-000002", "open")}
    assert data.counts["tickets"] == 3
    assert data.counts["tickets_linked"] == 2
    assert data.counts["llm_reviews"] == 3
    assert data.counts["judge_reviews_applied"] == 1
    assert data.counts["runs"] == 2
    assert data.counts["runs_unfinished"] == 1
    assert data.counts["findings"] == 3
    assert data.counts["app_users"] == 0  # a table absent from the dump counts 0
    assert data.rows["epss_score"] == 0
    assert data.rows["finding"] == 3


def test_parse_hermes_data_reports_secret_shapes_by_table_only() -> None:
    data = kit.parse_hermes_data(sample_stream())
    assert data.secret_hits == {"bearer_token": {"audit_log": 1}}
    # Public third-party text (news, CVE records) quoting a credential shape is recorded apart, not blocking.
    assert data.public_text_hits == {"bearer_token": {"raw_article": 1}}
    assert "q" * 30 not in json.dumps([data.secret_hits, data.public_text_hits])


def test_every_metric_counts_like_its_sql_filter() -> None:
    rows = {
        "ticket": [{"itop_ticket_id": "7"}, {"itop_ticket_id": r"\N"}],
        "llm_review": [
            {"agent": "judge", "status": "applied"},
            {"agent": "judge", "status": "partial_review"},
            {"agent": "news_analyst", "status": "applied"},
        ],
        "run": [{"status": "queued"}, {"status": "running"}, {"status": "failed"}],
        "notification_event": [{"status": "pending"}, {"status": "delivered"}],
        "itop_outbox": [{"status": "pending"}, {"status": "in_progress"}, {"status": "done"}, {"status": "failed"}],
    }
    expected = {
        "tickets_linked": 1,
        "judge_reviews_applied": 1,
        "runs_unfinished": 2,
        "notification_events_pending": 1,
        "itop_outbox_pending": 2,
    }
    filtered = {metric.name: metric for metric in kit.HERMES_METRICS if metric.where}
    assert set(filtered) == set(expected)
    for name, metric in filtered.items():
        assert metric.match is not None
        assert sum(1 for row in rows[metric.table] if metric.match(row)) == expected[name], name
        assert metric.sql() == f"SELECT count(*) FROM {metric.table} WHERE {metric.where}"
    plain = next(metric for metric in kit.HERMES_METRICS if metric.name == "findings")
    assert plain.sql() == "SELECT count(*) FROM finding"


def test_metric_names_are_unique() -> None:
    names = [metric.name for metric in kit.HERMES_METRICS]
    assert len(names) == len(set(names))


def test_copy_value_undoes_the_text_format_escapes() -> None:
    assert kit._copy_value(r"a\tb\\c\nd") == "a\tb\\c\nd"
    assert kit._copy_value(r"\N") == r"\N"


# --- secret scan --------------------------------------------------------------------------------------------------

POSITIVES = {
    "bearer_token": "Authorization: " + FAKE_BEARER,
    "slack_token": "xox" + "b-" + "1234567890-abcdefghij",
    "private_key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "service_account": '{"type": "service_' + 'account"}',
    "api_key_sk": "s" + "k-" + "A" * 40,
    "github_token": "gh" + "p_" + "B" * 36,
    "aws_key": "AK" + "IA" + "C" * 16,
    "password_hash": "$2" + "y$10$" + "D" * 53,
    "scram_verifier": "SCRAM-SHA-256" + "$4096:salt",
    "itop_config_secret": "'db_" + "pwd' => 'x',",
}


@pytest.mark.parametrize(("name", "text"), POSITIVES.items(), ids=POSITIVES)
def test_scan_text_finds_each_credential_shape(name: str, text: str) -> None:
    assert kit.scan_text([f"prefix {text} suffix"], "t") == {name: {"t": 1}}


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: ******",
        "Content-Type: application/json",
        "a hardcoded password in the CVE description",
        "the Bearer scheme of RFC 6750",
        "task-0123456789abcdefghijklmnopqrstuvwxyz",
        "'db_name' => 'itop',",
        kit.NO_CREDENTIAL,
    ],
)
def test_scan_text_ignores_ordinary_text(text: str) -> None:
    assert kit.scan_text([text]) == {}


def test_merge_hits_adds_counts() -> None:
    into: dict[str, dict[str, int]] = {"a": {"x": 1}}
    kit.merge_hits(into, {"a": {"x": 2, "y": 1}, "b": {"z": 1}})
    assert into == {"a": {"x": 3, "y": 1}, "b": {"z": 1}}


# --- iTop sanitizing ----------------------------------------------------------------------------------------------

ITOP_TABLES = [
    "ticket",
    "priv_action_webhook",
    "priv_event_webhook",
    "priv_user_local",
    "priv_user_token",
    "priv_internaluser",
    "priv_changeop",
    "priv_changeop_create",
    "priv_changeop_setatt",
    "priv_changeop_setatt_pwd",
    "priv_changeop_setatt_text",
    "priv_ownership_token",
]


def test_sanitize_covers_hashes_webhook_and_history() -> None:
    sql = kit.itop_sanitize_sql(ITOP_TABLES)
    text = "\n".join(sql)
    webhook = next(s for s in sql if s.startswith("UPDATE priv_action_webhook SET headers"))
    assert kit.PUBLIC_HEADERS in webhook  # an allow-list: every other header (Authorization, X-API-Key...) goes
    assert "UPDATE priv_event_webhook SET headers = ''" in sql
    assert f"UPDATE priv_user_local SET password_hash = '{kit.NO_CREDENTIAL}'" in sql
    assert f"UPDATE priv_user_token SET auth_token_hash = '{kit.NO_CREDENTIAL}'" in sql
    assert "UPDATE priv_internaluser SET reset_pwd_token_hash = ''" in sql
    assert "DELETE FROM priv_ownership_token" in sql
    for table in (
        "priv_changeop_create",
        "priv_changeop_setatt",
        "priv_changeop_setatt_pwd",
        "priv_changeop_setatt_text",
    ):
        assert f"DELETE t FROM {table} t JOIN demo_kit_drop d ON t.id = d.id" in sql
    assert sql[-2] == "DELETE c FROM priv_changeop c JOIN demo_kit_drop d ON c.id = d.id"  # the parent rows last
    assert "'ActionWebhook'" in text and "'UserLocal'" in text and "'UserRequest'" not in text
    assert "SELECT id FROM priv_changeop_setatt_pwd" in text
    # Tables the instance does not have get no statement.
    assert "priv_oauth_client" not in text and "priv_personal_token" not in text


def test_sanitize_without_itop_tables_does_nothing() -> None:
    assert kit.itop_sanitize_sql(["ticket", "contact"]) == []
    assert kit.itop_audit_sql(["ticket"]) == {}


def test_every_blanked_column_and_history_table_is_audited() -> None:
    tables = {table for table, _, _ in kit.ITOP_SECRET_COLUMNS} | set(kit.ITOP_HISTORY_SECRET_TABLES)
    tables |= {"priv_changeop", "priv_ownership_token", *kit.ITOP_WEBHOOK_TABLES}
    audit = kit.itop_audit_sql(tables)
    for table, column, replacement in kit.ITOP_SECRET_COLUMNS:
        check = audit[f"{table}.{column}"]
        assert check.startswith(f"SELECT count(*) FROM {table} WHERE {column} IS NOT NULL")
        assert (f"'{kit.NO_CREDENTIAL}'" in check) == bool(replacement)
    for table in kit.ITOP_HISTORY_SECRET_TABLES:
        assert audit[table] == f"SELECT count(*) FROM {table}"
    assert {"webhook_private_headers", "webhook_log_headers", "credential_history"} <= set(audit)
    assert kit.PUBLIC_HEADERS in audit["webhook_private_headers"]


def test_sql_text_escapes_quotes_and_backslashes() -> None:
    assert kit._sql_text("it's a \\ test") == "'it''s a \\\\ test'"


def test_config_audit_lists_key_names_never_values() -> None:
    secret_value = "s3cr3t-" + "value-for-the-test"
    php = (
        "<?php\n$MySettings = array(\n"
        f"  'db_host' => 'itop-db',\n  'db_pwd' => '{secret_value}',\n  'encryption_key' => '{secret_value}',\n"
        f"  'application.secret' => '{secret_value}',\n  'timezone' => 'America/Mexico_City',\n);\n"
    )
    audit = kit.config_key_audit(php)
    assert audit == {"keys": 5, "secret_keys": ["application.secret", "db_pwd", "encryption_key"]}
    assert secret_value not in json.dumps(audit)


# --- consistency and counts ---------------------------------------------------------------------------------------


T = kit.Ticket


def test_consistency_accepts_matching_tickets() -> None:
    hermes = {"1": T("R-000001", "open"), "2": T("R-000002", "resolved"), "3": T("R-000003", "closed")}
    itop = {"1": T("R-000001", "assigned"), "2": T("R-000002", "resolved"), "3": T("R-000003", "closed")}
    assert kit.check_consistency(hermes, itop) == kit.Consistency([], [], 0)


def test_consistency_refuses_a_snapshot_that_is_not_one_state() -> None:
    result = kit.check_consistency(
        {"1": T("R-000001", "open"), "2": T("R-000002", "open"), "9": T("R-000009", "open")},
        {"1": T("R-000001", "new"), "2": T("R-000099", "new"), "3": T("R-000003", "new")},
    )
    assert len(result.problems) == 3
    assert "['9']" in result.problems[0] and "lacks" in result.problems[0]
    assert "['2']" in result.problems[1] and "another ref" in result.problems[1]
    assert "['3']" in result.problems[2] and "not linked" in result.problems[2]


def test_consistency_accepts_the_closed_ticket_a_reopen_replaced() -> None:
    # TIC-05: a closed ticket that cannot be reopened gets a new linked ticket; the old one stays in iTop as history.
    result = kit.check_consistency(
        {"8": T("R-000008", "open")}, {"5": T("R-000005", "closed"), "8": T("R-000008", "new")}
    )
    assert result == kit.Consistency([], [], 1)


def test_consistency_reports_state_drift_without_refusing() -> None:
    # Someone resolved a ticket in iTop between the two dumps: the worker's ticket sync realigns Hermes later.
    result = kit.check_consistency({"1": T("R-000001", "open")}, {"1": T("R-000001", "resolved")})
    assert result.problems == []
    assert result.drift == ["1: Hermes open, iTop resolved"]


@pytest.mark.parametrize(
    ("itop", "hermes"),
    [("new", "open"), ("assigned", "open"), ("pending", "open"), ("resolved", "resolved"), ("closed", "closed")],
)
def test_hermes_ticket_status_follows_the_sync_mapping(itop: str, hermes: str) -> None:
    assert kit.hermes_ticket_status(itop) == hermes


def test_compare_counts() -> None:
    assert kit.compare_counts({"a": 1, "b": 2}, {"a": 1, "b": 2, "c": 9}) == []
    assert kit.compare_counts({"a": 1, "b": 2}, {"a": 1}) == ["b: expected 2, found None"]


# --- files and manifest -------------------------------------------------------------------------------------------


def test_files_are_listed_summed_and_verified(tmp_path: Path) -> None:
    (tmp_path / "hermes.dump").write_bytes(b"dump")
    (tmp_path / "itop.sql.gz").write_bytes(b"sql")
    entries = kit.file_entries(tmp_path, ["hermes.dump", "itop.sql.gz"])
    assert entries["hermes.dump"] == {"sha256": hashlib.sha256(b"dump").hexdigest(), "bytes": 4}
    assert kit.sums_text(entries).splitlines()[0].endswith("  hermes.dump")
    manifest = {"files": entries}
    assert kit.verify_files(tmp_path, manifest) == []
    (tmp_path / "itop.sql.gz").write_bytes(b"changed")
    (tmp_path / "hermes.dump").unlink()
    assert kit.verify_files(tmp_path, manifest) == [
        "hermes.dump: missing",
        "itop.sql.gz: sha256 does not match the manifest",
    ]


def test_verify_files_refuses_paths_outside_the_kit(tmp_path: Path) -> None:
    assert kit.verify_files(tmp_path, {"files": {"../outside": {"sha256": "x"}}}) == ["../outside: missing"]


def test_sums_text_matches_sha256sum(tmp_path: Path) -> None:
    if shutil.which("sha256sum") is None:
        pytest.skip("sha256sum not installed")
    (tmp_path / "a.bin").write_bytes(b"abc")
    (tmp_path / kit.SUMS).write_text(kit.sums_text(kit.file_entries(tmp_path, ["a.bin"])))
    result = subprocess.run(["sha256sum", "-c", kit.SUMS], cwd=tmp_path, capture_output=True, check=False)  # noqa: S607
    assert result.returncode == 0, result.stdout


def test_load_manifest_rejects_other_files(tmp_path: Path) -> None:
    (tmp_path / kit.MANIFEST).write_text(json.dumps({"kind": "something-else", "format": 1}))
    with pytest.raises(SystemExit):
        kit.load_manifest(tmp_path)
    (tmp_path / kit.MANIFEST).write_text(json.dumps({"kind": "hermes-demo-kit", "format": kit.KIT_FORMAT}))
    assert kit.load_manifest(tmp_path)["kind"] == "hermes-demo-kit"


# --- env file -----------------------------------------------------------------------------------------------------


def test_parse_env_follows_the_compose_secrets_syntax() -> None:
    text = (
        "# comment\nA=1\nexport B = two \nC=\"quoted # not a comment\" trailing\nD='single'\nE=value # comment\n"
        "A=last\nnot a line\n"
    )
    assert kit.parse_env(text) == {"A": "last", "B": "two", "C": "quoted # not a comment", "D": "single", "E": "value"}


def test_env_block_refuses_values_that_need_quoting() -> None:
    assert kit.env_block({"A": "x/y:z,1@2+3=4"}).splitlines() == [kit.BLOCK_START, "A=x/y:z,1@2+3=4", kit.BLOCK_END]
    for value in ("has space", "quote'", "hash#", "dollar$"):
        with pytest.raises(ValueError, match="A"):
            kit.env_block({"A": value})


def test_merge_env_block_replaces_the_previous_block_at_the_end() -> None:
    user = "FIREBASE_PROJECT_ID=real\nDEEPSEEK_API_KEY=k\n"
    first = kit.merge_env_block(user, kit.env_block({"X": "1"}))
    second = kit.merge_env_block(first, kit.env_block({"X": "2"}))
    assert second.count(kit.BLOCK_START) == 1
    assert second.startswith(user)
    assert second.rstrip().endswith(kit.BLOCK_END)
    assert kit.parse_env(second) == {"FIREBASE_PROJECT_ID": "real", "DEEPSEEK_API_KEY": "k", "X": "2"}
    assert kit.merge_env_block("", kit.env_block({"X": "1"})).startswith(kit.BLOCK_START)


def test_write_private_leaves_the_file_to_its_owner(tmp_path: Path) -> None:
    target = tmp_path / "sub" / "env"
    kit.write_private(target, "A=1\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text() == "A=1\n"


@pytest.mark.parametrize(
    ("mode", "gid", "is_file", "expected"),
    [
        (0o640, 10001, True, []),
        (0o440, 10001, True, []),
        (0o640, 1000, True, ["the group 10001 cannot read it"]),
        (0o600, 10001, True, ["the group 10001 cannot read it"]),
        (0o644, 10001, True, ["other users can read or change it"]),
        (0o660, 10001, True, ["other users can read or change it"]),
        (0o640, 10001, False, ["it is not a file"]),
    ],
)
def test_firebase_file_problems(mode: int, gid: int, is_file: bool, expected: list[str]) -> None:
    assert kit.firebase_file_problems(stat.S_IFREG | mode, gid, is_file=is_file) == expected


# --- import configuration -----------------------------------------------------------------------------------------


def config(**environ: str) -> kit.ImportConfig:
    return kit.ImportConfig.from_env(Path("/kit"), environ)


MANIFEST = {"settings": {"ITOP_ORG_ID": "2", "ITOP_CALLER_ID": "2", "ITOP_SERVICE_ID": "1", "SCAN_INTERVAL_HOURS": "0"}}


def test_import_config_defaults() -> None:
    cfg = config()
    assert (cfg.hermes_project, cfg.itop_project, cfg.link_network) == ("hermes", "hermes-itop", "hermes-itop-link")
    assert cfg.ports == {"API_PORT": 8000, "ITOP_PORT": 8080, "DB_PORT": 5432, "AUTH_EMULATOR_PORT": 9099}
    assert cfg.auth_mode == "real"
    assert cfg.compose_files() == ["compose.yaml", "compose.itop-link.yaml", "compose.firebase.yaml"]
    assert not cfg.reset
    assert config(RESET="1").reset is False and config(RESET="yes").reset is True
    with pytest.raises(SystemExit):
        config(AUTH_MODE="other")


def test_import_block_for_the_teammate() -> None:
    generated = kit.generated_secrets()
    fake = "rest-" + "token-of-the-test"
    block = kit.import_block(config(), MANIFEST, generated, slack=True, itop_token=fake)
    assert block["COMPOSE_FILE"] == "compose.yaml:compose.itop-link.yaml:compose.firebase.yaml"
    assert block["COMPOSE_PROFILES"] == "slack"
    assert block["ITOP_URL"] == "http://itop:8080"
    assert block["ITOP_CONSOLE_URL"] == "http://127.0.0.1:8080"
    assert block["ITOP_WEBHOOK_URL"] == "http://api:8000/api/itop/webhook"
    assert (block["ITOP_ORG_ID"], block["ITOP_CALLER_ID"], block["ITOP_SERVICE_ID"]) == ("2", "2", "1")
    assert block["LLM_PROVIDER"] == "deepseek"
    assert block["ITOP_TOKEN"] == fake
    assert "http://localhost:4200" in block["CORS_ALLOWED_ORIGINS"]
    assert not {"API_PORT", "ITOP_PORT", "ITOP_LINK_NETWORK", "COMPOSE_SECRETS_DIR", "FIREBASE_PROJECT_ID"} & set(block)
    assert all(block[name] == value for name, value in generated.items())
    kit.env_block(block)  # every value is safe to write unquoted


def test_import_block_for_a_rehearsal_next_to_the_live_stacks(tmp_path: Path) -> None:
    cfg = config(AUTH_MODE="emulator", API_PORT="28000", ITOP_PORT="28080", ITOP_LINK_NETWORK="rehearsal-link",
                 COMPOSE_SECRETS_DIR=str(tmp_path / "compose"))  # fmt: skip
    block = kit.import_block(cfg, MANIFEST, kit.generated_secrets(), slack=False, itop_token="")
    assert block["COMPOSE_FILE"] == "compose.yaml:compose.itop-link.yaml"
    assert "COMPOSE_PROFILES" not in block
    assert (block["API_PORT"], block["ITOP_PORT"]) == ("28000", "28080")
    assert block["ITOP_CONSOLE_URL"] == "http://127.0.0.1:28080"
    assert block["ITOP_LINK_NETWORK"] == "rehearsal-link"
    assert block["COMPOSE_SECRETS_DIR"] == str(tmp_path / "compose")
    assert "DB_PORT" not in block


def test_generated_secrets_are_long_distinct_and_unquoted() -> None:
    first, second = kit.generated_secrets(), kit.generated_secrets()
    assert set(first) == {"POSTGRES_PASSWORD", "MIGRATOR_DB_PASSWORD", "APP_DB_PASSWORD", "RETENTION_DB_PASSWORD",
                          "CURSOR_SIGNING_KEY", "SLACK_DB_PASSWORD", "ITOP_WEBHOOK_TOKEN"}  # fmt: skip
    assert all(len(value) >= 32 and kit.SAFE_VALUE.match(value) for value in first.values())
    assert len(set(first.values())) == len(first)
    assert not set(first.values()) & set(second.values())


def test_host_workers_finds_the_worker_process(tmp_path: Path) -> None:
    def proc(pid: str, argv: list[str]) -> None:
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")

    proc("10", ["/home/u/hermes/.venv/bin/python", "-m", "workers"])
    proc("11", ["/usr/bin/vim", "-m", "workers"])
    proc("12", ["python", "-m", "pytest"])
    (tmp_path / "self").mkdir()
    assert kit.host_workers(tmp_path) == [10]
    assert kit.host_workers(tmp_path / "missing") == []


def test_timer_table_sums_the_steps() -> None:
    timer = kit.Timer()
    with timer.step("one"):
        pass
    timer.steps.append(("two", 2.0))
    table = timer.table().splitlines()
    assert table[0].strip().startswith("one") and table[-1].strip().startswith("total")


# --- compose files: a rehearsal next to the live stacks never shares their images or network ----------------------

needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not installed")


def render(tmp_path: Path, files: list[str], **variables: str) -> dict[str, object]:
    docker = shutil.which("docker")
    assert docker is not None
    clean = {key: value for key, value in os.environ.items() if not key.startswith(("COMPOSE_", "ITOP_"))}
    command = [docker, "compose", "--env-file", os.devnull, "--project-name", "rehearsal", "--profile", "*"]
    for name in files:
        command += ["-f", str(ROOT / name)]
    result = subprocess.run(
        [*command, "config", "--format", "json"],
        env={**clean, "COMPOSE_SECRETS_DIR": str(tmp_path), **variables},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    rendered: dict[str, object] = json.loads(result.stdout)
    return rendered


@needs_docker
def test_itop_images_and_link_network_keep_their_defaults(tmp_path: Path) -> None:
    rendered = render(tmp_path, ["compose.itop.yaml", "compose.itop.link.yaml"])
    services = rendered["services"]
    assert isinstance(services, dict)
    assert services["itop"]["image"] == "hermes-itop:3.2.2"
    assert services["itop-cron"]["image"] == "hermes-itop:3.2.2"
    assert services["itop-db"]["image"] == "hermes-itop-db:10.11"
    assert rendered["networks"]["hermes-itop-link"]["name"] == "hermes-itop-link"  # type: ignore[index]


@needs_docker
def test_a_rehearsal_names_its_own_itop_images_and_link_network(tmp_path: Path) -> None:
    itop = render(
        tmp_path,
        ["compose.itop.yaml", "compose.itop.link.yaml"],
        ITOP_IMAGE="rehearsal-itop:3.2.2",
        ITOP_DB_IMAGE="rehearsal-itop-db:10.11",
        ITOP_LINK_NETWORK="rehearsal-link",
    )
    services = itop["services"]
    assert isinstance(services, dict)
    assert {services[name]["image"] for name in ("itop", "itop-cron")} == {"rehearsal-itop:3.2.2"}
    assert services["itop-db"]["image"] == "rehearsal-itop-db:10.11"
    assert itop["networks"]["hermes-itop-link"]["name"] == "rehearsal-link"  # type: ignore[index]
    hermes = render(tmp_path, ["compose.yaml", "compose.itop-link.yaml"], ITOP_LINK_NETWORK="rehearsal-link")
    assert hermes["networks"]["hermes-itop-link"]["name"] == "rehearsal-link"  # type: ignore[index]


def test_makefile_offers_the_demo_kit_targets() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("demo-export:", "demo-import:", "demo-llm-check:", "itop-import-db:", "itop-query:"):
        assert f"\n{target}" in makefile
    assert 'name="$${BACKUP_FILE:-backups/hermes-' in makefile
    assert 'name="$${ITOP_BACKUP_FILE:-backups/itop-' in makefile


def test_provision_sets_the_admin_password_from_the_secret_file() -> None:
    provision = (ROOT / "docker" / "itop" / "provision.php").read_text(encoding="utf-8")
    assert "case 'set-admin-password':" in provision
    assert "getenv('ITOP_ADMIN_PASSWORD_FILE')" in provision


# --- manifest shape: its names reach SQL, a file glob and the env file of the importing machine -------------------


def valid_manifest() -> dict[str, object]:
    return {
        "hermes": {"alembic": "0005", "slack_alembic": "s0001", "counts": {"findings": 2}, "rows": {"finding": 2}},
        "itop": {"counts": {"tickets": 1}},
        "settings": {"ITOP_ORG_ID": "2", "SCAN_INTERVAL_HOURS": "0"},
        "files": {"hermes.dump": {"sha256": "a" * 64}, "itop.sql.gz": {"sha256": "b" * 64}},
    }


def test_check_manifest_accepts_an_exported_manifest() -> None:
    assert kit.check_manifest(valid_manifest()) == []


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("hermes", "alembic"), "0005; DROP", "hermes.alembic"),
        (("hermes", "slack_alembic"), None, "hermes.slack_alembic"),
        (("hermes", "rows"), {"finding; DROP TABLE x": 1}, "table name"),
        (("hermes", "rows"), {"finding": "2"}, "integers"),
        (("hermes", "counts"), {"findings": True}, "hermes.counts"),
        (("itop", "counts"), {"tickets": 1.5}, "itop.counts"),
        (("settings",), {"ITOP_ORG_ID": "2\nPOSTGRES_PASSWORD=x"}, "env file"),
        (("files",), {"../hermes.dump": {}}, "plain file names"),
        (("files",), {}, "plain file names"),
        (("files",), {"hermes.dump": {"sha256": "a" * 64}, "other.txt": {"sha256": "c" * 64}}, "itop.sql.gz"),
        (("files",), {"hermes.dump": {"sha256": "short"}, "itop.sql.gz": {"sha256": "b" * 64}}, "hermes.dump"),
    ],
)
def test_check_manifest_refuses_tampered_values(path: tuple[str, ...], value: object, message: str) -> None:
    manifest = valid_manifest()
    target: dict[str, object] = manifest
    for key in path[:-1]:
        nested = target[key]
        assert isinstance(nested, dict)
        target = nested
    target[path[-1]] = value
    problems = kit.check_manifest(manifest)
    assert len(problems) == 1 and message in problems[0], problems


def make_dry_run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # fixed make arguments; -n prints the recipe of a target without running it
        ["make", "-n", "--no-print-directory", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


HOSTILE = "kit-$(shell echo expanded-by-make)-`echo backtick`-$$HOME-'quote'"
QUOTED = "'" + HOSTILE.replace("'", "'\\''") + "'"


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
@pytest.mark.parametrize(("target", "variable"), [("demo-import", "KIT"), ("itop-import-db", "SQL")])
def test_make_takes_the_kit_paths_literally(target: str, variable: str) -> None:
    # Only targets without a recursive $(MAKE) line: `make -n` still runs those (demo-export has them).
    result = make_dry_run(target, f"{variable}={HOSTILE}")
    assert QUOTED in result.stdout, (result.stdout, result.stderr)
    assert "expanded-by-make" not in result.stdout.replace(QUOTED, "")


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_shell_word_quotes_any_variable_literally() -> None:
    # The helper demo-export applies to DEMO_KIT, evaluated in a probe target.
    result = make_dry_run("--eval", "probe: ; @echo $(call shell_word,DEMO_KIT)", "probe", f"DEMO_KIT={HOSTILE}")
    assert result.stdout.strip() == f"echo {QUOTED}", (result.stdout, result.stderr)
