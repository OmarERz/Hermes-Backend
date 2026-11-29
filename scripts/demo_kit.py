"""Portable demo kit (F15.15, D-116): a copy of the live Hermes + iTop demo for another machine, with no secret in it.

  export      on the machine with the live stacks (make demo-export): the Hermes dump (pg_dump) and the iTop database,
              sanitized in a throwaway MariaDB with no network, plus a manifest (code versions, Alembic heads, iTop
              version, key counts, sha256 of every file) and the teammate's guide. iTop's conf/ and data/ folders never
              enter the kit: they hold its database password, encryption key, application secret, REST token, cron
              password and sessions. The iTop dump loses every password and token hash, the webhook's bearer token and
              the history of those objects; a secret scan of both dumps must come out empty.
  import      on the other machine (make demo-import KIT=<dir>): fresh stacks with secrets generated there, the kit
              restored, iTop and Hermes linked again (new REST token, webhook token, cron and admin passwords) and every
              count checked against the manifest.
  llm-check   one strict tool call per DeepSeek model (judge and analysts), a few hundred tokens, from the workers
              container (make demo-llm-check).

Standard library only, so it runs with `uv run --locked python` on a fresh clone. Secrets are generated here and
written only to the env file and the compose secret files; nothing prints them.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

ROOT = Path(__file__).resolve().parents[1]
KIT_FORMAT = 1
HERMES_DUMP = "hermes.dump"
ITOP_DUMP = "itop.sql.gz"
MANIFEST = "manifest.json"
SUMS = "SHA256SUMS"
GUIDE = "GUIA-COMPANERO.md"
DEFAULT_GUIDE = ROOT / "docs" / "entrega" / GUIDE
DEFAULT_LINK_NETWORK = "hermes-itop-link"
API_GROUP_ID = 10001  # the API container's group, which must read the Firebase service account (README §10)
CORS_ORIGINS = "http://localhost:4200,http://127.0.0.1:4200,http://localhost:4201"

# --- what the kit counts -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Metric:
    """A count of the manifest: rows of `table`, optionally filtered. `where` (SQL, for the restored database) and
    `match` (for the rows of the dump) must say the same thing."""

    name: str
    table: str
    where: str = ""
    match: Callable[[Mapping[str, str]], bool] | None = None

    def sql(self) -> str:
        return f"SELECT count(*) FROM {self.table}" + (f" WHERE {self.where}" if self.where else "")


def _null(value: str) -> bool:
    return value == r"\N"


HERMES_METRICS: tuple[Metric, ...] = (
    Metric("assets", "asset"),
    Metric("findings", "finding"),
    Metric("finding_groups", "finding_group"),
    Metric("assessments", "assessment"),
    Metric("tickets", "ticket"),
    Metric("tickets_linked", "ticket", "itop_ticket_id IS NOT NULL", lambda r: not _null(r["itop_ticket_id"])),
    Metric("ticket_updates", "ticket_update"),
    Metric("llm_reviews", "llm_review"),
    Metric(
        "judge_reviews_applied",
        "llm_review",
        "agent = 'judge' AND status = 'applied'",
        lambda r: r["agent"] == "judge" and r["status"] == "applied",
    ),
    Metric("cve_analyses", "cve_analysis"),
    Metric("cves", "cve"),
    Metric("daily_metrics", "daily_metric"),
    Metric("app_users", "app_user"),
    Metric("audit_log", "audit_log"),
    Metric("setting_values", "setting_value"),
    Metric("feedback", "feedback"),
    Metric("runs", "run"),
    Metric("runs_unfinished", "run", "status IN ('queued', 'running')", lambda r: r["status"] in {"queued", "running"}),
    Metric("notification_events", "notification_event"),
    Metric(
        "notification_events_pending",
        "notification_event",
        "status = 'pending'",
        lambda r: r["status"] == "pending",
    ),
    Metric("itop_outbox", "itop_outbox"),
    Metric(
        "itop_outbox_pending",
        "itop_outbox",
        "status IN ('pending', 'in_progress')",
        lambda r: r["status"] in {"pending", "in_progress"},
    ),
    Metric("teams", "team"),
    Metric("persons", "person"),
)

# iTop counts: the same SQL on the sanitized copy (export) and on the restored database (import).
ITOP_METRICS: dict[str, str] = {
    "user_requests": "SELECT count(*) FROM ticket WHERE finalclass = 'UserRequest'",
    "tickets": "SELECT count(*) FROM ticket",
    "functional_cis": "SELECT count(*) FROM functionalci",
    "ci_ticket_links": "SELECT count(*) FROM lnkfunctionalcitoticket",
    "persons": "SELECT count(*) FROM contact WHERE finalclass = 'Person'",
    "teams": "SELECT count(*) FROM contact WHERE finalclass = 'Team'",
    "organizations": "SELECT count(*) FROM organization",
    "users": "SELECT count(*) FROM priv_user",
}
ITOP_TICKETS_SQL = (
    "SELECT t.id, t.ref, r.status FROM ticket t JOIN ticket_request r ON r.id = t.id "
    "WHERE t.finalclass = 'UserRequest' ORDER BY t.id"
)
HERMES_TICKETS_SQL = "SELECT itop_ticket_id, itop_ref, status FROM ticket WHERE itop_ticket_id IS NOT NULL ORDER BY 1"


@dataclass(frozen=True)
class Ticket:
    ref: str
    status: str  # Hermes: open, resolved or closed; iTop: its own status (new, assigned, resolved, closed...)


# --- secrets -----------------------------------------------------------------------------------------------------

# High-confidence shapes of a credential. A hit in a dump stops the export; only pattern names and table names are
# ever printed, never the matching text.
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "bearer_token": re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    "slack_token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}|\bxapp-\d-[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "service_account": re.compile(r"\"private_key_id\"|\"type\"\s*:\s*\"service_account\""),
    "api_key_sk": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "password_hash": re.compile(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$"),
    "scram_verifier": re.compile(r"SCRAM-SHA-256\$\d+:"),
    "itop_config_secret": re.compile(r"'(?:db_pwd|encryption_key|application\.secret)'\s*=>"),
}

# iTop configuration keys whose values are secrets (the kit leaves the whole configuration out; the audit lists them).
ITOP_SECRET_CONFIG_KEYS = frozenset({"db_pwd", "encryption_key", "application.secret", "default_pwd", "session_name"})

# What replaces a password or token hash in the iTop copy: not a hash, so no password matches it.
NO_CREDENTIAL = "!demo-kit: no credential"

# iTop classes whose history can hold a credential (old hashes, webhook headers, connection secrets).
ITOP_CREDENTIAL_CLASSES = (
    "ActionWebhook",
    "ActionGoogleChatNotification",
    "ActionMicrosoftTeamsNotification",
    "ActionRocketChatNotification",
    "ActionSlackNotification",
    "RemoteApplicationConnection",
    "RemoteiTopConnection",
    "RemoteiTopConnectionToken",
    "RemoteOAuthConnection",
    "OAuth2Client",
    "OAuthClient",
    "OAuthClientAzure",
    "OAuthClientGoogle",
    "PersonalToken",
    "User",
    "UserExternal",
    "UserLDAP",
    "UserLocal",
    "UserToken",
)

# Columns blanked when their table exists: (table, column, replacement). The hash columns get NO_CREDENTIAL.
ITOP_SECRET_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("priv_user_local", "password_hash", NO_CREDENTIAL),
    ("priv_user_local", "password_salt", ""),
    ("priv_user_token", "auth_token_hash", NO_CREDENTIAL),
    ("priv_user_token", "auth_token_salt", ""),
    ("priv_personal_token", "auth_token_hash", NO_CREDENTIAL),
    ("priv_personal_token", "auth_token_salt", ""),
    ("priv_internaluser", "reset_pwd_token_hash", ""),
    ("priv_internaluser", "reset_pwd_token_salt", ""),
    ("priv_oauth_client", "client_secret", ""),
    ("priv_oauth_client", "token", ""),
    ("priv_oauth_client", "refresh_token", ""),
    ("priv_oauth2_client", "client_secret", ""),
    ("priv_oauth2_client", "access_token", ""),
    ("priv_oauth2_client", "refresh_token", ""),
    ("priv_oauth2_client_headless_itop", "password", ""),
    ("remoteitopconnection", "auth_pwd", ""),
    ("remoteitopconnectiontoken", "token", ""),
)
ITOP_HISTORY_SECRET_TABLES = (
    "priv_changeop_setatt_pwd",
    "priv_changeop_setatt_enc_pwd",
    "priv_changeop_setatt_encrypted",
)
ITOP_WEBHOOK_TABLES = ("priv_action_webhook", "priv_event_webhook")
# Headers a webhook definition keeps (a regex alternation, case-insensitive): none of them carries a credential.
PUBLIC_HEADERS = "(?:content-type|accept|user-agent)"


def _sql_text(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def itop_sanitize_sql(tables: Iterable[str]) -> list[str]:
    """The statements that remove every credential from a copy of the iTop database, for the tables it has."""
    present = set(tables)
    statements: list[str] = []
    # Webhook headers: only the known public ones stay (any other header may carry a key, such as Authorization
    # or X-API-Key); the importing machine re-applies the Hermes webhook's own token (provision.php).
    if "priv_action_webhook" in present:
        statements.append(
            "UPDATE priv_action_webhook SET headers = TRIM(BOTH '\\n' FROM "
            f"REGEXP_REPLACE(headers, '(?im)^(?!{PUBLIC_HEADERS}:)[^\\n]*(\\n|$)', ''))"
        )
    if "priv_event_webhook" in present:  # the log of sent webhooks: its payload and answer stay, its headers go
        statements.append("UPDATE priv_event_webhook SET headers = ''")
    for table, column, replacement in ITOP_SECRET_COLUMNS:
        if table in present:
            statements.append(f"UPDATE {table} SET {column} = {_sql_text(replacement)}")
    if "priv_ownership_token" in present:
        statements.append("DELETE FROM priv_ownership_token")
    if "priv_changeop" in present:
        classes = ", ".join(_sql_text(name) for name in ITOP_CREDENTIAL_CLASSES)
        sources = [f"SELECT id FROM priv_changeop WHERE objclass IN ({classes})"]
        sources += [f"SELECT id FROM {table}" for table in ITOP_HISTORY_SECRET_TABLES if table in present]
        statements.append("CREATE TEMPORARY TABLE demo_kit_drop (id INT PRIMARY KEY)")
        statements.append("INSERT IGNORE INTO demo_kit_drop " + " UNION ".join(sources))
        for table in sorted(present):
            if table.startswith("priv_changeop_"):
                statements.append(f"DELETE t FROM {table} t JOIN demo_kit_drop d ON t.id = d.id")
        statements.append("DELETE c FROM priv_changeop c JOIN demo_kit_drop d ON c.id = d.id")
        statements.append("DROP TEMPORARY TABLE demo_kit_drop")
    return statements


def itop_audit_sql(tables: Iterable[str]) -> dict[str, str]:
    """Counts of credentials left in a copy of the iTop database: all must be 0 after `itop_sanitize_sql`."""
    present = set(tables)
    marker = _sql_text(NO_CREDENTIAL)
    audit: dict[str, str] = {}
    if "priv_action_webhook" in present:  # a webhook with a non-empty line that is not a public header
        audit["webhook_private_headers"] = (
            f"SELECT count(*) FROM priv_action_webhook WHERE headers REGEXP '(?im)^(?!{PUBLIC_HEADERS}:)[^\\n]'"
        )
    if "priv_event_webhook" in present:
        audit["webhook_log_headers"] = "SELECT count(*) FROM priv_event_webhook WHERE headers <> ''"
    for table, column, replacement in ITOP_SECRET_COLUMNS:
        if table in present:
            expected = marker if replacement else "''"
            audit[f"{table}.{column}"] = (
                f"SELECT count(*) FROM {table} WHERE {column} IS NOT NULL AND {column} <> {expected}"
            )
    if "priv_ownership_token" in present:
        audit["priv_ownership_token"] = "SELECT count(*) FROM priv_ownership_token"  # noqa: S105 - a table name
    for table in ITOP_HISTORY_SECRET_TABLES:
        if table in present:
            audit[table] = f"SELECT count(*) FROM {table}"
    if "priv_changeop" in present:
        classes = ", ".join(_sql_text(name) for name in ITOP_CREDENTIAL_CLASSES)
        audit["credential_history"] = f"SELECT count(*) FROM priv_changeop WHERE objclass IN ({classes})"
    return audit


def config_key_audit(php: str) -> dict[str, Any]:
    """Key names of iTop's config-itop.php and which of them hold a secret. Values are never returned."""
    keys = sorted(set(re.findall(r"^\s*'([A-Za-z0-9_.-]+)'\s*=>", php, re.MULTILINE)))
    return {"keys": len(keys), "secret_keys": sorted(ITOP_SECRET_CONFIG_KEYS & set(keys))}


SECRET_SCAN = re.compile("|".join(f"(?P<{name}>{pattern.pattern})" for name, pattern in SECRET_PATTERNS.items()))


def scan_text(lines: Iterable[str], where: str = "-") -> dict[str, dict[str, int]]:
    """Secret patterns found in `lines`: {pattern: {where: hits}}. Only names and counts, never the text."""
    hits: dict[str, dict[str, int]] = {}
    for line in lines:
        for match in SECRET_SCAN.finditer(line):
            bucket = hits.setdefault(str(match.lastgroup), {})
            bucket[where] = bucket.get(where, 0) + 1
    return hits


def merge_hits(into: dict[str, dict[str, int]], found: Mapping[str, Mapping[str, int]]) -> None:
    for name, places in found.items():
        bucket = into.setdefault(name, {})
        for where, count in places.items():
            bucket[where] = bucket.get(where, 0) + count


# --- the Hermes dump, read as the text of its data ---------------------------------------------------------------

COPY_HEADER = re.compile(r"^COPY (?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"? \((.*)\) FROM stdin;$")


@dataclass
class HermesData:
    counts: dict[str, int] = field(default_factory=dict)
    rows: dict[str, int] = field(default_factory=dict)  # every table
    tickets: dict[str, Ticket] = field(default_factory=dict)  # iTop id -> ref and state, linked tickets only
    alembic: str | None = None
    slack_alembic: str | None = None
    secret_hits: dict[str, dict[str, int]] = field(default_factory=dict)
    public_text_hits: dict[str, dict[str, int]] = field(default_factory=dict)  # third-party text, not credentials


# Tables holding public third-party text (NVD and CVE.org records, advisories, news): a credential shape there is a
# quote of a vendor's example (a CVE describing an `Authorization: Bearer` header), never a secret of this
# installation. Those hits are recorded in the manifest and do not stop the export.
PUBLIC_TEXT_TABLES = frozenset(
    {
        "cve", "cve_affected_range", "cve_cwe", "cve_reference", "cve_reference_tag", "cve_workaround", "cve_analysis",
        "epss_score", "kev_entry", "raw_article", "story", "news_analysis", "news_attack_vector", "news_actor_mention",
        "news_cve_mention", "news_product_mention", "news_victim", "mitigation_draft_step",
    }
)  # fmt: skip


def _copy_value(raw: str) -> str:
    """One field of COPY's text format (the values read here are plain; escapes are undone for safety)."""
    if raw == r"\N":
        return raw
    return re.sub(r"\\(.)", lambda m: {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}.get(m.group(1), m.group(1)), raw)


def parse_hermes_data(lines: Iterable[str]) -> HermesData:
    """Counts, ticket links, Alembic heads and secret hits from `pg_restore --data-only -f -` output."""
    data = HermesData(counts={metric.name: 0 for metric in HERMES_METRICS})
    by_table: dict[str, list[Metric]] = {}
    for metric in HERMES_METRICS:
        by_table.setdefault(metric.table, []).append(metric)
    table: str | None = None
    columns: list[str] = []
    for raw in lines:
        line = raw.rstrip("\n")
        if table is None:
            header = COPY_HEADER.match(line)
            if header:
                table = header.group(1)
                columns = [name.strip().strip('"') for name in header.group(2).split(",")]
                data.rows.setdefault(table, 0)
            merge_hits(data.secret_hits, scan_text([line], "schema"))
            continue
        if line == "\\.":
            table, columns = None, []
            continue
        merge_hits(data.public_text_hits if table in PUBLIC_TEXT_TABLES else data.secret_hits, scan_text([line], table))
        data.rows[table] += 1
        metrics = by_table.get(table)
        needs_row = metrics or table in {"ticket", "alembic_version", "slack_alembic_version"}
        if not needs_row:
            continue
        row = dict(zip(columns, (_copy_value(value) for value in line.split("\t")), strict=False))
        for metric in metrics or ():
            if metric.match is None or metric.match(row):
                data.counts[metric.name] += 1
        if table == "ticket" and not _null(row.get("itop_ticket_id", r"\N")):
            data.tickets[row["itop_ticket_id"]] = Ticket(row.get("itop_ref", ""), row.get("status", ""))
        elif table == "alembic_version":
            data.alembic = row.get("version_num")
        elif table == "slack_alembic_version":
            data.slack_alembic = row.get("version_num")
    return data


def hermes_ticket_status(itop_status: str) -> str:
    """The Hermes state of an iTop status (core/tickets/sync.py `ticket_status`): resolved, closed, else open."""
    return itop_status if itop_status in {"resolved", "closed"} else "open"


@dataclass(frozen=True)
class Consistency:
    problems: list[str]  # the snapshot is not one state: the kit is refused
    drift: list[str]  # states that differ; the worker's ticket sync (ARQ-02, every 15 min) realigns Hermes
    history: int  # closed UserRequests no longer linked: replaced by a new ticket on a reopen (TIC-05)


def check_consistency(hermes_tickets: Mapping[str, Ticket], itop_tickets: Mapping[str, Ticket]) -> Consistency:
    """Compare the tickets Hermes links with the UserRequests of iTop: id, ref and state of each."""
    problems: list[str] = []
    missing = sorted(set(hermes_tickets) - set(itop_tickets), key=_numeric)
    if missing:
        problems.append(f"{len(missing)} Hermes ticket(s) point to an iTop id that the iTop dump lacks: {missing[:10]}")
    both = sorted(set(hermes_tickets) & set(itop_tickets), key=_numeric)
    wrong = [i for i in both if hermes_tickets[i].ref != itop_tickets[i].ref]
    if wrong:
        problems.append(f"{len(wrong)} ticket(s) have another ref in iTop: {wrong[:10]}")
    extra = sorted(set(itop_tickets) - set(hermes_tickets), key=_numeric)
    open_extra = [i for i in extra if hermes_ticket_status(itop_tickets[i].status) != "closed"]
    if open_extra:
        problems.append(
            f"{len(open_extra)} open iTop UserRequest(s) are not linked in Hermes (created after the Hermes dump?): "
            f"{open_extra[:10]}"
        )
    drift = [
        f"{i}: Hermes {hermes_tickets[i].status}, iTop {itop_tickets[i].status}"
        for i in both
        if i not in wrong and hermes_tickets[i].status != hermes_ticket_status(itop_tickets[i].status)
    ]
    return Consistency(problems, drift, len(extra) - len(open_extra))


def _numeric(value: str) -> tuple[int, str]:
    return (int(value), value) if value.isdigit() else (sys.maxsize, value)


def compare_counts(expected: Mapping[str, int], actual: Mapping[str, int]) -> list[str]:
    return [
        f"{name}: expected {value}, found {actual.get(name)}"
        for name, value in sorted(expected.items())
        if actual.get(name) != value
    ]


# --- files, manifest ---------------------------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_entries(kit: Path, names: Iterable[str]) -> dict[str, dict[str, Any]]:
    return {name: {"sha256": sha256_file(kit / name), "bytes": (kit / name).stat().st_size} for name in names}


def verify_files(kit: Path, manifest: Mapping[str, Any]) -> list[str]:
    """Files of the manifest that are missing or changed."""
    problems = []
    for name, entry in manifest.get("files", {}).items():
        path = kit / name
        if Path(name).name != name or not path.is_file():
            problems.append(f"{name}: missing")
        elif sha256_file(path) != entry.get("sha256"):
            problems.append(f"{name}: sha256 does not match the manifest")
    return problems


def sums_text(entries: Mapping[str, Mapping[str, Any]]) -> str:
    return "".join(f"{entry['sha256']}  {name}\n" for name, entry in sorted(entries.items()))


IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
REVISION = re.compile(r"^[A-Za-z0-9_]{1,32}$")


def check_manifest(manifest: Mapping[str, Any]) -> list[str]:
    """Shape problems of a manifest whose names reach SQL, a file glob and the env file of the importing machine."""
    problems: list[str] = []
    hermes = manifest.get("hermes") or {}
    for key in ("alembic", "slack_alembic"):
        if not isinstance(hermes.get(key), str) or not REVISION.match(hermes[key]):
            problems.append(f"hermes.{key} is not an Alembic revision")
    for section, values in (
        ("hermes.counts", hermes.get("counts")),
        ("itop.counts", (manifest.get("itop") or {}).get("counts")),
    ):
        if not isinstance(values, dict) or not all(
            isinstance(v, int) and not isinstance(v, bool) for v in values.values()
        ):
            problems.append(f"{section} must map names to integers")
    rows = hermes.get("rows", {})
    if not isinstance(rows, dict) or not all(isinstance(k, str) and IDENTIFIER.match(k) for k in rows):
        problems.append("hermes.rows has a table name that is not a plain identifier")
    elif not all(isinstance(v, int) and not isinstance(v, bool) for v in rows.values()):
        problems.append("hermes.rows must map table names to integers")
    settings = manifest.get("settings", {})
    if not isinstance(settings, dict) or not all(isinstance(v, str) and SAFE_VALUE.match(v) for v in settings.values()):
        problems.append("settings has a value that cannot go unquoted into an env file")
    files = manifest.get("files", {})
    if not isinstance(files, dict) or not files or any(Path(name).name != name for name in files):
        problems.append("files must list plain file names")
    else:
        for name in (HERMES_DUMP, ITOP_DUMP):  # restored by these fixed names: never without their checksum
            entry = files.get(name)
            if not isinstance(entry, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
                problems.append(f"files must give the sha256 of {name}")
    return problems


def load_manifest(kit: Path) -> dict[str, Any]:
    manifest = json.loads((kit / MANIFEST).read_text(encoding="utf-8"))
    if manifest.get("kind") != "hermes-demo-kit" or manifest.get("format") != KIT_FORMAT:
        raise SystemExit(f"{kit / MANIFEST}: not a Hermes demo kit of format {KIT_FORMAT}")
    return manifest


# --- env file ----------------------------------------------------------------------------------------------------

BLOCK_START = "# --- demo-import: generated by make demo-import; do not share this file ---"
BLOCK_END = "# --- end demo-import ---"
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_./:,@+=-]*$")


def parse_env(text: str) -> dict[str, str]:
    """KEY=VALUE lines with the syntax docker/compose-secrets.sh reads (last value wins); nothing is executed."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.removeprefix("export ")
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if value.startswith('"') and '"' in value[1:]:
            value = value[1:].split('"', 1)[0]
        elif value.startswith("'") and "'" in value[1:]:
            value = value[1:].split("'", 1)[0]
        else:
            value = re.split(r"\s#", value, maxsplit=1)[0].rstrip()
        values[key] = value
    return values


def env_block(values: Mapping[str, str]) -> str:
    for key, value in values.items():
        if not SAFE_VALUE.match(value):
            raise ValueError(f"{key}: value with characters the env file would need to quote")
    return "\n".join([BLOCK_START, *(f"{key}={value}" for key, value in values.items()), BLOCK_END]) + "\n"


def merge_env_block(text: str, block: str) -> str:
    """The env file with the previous demo-import block replaced by `block`, at the end (its values win)."""
    kept: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.strip() == BLOCK_START:
            inside = True
        elif line.strip() == BLOCK_END:
            inside = False
        elif not inside:
            kept.append(line)
    body = "\n".join(kept).rstrip("\n")
    return (body + "\n\n" if body else "") + block


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    path.chmod(0o600)


def firebase_file_problems(mode: int, gid: int, *, is_file: bool = True) -> list[str]:
    """What keeps the API container (group 10001) from reading the service account, or exposes it to others."""
    if not is_file:
        return ["it is not a file"]
    problems = []
    if gid != API_GROUP_ID or not mode & stat.S_IRGRP:
        problems.append(f"the group {API_GROUP_ID} cannot read it")
    if mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IWGRP):
        problems.append("other users can read or change it")
    return problems


# --- running commands --------------------------------------------------------------------------------------------


class StepError(RuntimeError):
    pass


def run(  # noqa: PLR0913 - keyword-only options of one subprocess call
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    stdin: IO[bytes] | None = None,
    input_bytes: bytes | None = None,
    capture: bool = False,
    check: bool = True,
    quiet: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a fixed argument list (no shell). Output goes to the terminal unless captured or quiet."""
    result = subprocess.run(  # fixed argument lists built here, no shell
        list(args),
        env=dict(env) if env is not None else None,
        stdin=stdin,
        input=input_bytes,
        stdout=subprocess.PIPE if capture or quiet else None,
        stderr=subprocess.PIPE if quiet else None,
        cwd=ROOT,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or b"").decode(errors="replace").strip().splitlines()[-5:] if quiet else []
        raise StepError(f"{args[0]} {' '.join(args[1:3])}… failed (exit {result.returncode}) " + " | ".join(detail))
    return result


def out(args: Sequence[str], **kwargs: Any) -> str:
    return run(args, capture=True, **kwargs).stdout.decode().strip()


def container(project: str, service: str) -> str | None:
    ids = out(
        [
            "docker",
            "ps",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            f"label=com.docker.compose.service={service}",
        ]
    ).split()
    return ids[0] if ids else None


def host_workers(proc: Path = Path("/proc")) -> list[int]:
    """Process ids running `python -m workers` on this machine (make worker-host)."""
    found = []
    for entry in proc.iterdir() if proc.is_dir() else ():
        if not entry.name.isdigit():
            continue
        with contextlib.suppress(OSError):
            argv = (entry / "cmdline").read_bytes().split(b"\0")
            if b"-m" in argv and b"workers" in argv and any(b"python" in part for part in argv[:2]):
                found.append(int(entry.name))
    return sorted(found)


class Timer:
    def __init__(self) -> None:
        self.steps: list[tuple[str, float]] = []

    @contextlib.contextmanager
    def step(self, name: str) -> Iterator[None]:
        print(f"==> {name}", flush=True)
        started = time.monotonic()
        try:
            yield
        finally:
            self.steps.append((name, time.monotonic() - started))

    def table(self) -> str:
        lines = [f"  {name:<52} {seconds:7.1f} s" for name, seconds in self.steps]
        total = sum(seconds for _, seconds in self.steps)
        return "\n".join([*lines, f"  {'total':<52} {total:7.1f} s"])


# --- export ------------------------------------------------------------------------------------------------------


def preflight_export(hermes_project: str, itop_project: str) -> int:
    missing = [
        f"{project}/{service}"
        for project, service in ((hermes_project, "db"), (itop_project, "itop"), (itop_project, "itop-db"))
        if container(project, service) is None
    ]
    if missing:
        print(f"✖ these services are not running: {', '.join(missing)} (start the stacks first)", file=sys.stderr)
        return 2
    busy = worker_activity(hermes_project)
    if busy and os.environ.get("ALLOW_RUNNING_WORKER") != "1":
        print(
            "✖ a worker is running: " + "; ".join(busy) + ".\n"
            "  Stop it for a consistent snapshot (Ctrl+C in the terminal of make worker-host, or\n"
            "  `docker compose stop workers`), run make demo-export again and start it afterwards.\n"
            "  ALLOW_RUNNING_WORKER=1 exports anyway: the manifest records it and the export still fails\n"
            "  if the tickets of Hermes and iTop disagree.",
            file=sys.stderr,
        )
        return 3
    if busy:
        print("WARNING: exporting while a worker runs (ALLOW_RUNNING_WORKER=1): " + "; ".join(busy), file=sys.stderr)
    print("Exporting: do not edit tickets in the iTop console until it ends (about a minute).")
    return 0


def worker_activity(hermes_project: str) -> list[str]:
    busy = []
    if container(hermes_project, "workers"):
        busy.append(f"the {hermes_project} workers container")
    pids = host_workers()
    if pids:
        busy.append(f"python -m workers on this machine (pid {', '.join(map(str, pids))})")
    return busy


def image_of(container_id: str) -> str:
    return out(["docker", "inspect", "-f", "{{.Config.Image}}", container_id])


def read_hermes_dump(dump: Path, image: str) -> tuple[HermesData, str]:
    """Parse the dump's data with pg_restore from the live database image, in a container with no network."""
    base = ["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "pg_restore", image]
    with dump.open("rb") as handle:
        toc = run([*base, "-l"], stdin=handle, capture=True).stdout.decode()
    version = re.search(r"Dumped from database version: (\S+)", toc)
    with dump.open("rb") as handle:
        process = subprocess.Popen(  # fixed argument list
            [*base, "--data-only", "-f", "-"], stdin=handle, stdout=subprocess.PIPE, cwd=ROOT
        )
        assert process.stdout is not None  # noqa: S101 - set by stdout=PIPE
        lines = (raw.decode("utf-8", errors="replace") for raw in process.stdout)
        data = parse_hermes_data(lines)
        if process.wait() != 0:
            raise StepError("pg_restore could not read the Hermes dump")
    return data, version.group(1) if version else "unknown"


class ScratchMariaDB:
    """A throwaway MariaDB (the live iTop database image, no network, an anonymous volume removed at the end)."""

    def __init__(self, image: str) -> None:
        self.image = image
        self.name = f"demo-kit-sanitize-{secrets.token_hex(4)}"
        password = secrets.token_hex(24)
        # Passed by name only (`-e NAME`), so the password never shows in a process list.
        self.env = {**os.environ, "MARIADB_ROOT_PASSWORD": password, "MYSQL_PWD": password}

    def __enter__(self) -> ScratchMariaDB:
        run(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--name",
                self.name,
                "--network",
                "none",
                "-e",
                "MARIADB_ROOT_PASSWORD",
                self.image,
            ],
            env=self.env,
            quiet=True,
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            ready = run(
                ["docker", "exec", self.name, "healthcheck.sh", "--connect", "--innodb_initialized"],
                check=False,
                quiet=True,
            )
            if ready.returncode == 0 and self.query("SELECT 1", database="", check=False) == [["1"]]:
                return self
            time.sleep(1)
        self.__exit__()  # `with` only calls it after a successful __enter__
        raise StepError("the throwaway MariaDB did not start")

    def __exit__(self, *_: object) -> None:
        run(["docker", "rm", "-f", "-v", self.name], check=False, quiet=True)

    def mariadb(self, *args: str) -> list[str]:
        return ["docker", "exec", "-i", "-e", "MYSQL_PWD", self.name, "mariadb", "-uroot", *args]

    def load(self, sql: Path) -> None:
        with sql.open("rb") as handle:
            run(self.mariadb(), env=self.env, stdin=handle, quiet=True)

    def execute(self, statements: Sequence[str]) -> None:
        script = "".join(f"{statement};\n" for statement in statements)
        run(self.mariadb("itop"), env=self.env, input_bytes=script.encode(), quiet=True)

    def query(self, sql: str, *, database: str = "itop", check: bool = True) -> list[list[str]]:
        args = self.mariadb("-N", "-B", *([database] if database else []), "-e", sql)
        result = run(args, env=self.env, capture=True, check=check, quiet=True)
        if result.returncode != 0:
            return []
        return [line.split("\t") for line in result.stdout.decode().splitlines()]

    def scalar(self, sql: str) -> int:
        return int(self.query(sql)[0][0])

    def dump_gz(self, target: Path) -> None:
        args = [
            "docker", "exec", "-e", "MYSQL_PWD", self.name, "mariadb-dump", "-uroot", "--single-transaction",
            "--routines", "--triggers", "--events", "--add-drop-database", "--databases", "itop",
        ]  # fmt: skip
        with gzip.open(target, "wb", compresslevel=6) as handle:
            process = subprocess.Popen(args, env=self.env, stdout=subprocess.PIPE, cwd=ROOT)
            assert process.stdout is not None  # noqa: S101
            shutil.copyfileobj(process.stdout, handle)
            if process.wait() != 0:
                raise StepError("mariadb-dump of the sanitized copy failed")


@dataclass
class ItopData:
    counts: dict[str, int]
    tickets: dict[str, Ticket]
    versions: dict[str, str]
    audit_before: dict[str, int]
    audit_after: dict[str, int]
    archive_audit: dict[str, Any]
    secret_hits: dict[str, dict[str, int]]


def archive_audit(archive: Path, workdir: Path) -> dict[str, Any]:
    """Extract itop.sql from an archive of make itop-backup; list (never extract) its conf and data files."""
    with tarfile.open(archive, "r:gz") as outer:
        members = {member.name: member for member in outer.getmembers()}
        if set(members) != {"itop.sql", "files.tar"}:
            raise StepError(f"unexpected iTop archive members: {sorted(members)}")
        sql = outer.extractfile(members["itop.sql"])
        files = outer.extractfile(members["files.tar"])
        assert sql is not None and files is not None  # noqa: S101 - regular members
        with (workdir / "itop.sql").open("wb") as target:
            shutil.copyfileobj(sql, target)
        with tarfile.open(fileobj=files) as inner:
            names = sorted(member.name for member in inner.getmembers() if member.isfile())
            config = inner.extractfile("conf/production/config-itop.php")
            keys = config_key_audit(config.read().decode("utf-8", errors="replace")) if config else {}
    return {"left_out_files": names, "config": keys}


def sanitize_itop(archive: Path, image: str, workdir: Path, target: Path) -> ItopData:
    audit = archive_audit(archive, workdir)
    with ScratchMariaDB(image) as db:
        db.load(workdir / "itop.sql")
        (workdir / "itop.sql").unlink()
        tables = [row[0] for row in db.query("SHOW TABLES")]
        checks = itop_audit_sql(tables)
        before = {name: db.scalar(sql) for name, sql in checks.items()}
        db.execute(itop_sanitize_sql(tables))
        after = {name: db.scalar(sql) for name, sql in checks.items()}
        counts = {name: db.scalar(sql) for name, sql in ITOP_METRICS.items()}
        tickets = {row[0]: Ticket(row[1], row[2]) for row in db.query(ITOP_TICKETS_SQL)}
        versions = {row[0]: row[1] for row in db.query(
            "SELECT name, version FROM priv_module_install WHERE name IN ('iTop', 'datamodel', 'hermes-ci-attributes') "
            "ORDER BY id"
        )}  # fmt: skip
        versions["mariadb"] = db.query("SELECT VERSION()")[0][0]
        counter = db.query("SELECT value FROM key_value_store WHERE key_name = 'ItopCounter' AND namespace = 'Ticket'")
        if counter:
            versions["ticket_counter"] = counter[0][0]
        db.dump_gz(target)
    with gzip.open(target, "rt", encoding="utf-8", errors="replace") as handle:
        hits = scan_text(handle, ITOP_DUMP)
    return ItopData(counts, tickets, versions, before, after, audit, hits)


def git_info(path: Path) -> dict[str, Any] | None:
    if not (path / ".git").exists():
        return None

    def git(*args: str) -> str:
        return out(["git", "-C", str(path), *args], check=False)

    remote = git("remote", "get-url", "origin")
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", remote)
    return {
        "repo": f"https://github.com/{match.group(1)}" if match else None,
        "sha": git("rev-parse", "HEAD"),
        "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
    }


LIVE_SETTINGS = ("ITOP_ORG_ID", "ITOP_CALLER_ID", "ITOP_SERVICE_ID", "ITOP_SYSTEM_USER", "SCAN_INTERVAL_HOURS",
                 "FIREBASE_PROJECT_ID")  # fmt: skip


def live_settings(api: str | None) -> dict[str, str]:
    """The non-secret settings of the live API container that the import repeats (iTop ids, scan interval)."""
    if api is None:
        return {}
    env = out(["docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", api]).splitlines()
    values = dict(line.split("=", 1) for line in env if "=" in line)
    return {key: values[key] for key in LIVE_SETTINGS if key in values}


def itop_app_version(itop: str) -> str:
    text = out(
        ["docker", "exec", itop, "grep", "-h", "define('ITOP_VERSION'", "/var/www/html/core/config.class.inc.php"]
    )
    match = re.search(r"'ITOP_VERSION',\s*'([^']+)'", text)
    return match.group(1) if match else "unknown"


def export(  # noqa: PLR0913 - the two folders and the four sources of one export
    raw: Path, kit: Path, *, hermes_project: str, itop_project: str, front: Path, guide: Path
) -> int:
    timer = Timer()
    db = container(hermes_project, "db")
    itop = container(itop_project, "itop")
    itop_db = container(itop_project, "itop-db")
    if not (db and itop and itop_db):
        print("✖ the live stacks are not running", file=sys.stderr)
        return 2
    if kit.exists() and any(kit.iterdir()):
        print(f"✖ {kit} already exists and is not empty", file=sys.stderr)
        return 2
    # A throwaway MariaDB left by an export that was killed still holds the raw iTop data: remove it first.
    for stale in out(["docker", "ps", "-aq", "--filter", "name=^demo-kit-sanitize-"]).split():
        run(["docker", "rm", "-f", "-v", stale], check=False, quiet=True)
    staging = kit.with_name(kit.name + ".partial")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, mode=0o700)
    busy = worker_activity(hermes_project)
    with timer.step("read the Hermes dump (counts, tickets, secret scan)"):
        hermes, postgres = read_hermes_dump(raw / HERMES_DUMP, image_of(db))
        shutil.copyfile(raw / HERMES_DUMP, staging / HERMES_DUMP)
    with timer.step("sanitize the iTop database in a throwaway MariaDB"):
        itop_data = sanitize_itop(raw / "itop.tar.gz", image_of(itop_db), raw, staging / ITOP_DUMP)
    consistency = check_consistency(hermes.tickets, itop_data.tickets)
    problems = consistency.problems
    left = {name: value for name, value in itop_data.audit_after.items() if value}
    hits = {HERMES_DUMP: hermes.secret_hits, ITOP_DUMP: itop_data.secret_hits}
    if guide.is_file():
        shutil.copyfile(guide, staging / GUIDE)
    names = sorted(path.name for path in staging.iterdir())
    files = file_entries(staging, names)
    manifest = {
        "kind": "hermes-demo-kit",
        "format": KIT_FORMAT,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": {"hermes_project": hermes_project, "itop_project": itop_project, "worker_running": busy},
        "backend": git_info(ROOT),
        "front": git_info(front),
        "hermes": {
            "postgres": postgres,
            "alembic": hermes.alembic,
            "slack_alembic": hermes.slack_alembic,
            "counts": hermes.counts,
            "rows": dict(sorted(hermes.rows.items())),
        },
        "itop": {"version": itop_app_version(itop), **itop_data.versions, "counts": itop_data.counts},
        "settings": live_settings(container(hermes_project, "api")),
        "consistency": {
            "ok": not problems,
            "problems": problems,
            "status_drift": consistency.drift,
            "closed_history_tickets": consistency.history,
        },
        "sanitization": {
            "itop_before": itop_data.audit_before,
            "itop_after": itop_data.audit_after,
            "itop_archive": itop_data.archive_audit,
        },
        "secret_scan": hits,
        "public_text_quotes": hermes.public_text_hits,
        "files": files,
    }
    write_private(staging / MANIFEST, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    write_private(staging / SUMS, sums_text(file_entries(staging, [*names, MANIFEST])))
    failures = []
    if not hermes.alembic:
        failures.append("the Hermes dump has no Alembic version")
    if problems:
        failures.append("Hermes and iTop disagree: " + "; ".join(problems))
    if left:
        failures.append(f"credentials left in the iTop copy: {sorted(left)}")
    if any(hits.values()):
        failures.append("secret patterns in the dumps: " + json.dumps(hits))
    print_export_summary(manifest, timer)
    if failures:
        print("\n✖ the kit is NOT ready (kept for inspection in " + str(staging) + "):", file=sys.stderr)
        for failure in failures:
            print("  - " + failure, file=sys.stderr)
        return 1
    staging.rename(kit)
    print(f"\n✔ kit ready: {kit} ({_size(kit)})")
    return 0


def _size(folder: Path) -> str:
    total = sum(path.stat().st_size for path in folder.iterdir() if path.is_file())
    return f"{total / 1_000_000:.1f} MB"


def print_export_summary(manifest: Mapping[str, Any], timer: Timer) -> None:
    print("\nKit manifest")
    for side in ("backend", "front"):
        info = manifest.get(side) or {}
        print(
            f"  {side:<8} {info.get('sha', 'n/a')} ({info.get('branch', '?')}{', dirty' if info.get('dirty') else ''})"
        )
    hermes, itop = manifest["hermes"], manifest["itop"]
    print(f"  Hermes   PostgreSQL {hermes['postgres']}, Alembic {hermes['alembic']} + {hermes['slack_alembic']}")
    extension = itop.get("hermes-ci-attributes")
    print(f"  iTop     {itop.get('version')} (extension {extension}), MariaDB {itop.get('mariadb')}")
    print("  Hermes counts: " + ", ".join(f"{k}={v}" for k, v in hermes["counts"].items()))
    print("  iTop counts:   " + ", ".join(f"{k}={v}" for k, v in itop["counts"].items()))
    removed = {k: v for k, v in manifest["sanitization"]["itop_before"].items() if v}
    print(f"  iTop credentials removed: {removed or 'none found'}")
    print(f"  consistency: {'ok' if manifest['consistency']['ok'] else manifest['consistency']['problems']}")
    drift = manifest["consistency"]["status_drift"]
    if drift:
        print(
            f"  WARNING: {len(drift)} ticket(s) have another state in iTop than in Hermes (the worker's ticket sync "
            f"realigns them after the import; for an exact copy, nobody edits iTop during the export): {drift[:5]}"
        )
    quotes = manifest.get("public_text_quotes") or "none"
    print(f"  credential shapes quoted in public CVE/news text (not secrets, not blocking): {quotes}")
    print("\nTimes\n" + timer.table())


# --- import ------------------------------------------------------------------------------------------------------


@dataclass
class ImportConfig:
    kit: Path
    hermes_project: str
    itop_project: str
    link_network: str
    env_file: Path
    secrets_dir: Path
    auth_mode: str  # real | emulator
    reset: bool
    ports: dict[str, int]
    passthrough: dict[str, str]  # ITOP_IMAGE, ITOP_DB_IMAGE, ITOP_ADMIN_PASSWORD when set

    @classmethod
    def from_env(cls, kit: Path, environ: Mapping[str, str]) -> ImportConfig:
        auth = environ.get("AUTH_MODE", "real")
        if auth not in {"real", "emulator"}:
            raise SystemExit("AUTH_MODE must be real or emulator")
        ports = {
            "API_PORT": int(environ.get("API_PORT", "8000")),
            "ITOP_PORT": int(environ.get("ITOP_PORT", "8080")),
            "DB_PORT": int(environ.get("DB_PORT", "5432")),
            "AUTH_EMULATOR_PORT": int(environ.get("AUTH_EMULATOR_PORT", "9099")),
        }
        passthrough = {
            key: environ[key] for key in ("ITOP_IMAGE", "ITOP_DB_IMAGE", "ITOP_ADMIN_PASSWORD") if environ.get(key)
        }
        return cls(
            kit=kit,
            hermes_project=environ.get("HERMES_PROJECT", "hermes"),
            itop_project=environ.get("ITOP_PROJECT", "hermes-itop"),
            link_network=environ.get("ITOP_LINK_NETWORK", DEFAULT_LINK_NETWORK),
            env_file=Path(environ.get("ENV_FILE", ".env")),
            secrets_dir=Path(environ.get("COMPOSE_SECRETS_DIR", ".compose-secrets")),
            auth_mode=auth,
            reset=environ.get("RESET") == "yes",
            ports=ports,
            passthrough=passthrough,
        )

    def path(self, value: Path) -> Path:
        return value if value.is_absolute() else ROOT / value

    def compose_files(self) -> list[str]:
        files = ["compose.yaml", "compose.itop-link.yaml"]
        return [*files, "compose.firebase.yaml"] if self.auth_mode == "real" else files


def generated_secrets() -> dict[str, str]:
    """This machine's own passwords (the kit carries none): URL-safe, long, written only to private files."""
    names = ("POSTGRES_PASSWORD", "MIGRATOR_DB_PASSWORD", "APP_DB_PASSWORD", "RETENTION_DB_PASSWORD",
             "CURSOR_SIGNING_KEY", "SLACK_DB_PASSWORD", "ITOP_WEBHOOK_TOKEN")  # fmt: skip
    return {name: secrets.token_urlsafe(36) for name in names}


def import_block(cfg: ImportConfig, manifest: Mapping[str, Any], generated: Mapping[str, str], slack: bool,
                 itop_token: str) -> dict[str, str]:  # fmt: skip
    """The env file lines make demo-import owns: secrets made here, the iTop link, the kit's iTop ids."""
    settings = manifest.get("settings", {})
    block = {
        "COMPOSE_FILE": ":".join(cfg.compose_files()),
        **({"COMPOSE_PROFILES": "slack"} if slack else {}),
        **generated,
        "ITOP_TOKEN": itop_token,
        "ITOP_URL": "http://itop:8080",
        "ITOP_CONSOLE_URL": f"http://127.0.0.1:{cfg.ports['ITOP_PORT']}",
        "ITOP_WEBHOOK_URL": "http://api:8000/api/itop/webhook",
        "ITOP_ORG_ID": settings.get("ITOP_ORG_ID", ""),
        "ITOP_CALLER_ID": settings.get("ITOP_CALLER_ID", ""),
        "ITOP_SERVICE_ID": settings.get("ITOP_SERVICE_ID", ""),
        "SCAN_INTERVAL_HOURS": settings.get("SCAN_INTERVAL_HOURS", "0") or "0",
        "CORS_ALLOWED_ORIGINS": CORS_ORIGINS,
        "LLM_PROVIDER": "deepseek",
    }
    if settings.get("ITOP_SYSTEM_USER"):
        block["ITOP_SYSTEM_USER"] = settings["ITOP_SYSTEM_USER"]
    if cfg.link_network != DEFAULT_LINK_NETWORK:
        block["ITOP_LINK_NETWORK"] = cfg.link_network
    defaults = {"API_PORT": 8000, "ITOP_PORT": 8080, "DB_PORT": 5432, "AUTH_EMULATOR_PORT": 9099}
    block.update({key: str(value) for key, value in cfg.ports.items() if value != defaults[key]})
    if cfg.secrets_dir != Path(".compose-secrets"):
        block["COMPOSE_SECRETS_DIR"] = str(cfg.path(cfg.secrets_dir))
    return block


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def project_exists(project: str) -> bool:
    label = f"label=com.docker.compose.project={project}"
    containers = out(["docker", "ps", "-aq", "--filter", label])
    volumes = out(["docker", "volume", "ls", "-q", "--filter", label])
    return bool(containers or volumes)


class Importer:
    def __init__(self, cfg: ImportConfig, manifest: dict[str, Any]) -> None:
        self.cfg = cfg
        self.manifest = manifest
        self.timer = Timer()
        self.env_path = cfg.path(cfg.env_file)
        self.file_values = parse_env(self.env_path.read_text(encoding="utf-8")) if self.env_path.is_file() else {}
        self.slack = all(self.value(key) for key in ("SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "SLACK_DEFAULT_CHANNEL"))
        self.generated = generated_secrets()
        self.itop_token = ""
        self.results: dict[str, Any] = {}

    def value(self, key: str) -> str:
        return os.environ.get(key) or self.file_values.get(key, "")

    def env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """The environment of every docker compose and make call: this import's settings win over the shell's."""
        env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
        env.update(
            {
                "ENV_FILE": str(self.env_path),
                "COMPOSE_SECRETS_DIR": str(self.cfg.path(self.cfg.secrets_dir)),
                "ITOP_LINK_NETWORK": self.cfg.link_network,
                "ITOP_WEBHOOK_URL": "http://api:8000/api/itop/webhook",
                **{key: str(value) for key, value in self.cfg.ports.items()},
                **self.cfg.passthrough,
                # The values of the env block, so a stale export in the shell cannot make the secret files differ.
                **self.generated,
                "ITOP_TOKEN": self.itop_token,
            }
        )
        env.update(extra or {})
        return env

    def hermes(self, *args: str) -> list[str]:
        command = ["docker", "compose", "--env-file", str(self.env_path), "-p", self.cfg.hermes_project]
        for name in self.cfg.compose_files():
            command += ["-f", name]
        if self.slack:
            command += ["--profile", "slack"]
        return [*command, *args]

    def itop_compose(self) -> str:
        return (
            f"docker compose -p {self.cfg.itop_project} -f compose.itop.yaml -f compose.itop.link.yaml --profile itop"
        )

    def make(self, *args: str, capture: bool = False, extra: Mapping[str, str] | None = None) -> str:
        command = ["make", "--no-print-directory", *args, f"ITOP_COMPOSE={self.itop_compose()}"]
        result = run(command, env=self.env(extra), capture=capture)
        return result.stdout.decode().strip() if capture else ""

    # -- steps --

    def preflight(self) -> None:
        shape = check_manifest(self.manifest)
        if shape:  # names from the manifest reach SQL and the env file: refuse anything unexpected
            raise StepError("the kit's manifest is not valid:\n  - " + "\n  - ".join(shape))
        problems = verify_files(self.cfg.kit, self.manifest)
        alembic = self.manifest["hermes"]["alembic"]
        if not list((ROOT / "migrations" / "versions").glob(f"{alembic}_*.py")):
            problems.append(f"this checkout has no Alembic revision {alembic}: update it (git pull) first")
        for tool in ("docker", "make", "gzip"):
            if shutil.which(tool) is None:
                problems.append(f"{tool} is not installed")
        if run(["docker", "info"], check=False, quiet=True).returncode != 0:
            problems.append("Docker is not running (start Docker Desktop, WSL integration on)")
        if self.cfg.auth_mode == "real":
            problems += self.firebase_problems()
        if problems:
            raise StepError("cannot import:\n  - " + "\n  - ".join(problems))
        existing = [p for p in (self.cfg.hermes_project, self.cfg.itop_project) if project_exists(p)]
        if existing and not self.cfg.reset:
            raise StepError(
                f"the Compose projects {existing} already exist on this machine. RESET=yes deletes them with their "
                "data (docker compose down -v) before importing; never use it on a machine whose data you need."
            )
        for project in existing:
            print(f"RESET=yes: deleting the project {project} and its volumes")
            if project == self.cfg.itop_project:
                down = [*self.itop_compose().split(), "down", "-v", "--remove-orphans"]
            else:
                down = self.hermes("--profile", "*", "down", "-v", "--remove-orphans")
            run(down, env=self.env())
        busy = [f"{name}={port}" for name, port in self.cfg.ports.items() if not port_free(port)]
        if busy:
            raise StepError(f"ports in use on 127.0.0.1: {busy}; free them or set other ports (README §2)")

    def firebase_problems(self) -> list[str]:
        problems = []
        project = self.value("FIREBASE_PROJECT_ID")
        if not project or project == "demo-hermes":
            problems.append("FIREBASE_PROJECT_ID is not the real project (guide: .env, Firebase block)")
        account = self.value("FIREBASE_SERVICE_ACCOUNT_FILE")
        if not account:
            problems.append("FIREBASE_SERVICE_ACCOUNT_FILE is not set (guide: .env, Firebase block)")
            return problems
        path = Path(account).expanduser()
        if not path.exists():
            return [*problems, f"FIREBASE_SERVICE_ACCOUNT_FILE does not exist: {path}"]
        info = path.stat()  # the metadata only; the file itself is never opened here
        found = firebase_file_problems(info.st_mode, info.st_gid, is_file=path.is_file())
        if found:
            problems.append(
                f"{path}: {'; '.join(found)}. Fix: sudo chgrp {API_GROUP_ID} '{path}' && chmod 640 '{path}'"
            )
        return problems

    def write_env(self, itop_token: str) -> None:
        self.itop_token = itop_token
        block = import_block(self.cfg, self.manifest, self.generated, self.slack, itop_token)
        current = self.env_path.read_text(encoding="utf-8") if self.env_path.is_file() else ""
        write_private(self.env_path, merge_env_block(current, env_block(block)))
        self.file_values = parse_env(self.env_path.read_text(encoding="utf-8"))
        self.make("compose-secrets")

    def itop(self) -> None:
        with self.timer.step("iTop: start a fresh instance (build, MariaDB, cron)"):
            self.make("itop-up", "ITOP_LINK=1")
        with self.timer.step("iTop: unattended install"):
            self.make("itop-install")
        with self.timer.step("iTop: load the kit, new credentials, recompile"):
            self.make("itop-import-db", f"SQL={self.cfg.kit / ITOP_DUMP}")
        token = self.make("-s", "itop-token", capture=True)
        if not token:
            raise StepError("iTop did not write the REST token")
        self.write_env(token)

    def hermes_restore(self) -> None:
        env = self.env()
        with self.timer.step("Hermes: build the images"):
            run(self.hermes("build"), env=env)
        with self.timer.step("Hermes: database and roles (provision)"):
            run(self.hermes("up", "-d", "--wait", "db"), env=env)
            run(self.hermes("run", "--rm", "--no-deps", "-T", "provision"), env=env)
        with self.timer.step("Hermes: restore the kit's dump"), (self.cfg.kit / HERMES_DUMP).open("rb") as dump:
            run(
                self.hermes("exec", "-T", "db", "pg_restore", "-U", "hermes", "-d", "hermes", "--exit-on-error",
                            "--single-transaction"),
                env=env,
                stdin=dump,
            )  # fmt: skip
        closed = self.psql(
            "WITH closed AS (UPDATE run SET status = 'cancelled', finished_at = now() "
            "WHERE status IN ('queued', 'running') RETURNING id) SELECT count(*) FROM closed"
        )
        self.results["runs_closed"] = int(closed or 0)

    def psql(self, sql: str) -> str:
        args = self.hermes("exec", "-T", "db", "psql", "-U", "hermes", "-d", "hermes", "-AtqX", "-v", "ON_ERROR_STOP=1")
        return run([*args, "-c", sql], env=self.env(), capture=True).stdout.decode().strip()

    def itop_sql(self, sql: str) -> list[list[str]]:
        text = self.make("-s", "itop-query", capture=True, extra={"QUERY": sql})
        return [line.split("\t") for line in text.splitlines() if line]

    def verify_data(self) -> list[str]:
        expected_h = {**self.manifest["hermes"]["counts"], "runs_unfinished": 0}  # hermes_restore closed them
        actual_h = {metric.name: int(self.psql(metric.sql())) for metric in HERMES_METRICS}
        actual_i = {name: int(self.itop_sql(sql)[0][0]) for name, sql in ITOP_METRICS.items()}
        problems = compare_counts(expected_h, actual_h) + compare_counts(self.manifest["itop"]["counts"], actual_i)
        expected_rows = self.manifest["hermes"].get("rows", {})
        if expected_rows:
            union = " UNION ALL ".join(f"SELECT '{name}', count(*) FROM {name}" for name in sorted(expected_rows))
            rows = dict(line.split("|", 1) for line in self.psql(union).splitlines() if "|" in line)
            problems += compare_counts(expected_rows, {name: int(value) for name, value in rows.items()})
        hermes_tickets = {
            row[0]: Ticket(row[1], row[2])
            for row in (line.split("|") for line in self.psql(HERMES_TICKETS_SQL).splitlines())
            if len(row) == 3  # noqa: PLR2004 - id, ref, status
        }
        itop_tickets = {row[0]: Ticket(row[1], row[2]) for row in self.itop_sql(ITOP_TICKETS_SQL)}
        consistency = check_consistency(hermes_tickets, itop_tickets)
        problems += consistency.problems
        self.results["status_drift"] = consistency.drift
        self.results.update(
            {"hermes_counts": actual_h, "itop_counts": actual_i, "tables_checked": len(expected_rows),
             "tickets_checked": len(hermes_tickets)}
        )  # fmt: skip
        return problems

    def start(self) -> None:
        with self.timer.step("Hermes: start every service" + (" (with Slack)" if self.slack else "")):
            run(self.hermes("up", "-d", "--wait", "--wait-timeout", "600"), env=self.env())

    def checks(self) -> list[str]:
        problems = []
        api = f"http://127.0.0.1:{self.cfg.ports['API_PORT']}/api/health"
        status = http_status(api)
        self.results["api_health"] = status
        if status != 200:  # noqa: PLR2004
            problems.append(f"{api} answered {status}")
        console = http_status(f"http://127.0.0.1:{self.cfg.ports['ITOP_PORT']}/")
        self.results["itop_console"] = console
        if console not in {200, 302}:
            problems.append(f"the iTop console answered {console}")
        probes = run(self.hermes("exec", "-T", "api", "python", "-c", PROBES_SNIPPET), env=self.env(), capture=True)
        self.results["connections"] = json.loads(probes.stdout.decode() or "{}")
        for name in ("itop", "firebase"):
            if not self.results["connections"].get(name, {}).get("ok"):
                problems.append(f"connection check {name}: {self.results['connections'].get(name)}")
        webhook = self.itop_sql(
            "SELECT count(*) FROM priv_action_webhook WHERE headers LIKE '%Authorization: Bearer %'"
        )
        if not webhook or webhook[0][0] != "1":
            problems.append("the iTop webhook has no bearer token of this machine")
        admin = self.itop_sql(
            "SELECT count(*) FROM priv_user_local l JOIN priv_user u ON u.id = l.id "
            f"WHERE u.login = 'admin' AND l.password_hash <> {_sql_text(NO_CREDENTIAL)}"
        )
        if not admin or admin[0][0] != "1":
            problems.append("the iTop administrator has no password of this machine")
        return problems

    def summary(self, problems: Sequence[str]) -> None:
        h, i = self.manifest["hermes"]["counts"], self.manifest["itop"]["counts"]
        ah, ai = self.results.get("hermes_counts", {}), self.results.get("itop_counts", {})
        print("\nCounts (kit → this machine)")
        for name, value in h.items():
            print(f"  Hermes {name:<28} {value:>8} → {ah.get(name, '?')}")
        for name, value in i.items():
            print(f"  iTop   {name:<28} {value:>8} → {ai.get(name, '?')}")
        print(f"\nTables compared row by row: {self.results.get('tables_checked', '?')}")
        print(f"Tickets checked against iTop: {self.results.get('tickets_checked', '?')}")
        drift = self.results.get("status_drift") or []
        if drift:
            print(f"Tickets whose state differs (the worker's ticket sync realigns them within 15 min): {drift[:5]}")
        if self.results.get("runs_closed"):
            print(f"Runs the snapshot caught in progress, closed as cancelled: {self.results['runs_closed']}")
        connections = self.results.get("connections", {})
        print(
            "Connections: "
            + ", ".join(f"{k}={'ok' if v.get('ok') else v.get('message')}" for k, v in connections.items())
        )
        print("\nTimes\n" + self.timer.table())
        secrets_dir = self.cfg.path(self.cfg.secrets_dir)
        print(
            f"\nAPI          http://127.0.0.1:{self.cfg.ports['API_PORT']}  (health {self.results.get('api_health')})\n"
            f"iTop console http://127.0.0.1:{self.cfg.ports['ITOP_PORT']}  user admin, password in "
            f"{secrets_dir / 'itop_admin_password'}\n"
            f"Slack        {'on (profile slack)' if self.slack else 'off (SLACK_BOT_TOKEN, SLACK_APP_TOKEN or SLACK_DEFAULT_CHANNEL missing)'}\n"  # noqa: E501
            "Front        cd ~/hermes-front && npm start, then open http://localhost:4200"
        )
        if problems:
            print("\n✖ the import finished with problems:", file=sys.stderr)
            for problem in problems:
                print("  - " + problem, file=sys.stderr)
        else:
            print("\n✔ import complete: the data matches the kit")


PROBES_SNIPPET = """
import json, httpx
from core.config import Settings
from core.connections.probes import Probes
settings = Settings()
with httpx.Client() as http:
    probes = Probes(settings, http)
    result = {}
    for name in ("itop", "firebase", "deepseek"):
        r = probes.get(name)()
        result[name] = {"ok": r.ok, "message": r.message, "latency_ms": r.latency_ms}
print(json.dumps(result))
"""

LLM_CHECK_SNIPPET = """
import json, time
from core.config import Settings
from core.db.session import make_session_factory
from core.ingestion.settings import get_setting
from core.llm.client import LlmClient
from core.llm.tools import make_tool
settings = Settings()
with make_session_factory(settings)() as session:
    models = {"judge": str(get_setting(session, "judge_model")), "analysts": str(get_setting(session, "analyst_model"))}
tool = make_tool({"type": "function", "function": {"name": "report_status", "strict": True,
    "description": "Report the result of the connection test.",
    "parameters": {"type": "object", "properties": {"status": {"type": "string", "enum": ["ok"]}},
                   "required": ["status"], "additionalProperties": False}}})
messages = [{"role": "system", "content": "Prueba de conexión: llama a report_status con status ok."},
            {"role": "user", "content": "¿Funciona la conexión?"}]
for role, model in models.items():
    started = time.monotonic()
    try:
        call = LlmClient.from_settings(settings, role).call_tool(
            model=model, messages=messages, tools=[tool], force_tool="report_status")
        print(json.dumps({"role": role, "model": model, "response_model": call.response_model,
                          "ok": call.arguments == {"status": "ok"}, "input_tokens": call.usage.input,
                          "output_tokens": call.usage.output, "seconds": round(time.monotonic() - started, 1)}))
    except Exception as exc:
        print(json.dumps({"role": role, "model": model, "ok": False, "error": type(exc).__name__,
                          "detail": str(exc)[:160]}))
"""


def http_status(url: str, timeout: float = 10.0) -> int | None:
    request = urllib.request.Request(url, method="GET")  # noqa: S310 - fixed http://127.0.0.1 URLs
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)
    except (urllib.error.URLError, OSError):
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any) -> None:
        return None


def do_import(kit: Path) -> int:
    manifest = load_manifest(kit)
    cfg = ImportConfig.from_env(kit.resolve(), os.environ)
    importer = Importer(cfg, manifest)
    try:
        with importer.timer.step("check the kit, this checkout and this machine"):
            importer.preflight()
        with importer.timer.step("write this machine's secrets"):
            importer.write_env(itop_token="")
        importer.itop()
        importer.hermes_restore()
        with importer.timer.step("verify the restored data against the manifest"):
            problems = importer.verify_data()
        if problems:
            # The API, the workers and Slack stay off: they would write to iTop or notify from a copy that failed.
            importer.summary(problems)
            print("\n✖ the restored data does not match the kit: the API, the workers and Slack were not started",
                  file=sys.stderr)  # fmt: skip
            return 1
        importer.start()
        with importer.timer.step("check the API, iTop and the connections"):
            problems += importer.checks()
    except StepError as error:
        print(f"\n✖ {error}", file=sys.stderr)
        print("\nTimes\n" + importer.timer.table(), file=sys.stderr)
        return 1
    importer.summary(problems)
    return 1 if problems else 0


def llm_check() -> int:
    cfg = ImportConfig.from_env(Path(), os.environ)
    importer = Importer(cfg, {"settings": {}})
    result = run(importer.hermes("exec", "-T", "workers", "python", "-c", LLM_CHECK_SNIPPET), capture=True)
    lines = [json.loads(line) for line in result.stdout.decode().splitlines() if line.startswith("{")]
    for line in lines:
        print(json.dumps(line, ensure_ascii=False))
    return 0 if lines and all(line.get("ok") for line in lines) else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    pre = commands.add_parser("preflight-export", help="check the live stacks before make demo-export dumps them")
    exp = commands.add_parser("export", help="build the kit from the raw dumps of make backup and make itop-backup")
    exp.add_argument("--raw", type=Path, required=True)
    exp.add_argument("--out", type=Path, required=True)
    exp.add_argument("--front", type=Path, default=Path(os.environ.get("FRONT_DIR", ROOT.parent / "hermes-front")))
    exp.add_argument("--guide", type=Path, default=Path(os.environ.get("DEMO_GUIDE", DEFAULT_GUIDE)))
    for sub in (pre, exp):
        sub.add_argument("--hermes-project", default=os.environ.get("HERMES_PROJECT", "hermes"))
        sub.add_argument("--itop-project", default=os.environ.get("ITOP_PROJECT", "hermes-itop"))
    imp = commands.add_parser("import", help="fresh stacks with this machine's secrets, then the kit restored")
    imp.add_argument("--kit", type=Path, required=True)
    commands.add_parser("llm-check", help="one strict tool call per DeepSeek model from the workers container")
    args = parser.parse_args(argv)
    if args.command == "preflight-export":
        return preflight_export(args.hermes_project, args.itop_project)
    if args.command == "export":
        out_dir = args.out if args.out.is_absolute() else ROOT / args.out
        return export(
            args.raw,
            out_dir,
            hermes_project=args.hermes_project,
            itop_project=args.itop_project,
            front=args.front,
            guide=args.guide,
        )
    if args.command == "import":
        return do_import(args.kit)
    return llm_check()


if __name__ == "__main__":
    sys.exit(main())
