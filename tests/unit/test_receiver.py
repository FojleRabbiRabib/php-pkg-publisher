# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Fojle Rabbi (Rabib)
"""The webhook receiver, run through a PHP harness: one fixed status per rule, nothing else."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from publisher.status import Repeats, read_repeats

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "tests" / "php" / "harness.php"
SECRET = "a-shared-secret-of-enough-length"  # noqa: S105
GUID = "11111111-2222-3333-4444-555555555555"
NOW = 1_800_000_000
BODY = json.dumps({"action": "published", "release": {"tag_name": "v1.0.0"}})

pytestmark = pytest.mark.skipif(shutil.which("php") is None, reason="needs the php command")


def _sign(body: str, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


class World:
    def __init__(self, root: Path) -> None:
        self.nudge_dir = root / "nudge"
        self.secret_file = root / "secret"
        self.secret_file.write_text(SECRET + "\n", encoding="utf-8")
        self.nudge_dir.mkdir()

    @property
    def nudge(self) -> Path:
        return self.nudge_dir / "sync"

    def post(self, **changes: Any) -> int:
        return self.answer(**changes)[0]

    def answer(self, **changes: Any) -> tuple[int, list[str]]:
        """The status and the reason codes the receiver reported for one request."""
        body = changes.get("body", BODY)
        case: dict[str, Any] = {
            "nudge_dir": str(self.nudge_dir),
            "secret_file": str(self.secret_file),
            "method": "POST",
            "address": "198.51.100.9",
            "content_length": str(len(body.encode())),
            "signature": _sign(body),
            "event": "release",
            "delivery": GUID,
            "body": body,
            "now": NOW,
        }
        case.update(changes)
        out = subprocess.run(  # noqa: S603
            [str(shutil.which("php")), str(HARNESS)],
            input=json.dumps(case),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
            env={"PATH": os.environ["PATH"]},
        )
        assert out.stderr == ""
        result = json.loads(out.stdout)
        return int(result["status"]), list(result["reasons"])


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def test_a_signed_published_release_touches_the_nudge(world: World) -> None:
    assert world.post() == 202
    assert world.nudge.is_file()


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE", "HEAD", "", "post"])
def test_only_post_is_accepted(world: World, method: str) -> None:
    assert world.post(method=method) == 405
    assert not world.nudge.exists()


@pytest.mark.parametrize(
    "signature",
    [
        None,
        "",
        "sha256=",
        "sha1=" + "0" * 40,
        "sha256=" + "0" * 64,
        "sha256=" + "A" * 64,
        _sign(BODY).upper(),
        _sign(BODY) + "0",
        _sign(BODY, "another-secret-of-enough-length"),
        _sign(BODY + " "),
    ],
)
def test_a_bad_signature_is_401_and_changes_nothing(world: World, signature: str | None) -> None:
    assert world.post(signature=signature) == 401
    assert not world.nudge.exists()
    assert not (world.nudge_dir / "guid").exists() or not list((world.nudge_dir / "guid").iterdir())


def test_authentication_comes_before_the_event(world: World) -> None:
    assert world.post(event="ping", signature=None) == 401


@pytest.mark.parametrize("event", ["ping", "push", "issues", "Release", None, ""])
def test_other_events_are_answered_and_ignored(world: World, event: str | None) -> None:
    assert world.post(event=event) == 200
    assert not world.nudge.exists()


@pytest.mark.parametrize("action", ["created", "edited", "prereleased", "released", "", None])
def test_only_the_published_action_nudges(world: World, action: str | None) -> None:
    body = json.dumps({"action": action})
    assert world.post(body=body, signature=_sign(body)) == 200
    assert not world.nudge.exists()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("not json", 400),
        ("", 400),
        ("[]", 200),
        ('"published"', 400),
        ("123", 400),
        ("[" * 40, 400),
    ],
)
def test_a_signed_body_that_is_not_a_payload_gets_its_exact_status(
    world: World, body: str, expected: int
) -> None:
    assert world.post(body=body, signature=_sign(body)) == expected
    assert not world.nudge.exists()


def test_unparseable_signed_json_is_400(world: World) -> None:
    assert world.post(body="{oops", signature=_sign("{oops")) == 400


@pytest.mark.parametrize("length", [None, "", "abc", "-1", "1.5", "1048577", "99999999999", " 5"])
def test_content_length_must_be_present_and_within_the_cap(
    world: World, length: str | None
) -> None:
    assert world.post(content_length=length) == 413
    assert not world.nudge.exists()


def test_a_body_over_the_cap_is_413_even_with_a_small_declared_length(world: World) -> None:
    body = "x" * (1048576 + 10)
    assert world.post(body=body, signature=_sign(body), content_length="10") == 413


def test_a_body_exactly_at_the_cap_is_read(world: World) -> None:
    padding = "x" * (1048576 - len(BODY) - 20)
    body = json.dumps({"action": "published", "pad": padding})
    body = body + " " * (1048576 - len(body))
    assert len(body) == 1048576
    assert world.post(body=body, signature=_sign(body), content_length="1048576") == 202


@pytest.mark.parametrize("delivery", [None, "", "short", "g" * 36, GUID + "0", "../" + GUID[3:]])
def test_a_published_release_needs_a_guid_shaped_delivery_id(
    world: World, delivery: str | None
) -> None:
    assert world.post(delivery=delivery) == 400
    assert not world.nudge.exists()


def test_a_repeated_delivery_is_answered_200_and_nudges_only_once(world: World) -> None:
    assert world.post() == 202
    world.nudge.unlink()
    assert world.post(now=NOW + 30) == 200
    assert world.post(delivery=GUID.upper(), now=NOW + 60) == 200
    assert not world.nudge.exists()


def test_a_redelivery_after_the_window_nudges_again(world: World) -> None:
    assert world.post() == 202
    world.nudge.unlink()
    assert world.post(now=NOW + 121) == 202
    assert world.nudge.is_file()


def test_a_new_delivery_is_not_a_duplicate(world: World) -> None:
    assert world.post() == 202
    assert world.post(delivery=GUID[:-1] + "6", now=NOW + 1) == 202


def _counter(world: World) -> Path:
    return world.nudge_dir / "duplicates"


def test_a_repeated_delivery_is_counted_with_the_time_of_the_last_one(world: World) -> None:
    assert world.answer() == (202, [])
    assert not _counter(world).exists()
    world.nudge.unlink()
    assert world.answer(now=NOW + 30) == (200, [])
    assert _counter(world).read_text(encoding="utf-8") == "000000001 001800000030"
    assert world.answer(delivery=GUID.upper(), now=NOW + 60) == (200, [])
    assert _counter(world).read_text(encoding="utf-8") == "000000002 001800000060"


def test_the_status_view_reads_the_count_the_receiver_wrote(world: World) -> None:
    assert world.post() == 202
    assert world.post(now=NOW + 30) == 200
    assert world.post(now=NOW + 60) == 200
    assert read_repeats(_counter(world)) == Repeats(count=2, last=float(NOW + 60))


def test_only_a_repeat_is_counted(world: World) -> None:
    assert world.post() == 202
    assert world.post(delivery=GUID[:-1] + "6", now=NOW + 1) == 202
    assert world.post(event="ping", now=NOW + 2) == 200
    assert world.post(signature="sha256=" + "0" * 64, now=NOW + 3) == 401
    assert world.post(method="GET", now=NOW + 4) == 405
    assert world.post(now=NOW + 121) == 202  # the same id after the window is a new delivery
    assert not _counter(world).exists()


def test_the_count_is_readable_by_the_publisher_whatever_the_web_servers_umask(
    world: World,
) -> None:
    before = os.umask(0o077)  # a PHP process that makes files for its owner alone
    try:
        assert world.post() == 202
        assert world.post(now=NOW + 1) == 200
    finally:
        os.umask(before)
    assert _counter(world).stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("blocker", ["directory", "link"])
def test_a_count_that_cannot_be_kept_never_changes_the_answer(world: World, blocker: str) -> None:
    if blocker == "directory":
        _counter(world).mkdir()
    else:
        _counter(world).symlink_to(world.nudge_dir / "elsewhere")
    assert world.post() == 202
    world.nudge.unlink()
    assert world.answer(now=NOW + 30) == (200, [])
    assert not world.nudge.exists()
    assert not (world.nudge_dir / "elsewhere").exists()  # nothing was made through the link


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("junk", "000000001 001800000030"),
        ("", "000000001 001800000030"),
        ("7 5", "000000008 001800000030"),
        ("000000007 001800000001", "000000008 001800000030"),
        ("999999999 5", "999999999 001800000030"),
        ("x" * 200, "000000001 001800000030"),
    ],
)
def test_the_count_starts_again_from_junk_and_stops_at_its_cap(
    world: World, before: str, after: str
) -> None:
    assert world.post() == 202
    _counter(world).write_text(before, encoding="utf-8")
    assert world.answer(now=NOW + 30) == (200, [])
    assert _counter(world).read_text(encoding="utf-8") == after  # junk longer than a line is cut


def test_an_existing_nudge_is_success(world: World) -> None:
    world.nudge.write_text("", encoding="utf-8")
    assert world.post() == 202


def test_a_failed_nudge_is_not_remembered_so_the_redelivery_works(world: World) -> None:
    world.nudge.mkdir()  # cannot be opened as a file
    assert world.post() == 500
    world.nudge.rmdir()
    assert world.post(now=NOW + 5) == 202


@pytest.mark.parametrize("content", [None, "", "short\n", "x" * 15])
def test_a_missing_or_weak_secret_is_a_500(world: World, content: str | None) -> None:
    if content is None:
        world.secret_file.unlink()
    else:
        world.secret_file.write_text(content, encoding="utf-8")
    assert world.post() == 500
    assert not world.nudge.exists()


def test_a_secret_without_a_trailing_newline_works(world: World) -> None:
    world.secret_file.write_text(SECRET, encoding="utf-8")
    assert world.post() == 202


def test_an_address_over_the_limit_is_429_before_anything_else(world: World) -> None:
    for i in range(20):
        assert world.post(signature=None, now=NOW + i) == 401
    assert world.post(signature=None, now=NOW + 21) == 429
    assert world.post(now=NOW + 22) == 429  # even a good request
    assert not world.nudge.exists()
    assert world.post(address="203.0.113.5", now=NOW + 22) == 202  # another address


def test_the_limit_resets_after_the_window(world: World) -> None:
    for _ in range(21):
        world.post(signature=None)
    assert world.post(signature=None, now=NOW + 59) == 429
    assert world.post(signature=None, now=NOW + 60) == 401


def test_a_get_is_not_counted(world: World) -> None:
    for _ in range(25):
        assert world.post(method="GET") == 405
    assert world.post() == 202


def test_a_full_throttle_table_stops_recording_but_still_authenticates(world: World) -> None:
    thr = world.nudge_dir / "thr"
    thr.mkdir()
    for i in range(1001):
        (thr / f"{i:064x}").write_text("0 1", encoding="utf-8")
    now = max(p.stat().st_mtime for p in thr.iterdir())
    for _ in range(25):
        assert world.post(signature=None, now=int(now)) == 401
    assert len(list(thr.iterdir())) == 1001
    assert world.post(now=int(now)) == 202


def test_a_full_guid_table_answers_429_without_writing(world: World) -> None:
    guid = world.nudge_dir / "guid"
    guid.mkdir()
    for i in range(1001):
        (guid / f"{i:064x}").write_text("", encoding="utf-8")
    now = int(max(p.stat().st_mtime for p in guid.iterdir()))
    assert world.post(now=now) == 429
    assert not world.nudge.exists()
    assert len(list(guid.iterdir())) == 1001


def test_old_entries_are_removed_twenty_at_a_time(world: World) -> None:
    for name, window in (("thr", 60), ("guid", 120)):
        directory = world.nudge_dir / name
        directory.mkdir()
        for i in range(30):
            entry = directory / f"{i:064x}"
            entry.write_text("", encoding="utf-8")
            os.utime(entry, (NOW - window - 1, NOW - window - 1))
    world.post(method="GET")
    assert world.post(signature=None) == 401
    for name in ("thr", "guid"):
        left = [p for p in (world.nudge_dir / name).iterdir() if p.stat().st_mtime < NOW - 59]
        assert len(left) == 10


def test_a_missing_nudge_directory_is_a_500_and_is_not_created(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.nudge_dir.rmdir()
    assert world.post() == 500
    assert not world.nudge_dir.exists()


def test_an_existing_nudge_that_cannot_be_opened_is_still_success(world: World) -> None:
    world.nudge.write_text("", encoding="utf-8")
    world.nudge.chmod(0)  # the publisher may have re-created it as its own, mode 0600
    try:
        assert world.post() == 202
    finally:
        world.nudge.chmod(0o600)


def test_a_nudge_that_is_a_link_is_not_success(world: World) -> None:
    world.nudge.symlink_to(world.nudge_dir / "elsewhere")
    assert world.post() == 500
    assert not (world.nudge_dir / "elsewhere").exists()  # nothing was created through the link


def test_a_missing_nudge_directory_reports_its_reason(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.nudge_dir.rmdir()
    assert world.answer() == (500, ["nudge-directory-missing"])


@pytest.mark.parametrize("content", [None, "", "short\n"])
def test_an_unusable_secret_reports_its_reason(world: World, content: str | None) -> None:
    if content is None:
        world.secret_file.unlink()
    else:
        world.secret_file.write_text(content, encoding="utf-8")
    assert world.answer() == (500, ["secret-unusable"])


@pytest.mark.parametrize("blocker", ["directory", "link"])
def test_a_nudge_that_cannot_be_made_reports_its_reason(world: World, blocker: str) -> None:
    if blocker == "directory":
        world.nudge.mkdir()
    else:
        world.nudge.symlink_to(world.nudge_dir / "elsewhere")
    assert world.answer() == (500, ["nudge-failed"])


def test_a_nudge_taken_by_the_publisher_mid_delivery_is_made_again(world: World) -> None:
    # The create fails as if the nudge existed, then the nudge is gone: the receiver must not 500.
    assert world.answer(fail_creates=1) == (202, [])
    assert world.nudge.is_file()


def test_a_second_failed_create_with_no_nudge_is_a_real_fault(world: World) -> None:
    assert world.answer(fail_creates=2) == (500, ["nudge-failed"])
    assert not world.nudge.exists()


def test_a_guid_table_that_cannot_be_made_reports_its_reason(world: World) -> None:
    (world.nudge_dir / "guid").write_text("in the way", encoding="utf-8")
    assert world.answer() == (500, ["guid-directory-unusable"])


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({}, 202),
        ({"method": "GET"}, 405),
        ({"signature": "sha256=" + "0" * 64}, 401),
        ({"event": "ping"}, 200),
        ({"content_length": "99999999"}, 413),
        ({"delivery": "short"}, 400),
    ],
)
def test_an_answer_that_is_not_a_500_reports_nothing(
    world: World, changes: dict[str, Any], status: int
) -> None:
    assert world.answer(**changes) == (status, [])


def test_whatever_the_handler_throws_is_a_500_that_names_only_the_class(world: World) -> None:
    status, reasons = world.answer(read_error=True)
    assert (status, reasons) == (500, ["internal-error RuntimeException"])
    assert not world.nudge.exists()


# --- the real file behind the PHP built-in server ----------------------------------------------


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _settings_php(nudge_dir: object, secret_file: object) -> str:
    """The settings file the receiver reads beside itself, with the two values as given."""
    return (
        "<?php\ndeclare(strict_types=1);\nreturn ["
        f"'nudge_dir' => {nudge_dir}, 'secret_file' => {secret_file}];\n"
    )


@contextlib.contextmanager
def _serving(
    tmp_path: Path,
    *,
    settings: str | None = None,
    prepare: Callable[[Path], None] | None = None,
    php_options: tuple[str, ...] = (),
    edits: tuple[tuple[str, str], ...] = (),
) -> Iterator[tuple[str, World, Path]]:
    """The real file behind PHP's built-in server; also the path of the file its stderr goes to.

    `settings` is the text of `sync-settings.php` (the right paths when left out); `prepare` is
    called with the docroot before the server starts; `edits` are (old, new) source replacements,
    for provoking what a test cannot reach otherwise.
    """
    world = World(tmp_path)
    patched = (ROOT / "web" / "sync.php").read_text(encoding="utf-8")
    for old, new in edits:
        assert old in patched
        patched = patched.replace(old, new, 1)
    docroot = tmp_path / "docroot"
    docroot.mkdir()
    (docroot / "sync.php").write_text(patched, encoding="utf-8")
    (docroot / "sync-settings.php").write_text(
        settings or _settings_php(repr(str(world.nudge_dir)), repr(str(world.secret_file))),
        encoding="utf-8",
    )
    if prepare is not None:
        prepare(docroot)
    log = tmp_path / "server.log"
    port = _free_port()
    with log.open("wb") as errors:
        process = subprocess.Popen(  # noqa: S603
            [
                str(shutil.which("php")),
                *php_options,
                "-S",
                f"127.0.0.1:{port}",
                "-t",
                str(docroot),
            ],
            stdout=subprocess.DEVNULL,
            stderr=errors,
            env={"PATH": os.environ["PATH"]},
        )
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    time.sleep(0.05)
            yield f"http://127.0.0.1:{port}/sync.php", world, log
        finally:
            process.terminate()
            process.wait(timeout=10)


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[str, World]]:
    with _serving(tmp_path) as (url, world, _):
        yield url, world


def _send(
    url: str, body: str = BODY, *, method: str = "POST", **headers: str
) -> tuple[int, dict[str, str], bytes]:
    base = {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": _sign(body),
        "X-GitHub-Event": "release",
        "X-GitHub-Delivery": GUID,
    }
    base.update({key.replace("_", "-"): value for key, value in headers.items()})
    request = urllib.request.Request(  # noqa: S310
        url, data=body.encode() if method == "POST" else None, headers=base, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:  # noqa: S310
            return reply.status, dict(reply.headers), reply.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, dict(error.headers), error.read()


def test_a_real_delivery_is_202_with_an_empty_body_and_no_php_banner(
    server: tuple[str, World],
) -> None:
    url, world = server
    status, headers, body = _send(url)
    assert (status, body) == (202, b"")
    assert world.nudge.is_file()
    assert "X-Powered-By" not in headers
    assert headers["Cache-Control"] == "no-store"


def test_a_real_error_is_a_bare_500_and_the_log_names_only_the_class(tmp_path: Path) -> None:
    # The secret read throws a ValueError whose message holds a path, which the code did not
    # expect, and the server is started with display_errors on, as a careless host would have it.
    throwing = (
        "$raw = @file_get_contents($this->secretFile, false, null, 0, 4096);",
        "$raw = (static function (): string { "
        "throw new \\ValueError('/nonexistent/secret null bytes'); })();",
    )
    with _serving(
        tmp_path,
        edits=(throwing,),
        php_options=("-d", "display_errors=1", "-d", "log_errors=1"),
    ) as (url, world, log):
        status, headers, body = _send(url)
    assert (status, body) == (500, b"")
    assert headers["Cache-Control"] == "no-store"
    text = log.read_text(encoding="utf-8")
    assert "pkg-hook: internal-error ValueError" in text
    assert "null bytes" not in text
    assert "/nonexistent/secret" not in text
    assert not world.nudge.exists()


def test_a_php_warning_goes_to_the_log_and_never_to_the_client(tmp_path: Path) -> None:
    # The host shows errors and does not log them; the file must turn both around.
    warning = "header_remove('X-Powered-By'); trigger_error('WARNING-TEXT', E_USER_WARNING);"
    with _serving(
        tmp_path,
        php_options=("-d", "display_errors=1", "-d", "log_errors=0"),
        edits=(("header_remove('X-Powered-By');", warning),),
    ) as (url, world, log):
        status, _, body = _send(url)
    assert (status, body) == (202, b"")
    assert world.nudge.is_file()
    assert "WARNING-TEXT" in log.read_text(encoding="utf-8")


def test_a_real_500_writes_its_reason_code_to_the_error_log(tmp_path: Path) -> None:
    with _serving(tmp_path, php_options=("-d", "log_errors=1")) as (url, world, log):
        world.secret_file.unlink()
        status, _, body = _send(url)
    assert (status, body) == (500, b"")
    assert "pkg-hook: secret-unusable" in log.read_text(encoding="utf-8")


def _settings_cases(world_dir: str) -> dict[str, str]:
    good_secret = repr(world_dir + "/secret")
    good_nudge = repr(world_dir + "/nudge")
    returned = f"return ['nudge_dir' => {good_nudge}, 'secret_file' => {good_secret}];\n"
    return {
        "an extra key": (
            "<?php return ['nudge_dir' => "
            + good_nudge
            + ", 'secret_file' => "
            + good_secret
            + ", "
            "'extra' => '/x'];"
        ),
        "a missing key": "<?php return ['nudge_dir' => " + good_nudge + "];",
        "a relative path": _settings_php("'nudge'", good_secret),
        "a parent segment": _settings_php(repr(world_dir + "/../nudge"), good_secret),
        "a dot segment": _settings_php(repr(world_dir + "/./nudge"), good_secret),
        "a trailing slash": _settings_php(repr(world_dir + "/nudge/"), good_secret),
        "an empty segment": _settings_php(repr(world_dir + "//nudge"), good_secret),
        "a null byte": _settings_php(good_nudge, '"/etc/secret\\0x"'),
        "a space": _settings_php(repr(world_dir + "/a b"), good_secret),
        "a path over 200 bytes": _settings_php(repr("/" + "a" * 200), good_secret),
        "a number for a path": _settings_php(good_nudge, "42"),
        # no `declare` here: it must be the first statement, and printing before it is a compile
        # error that PHP reports itself, which is not what these cases test
        "a blank line before the tag": "\n<?php " + returned,
        "a byte order mark before the tag": "﻿<?php " + returned,
        "an echo in the file": "<?php echo 'x'; " + returned,
        "not an array": "<?php return 'sync';",
        "a syntax error": "<?php return [;",
        "no return value": "<?php $x = 1;",
    }


@pytest.mark.parametrize("name", list(_settings_cases("/x")))
@pytest.mark.parametrize("method", ["POST", "GET"])
def test_an_unusable_settings_file_is_a_bare_500_that_names_only_its_reason(
    tmp_path: Path, name: str, method: str
) -> None:
    with _serving(
        tmp_path, settings=_settings_cases(str(tmp_path))[name], php_options=("-d", "log_errors=1")
    ) as (url, world, log):
        status, headers, body = _send(url, method=method)
    assert (status, body) == (500, b"")
    assert headers["Cache-Control"] == "no-store"
    text = log.read_text(encoding="utf-8")
    assert text.count("pkg-hook:") == 1
    assert "pkg-hook: settings-unusable" in text
    assert str(tmp_path) not in text
    assert not world.nudge.exists()


def test_a_missing_settings_file_is_a_500_and_nothing_is_nudged(tmp_path: Path) -> None:
    with _serving(
        tmp_path,
        prepare=lambda docroot: (docroot / "sync-settings.php").unlink(),
        php_options=("-d", "log_errors=1"),
    ) as (url, world, log):
        status, _, body = _send(url)
    assert (status, body) == (500, b"")
    assert "pkg-hook: settings-unusable" in log.read_text(encoding="utf-8")
    assert not world.nudge.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_an_unreadable_settings_file_is_a_500_that_leaves_no_path_in_the_log(
    tmp_path: Path,
) -> None:
    with _serving(
        tmp_path,
        prepare=lambda docroot: (docroot / "sync-settings.php").chmod(0),
        php_options=("-d", "log_errors=1", "-d", "display_errors=1"),
    ) as (url, world, log):
        status, _, body = _send(url)
    assert (status, body) == (500, b"")
    text = log.read_text(encoding="utf-8")
    assert "pkg-hook: settings-unusable" in text
    assert str(tmp_path) not in text
    assert not world.nudge.exists()


def test_a_linked_settings_file_is_refused_even_when_it_is_right(tmp_path: Path) -> None:
    def link(docroot: Path) -> None:
        real = docroot.parent / "elsewhere.php"
        (docroot / "sync-settings.php").rename(real)
        (docroot / "sync-settings.php").symlink_to(real)

    with _serving(tmp_path, prepare=link, php_options=("-d", "log_errors=1")) as (url, world, log):
        status, _, body = _send(url)
    assert (status, body) == (500, b"")
    assert "pkg-hook: settings-unusable" in log.read_text(encoding="utf-8")
    assert not world.nudge.exists()


def test_a_path_with_dots_inside_a_segment_is_accepted(tmp_path: Path) -> None:
    nudge = tmp_path / "a..b" / "nudge.d"
    nudge.mkdir(parents=True)
    settings = _settings_php(repr(str(nudge)), repr(str(tmp_path / "secret")))
    with _serving(tmp_path, settings=settings) as (url, _, _log):
        status, _, _ = _send(url)
    assert status == 202
    assert (nudge / "sync").is_file()


def test_the_nudge_file_the_path_unit_watches_is_the_one_the_receiver_creates() -> None:
    settings = (ROOT / "web" / "sync-settings.php").read_text(encoding="utf-8")
    (nudge_dir,) = re.findall(r"'nudge_dir' => '([^']+)'", settings)
    unit = (ROOT / "deploy" / "systemd" / "php-pkg-publisher.path").read_text(encoding="utf-8")
    (watched,) = re.findall(r"^PathExists=(.+)$", unit, re.MULTILINE)
    # the receiver makes `<nudge_dir>/sync`; the publisher's own setting names the same file
    assert watched == nudge_dir + "/sync"
    source = (ROOT / "web" / "sync.php").read_text(encoding="utf-8")
    assert "$this->nudgeDir . '/sync'" in source


def test_a_real_get_is_405_and_names_post(server: tuple[str, World]) -> None:
    url, _ = server
    status, headers, body = _send(url, method="GET")
    assert (status, headers["Allow"], body) == (405, "POST", b"")


def test_a_real_bad_signature_is_401(server: tuple[str, World]) -> None:
    url, world = server
    status, _, body = _send(url, X_Hub_Signature_256="sha256=" + "0" * 64)
    assert (status, body) == (401, b"")
    assert not world.nudge.exists()


def test_the_throttle_reads_cf_connecting_ip(server: tuple[str, World]) -> None:
    url, _ = server
    for _ in range(20):
        assert _send(url, X_Hub_Signature_256="bad", CF_Connecting_IP="198.51.100.1")[0] == 401
    assert _send(url, CF_Connecting_IP="198.51.100.1")[0] == 429
    assert _send(url, CF_Connecting_IP="198.51.100.2")[0] == 202


def test_a_garbage_cf_connecting_ip_falls_back_to_the_peer(server: tuple[str, World]) -> None:
    url, _ = server
    for _ in range(20):
        assert _send(url, X_Hub_Signature_256="bad", CF_Connecting_IP="not an ip")[0] == 401
    assert _send(url, CF_Connecting_IP="also not an ip")[0] == 429


def test_a_real_oversized_body_is_413(server: tuple[str, World]) -> None:
    url, world = server
    body = "x" * (1048576 + 1)
    status, _, reply_body = _send(url, body, X_Hub_Signature_256=_sign(body))
    assert (status, reply_body) == (413, b"")
    assert not world.nudge.exists()


def test_ipv6_spellings_and_a_whole_64_share_one_throttle(world: World) -> None:
    spellings = [
        "2001:db8::1",
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "2001:db8::0001",
        "2001:db8:0:0:ffff::2",
    ]
    for i in range(20):
        assert world.post(signature=None, address=spellings[i % 5]) == 401
    assert world.post(signature=None, address="2001:db8::9") == 429
    assert world.post(signature=None, address="2001:db8:0:1::1") == 401  # another /64


def test_ipv4_is_throttled_per_address(world: World) -> None:
    for _ in range(20):
        world.post(signature=None, address="198.51.100.7")
    assert world.post(signature=None, address="198.51.100.7") == 429
    assert world.post(signature=None, address="198.51.100.8") == 401


def test_the_real_server_reads_only_the_declared_length(
    server: tuple[str, World],
) -> None:
    url, world = server
    host, port = url.removeprefix("http://").split("/")[0].split(":")
    body = b"x" * (2 * 1048576)
    head = (
        f"POST /sync.php HTTP/1.1\r\nHost: {host}\r\nContent-Length: 10\r\n"
        f"X-Hub-Signature-256: {_sign('x' * 10)}\r\nX-GitHub-Event: release\r\n"
        f"X-GitHub-Delivery: {GUID}\r\nConnection: close\r\n\r\n"
    ).encode()
    with socket.create_connection((host, int(port)), timeout=10) as connection:
        connection.sendall(head + body[:10])
        reply = connection.recv(4096)
    # the 10 bytes read match the signature and are not JSON: a signed bad payload, not a 413
    assert reply.startswith(b"HTTP/1.1 400")
    assert not world.nudge.exists()


def test_a_repeat_in_other_letter_case_is_the_same_delivery(world: World) -> None:
    # the default GUID is all digits, so it cannot show a difference in case
    guid = "abcdef01-2222-3333-4444-5555555555ab"
    assert world.post(delivery=guid) == 202
    world.nudge.unlink()
    assert world.post(delivery=guid.upper(), now=NOW + 5) == 200
    assert not world.nudge.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_the_duplicate_window_is_checked_even_when_the_sweep_could_not_remove_the_entry(
    world: World,
) -> None:
    assert world.post() == 202
    world.nudge.unlink()
    guid_dir = world.nudge_dir / "guid"
    guid_dir.chmod(0o555)  # unlink fails, so the stale entry stays
    try:
        assert world.post(now=NOW + 121) == 202
        assert len(list(guid_dir.iterdir())) == 1
    finally:
        guid_dir.chmod(0o700)


def test_a_signed_body_nested_deeper_than_sixteen_levels_is_400(world: World) -> None:
    body = json.dumps({"action": "published", "x": json.loads("[" * 15 + "]" * 15)})  # 17 levels
    assert world.post(body=body) == 400
    assert not world.nudge.exists()


def test_a_signed_body_nested_sixteen_levels_deep_is_accepted(world: World) -> None:
    body = json.dumps({"action": "published", "x": json.loads("[" * 14 + "]" * 14)})  # 16 levels
    assert world.post(body=body) == 202
