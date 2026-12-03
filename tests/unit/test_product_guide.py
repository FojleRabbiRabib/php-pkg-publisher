# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Fojle Rabbi (Rabib)
"""`docs/product-repos.md` against the code it describes: the package names and fields, the tag
forms, the signing identity, the limits and the retry schedule, so a change in the code that the
guide does not follow fails here.
"""

from __future__ import annotations

import dataclasses
import inspect
import re
from pathlib import Path
from typing import Final

import pytest

from publisher import admit, cache, config, feed, metadata, verify

ROOT: Final = Path(__file__).resolve().parents[2]
DOC: Final = ROOT / "docs" / "product-repos.md"
TEXT: Final = DOC.read_text(encoding="utf-8")
FLAT: Final = " ".join(TEXT.split())
EXAMPLE: Final = config.Product(
    repo="example-php",
    extension="example",
    php=("8.3",),
    arch=("amd64", "arm64"),
    ts=("nts",),
    exclude=(),
)
TAG: Final = "v1.2.3"
MIB: Final = 1024 * 1024
HOUR: Final = 3600


def test_the_guide_names_every_package_the_verifier_expects() -> None:
    packages = verify.expected_packages(EXAMPLE, TAG)
    assert len(packages) == 3 * len(EXAMPLE.php) * len(EXAMPLE.arch)
    for package in packages:
        assert f"`{package.name}`" in TEXT, package.name
    assert f"`{packages[0].name}{verify.BUNDLE_SUFFIX}`" in TEXT


def test_the_guide_gives_the_fields_inside_each_package() -> None:
    by_layout = {p.layout: p for p in verify.expected_packages(EXAMPLE, TAG) if p.arch == "amd64"}
    deb = by_layout["deb"]
    for field in (
        f"`Package: {deb.package}`",
        f"`Version: {deb.version}`",
        f"`Architecture: {deb.machine}`",
    ):
        assert field in TEXT, field
    for layout in ("base", "versioned"):
        rpm = by_layout[layout]
        row = (
            f"name `{rpm.package}`, version `{rpm.version}`, release `{rpm.release}`, "
            f"arch `{rpm.machine}`, epoch 0"
        )
        assert row in TEXT, layout


def test_the_guide_states_the_signing_identity_the_verifier_pins() -> None:
    assert f"`{verify.identity(EXAMPLE.repo, TAG)}`" in FLAT
    assert f"`{verify.OIDC_ISSUER}`" in TEXT
    assert f"`{verify.WORKFLOW_PATH}`" in TEXT
    assert f"`{feed.GITHUB_OWNER}`" in TEXT
    assert f"`{verify.SUMS_NAME}`" in TEXT


@pytest.mark.parametrize(
    ("tag", "final", "listed"),
    [
        ("v1.2.3", True, True),
        ("v1.2.3-rc1", False, True),
        ("v1.2.3-rc.1", False, False),
        ("1.2.3", False, False),
        ("v1.2", False, False),
    ],
)
def test_the_tag_examples_in_the_guide_are_read_as_it_says(
    tag: str, final: bool, listed: bool
) -> None:
    assert f"`{tag}`" in TEXT
    assert bool(config.FINAL_TAG.fullmatch(tag)) is final
    assert bool(config.RELEASE_TAG.fullmatch(tag)) is listed


def test_no_host_admits_a_product_prerelease_as_the_guide_says() -> None:
    assert "no host serves product pre-releases today" in FLAT
    for function in (admit.Admitter.__init__, metadata.select):
        default = inspect.signature(function).parameters["kinds"].default
        assert default == admit.FINAL_ONLY, function
    # only the admit stage itself may name the setting that would let pre-releases in
    for module in sorted((ROOT / "publisher").glob("*.py")):
        if module.name != "admit.py":
            assert "ALL_KINDS" not in module.read_text(encoding="utf-8"), module.name


def test_the_guide_lists_the_values_the_product_list_accepts() -> None:
    for php in config.PHP_VERSIONS:
        assert f'`"{php}"`' in TEXT, php
    for arch in config.ARCHITECTURES:
        assert f"`{arch}`" in TEXT, arch
    with pytest.raises(verify.Unsupported):
        verify.expected_packages(dataclasses.replace(EXAMPLE, ts=("zts",)), TAG)


def test_a_plain_ts_value_is_refused_as_the_guide_says(tmp_path: Path) -> None:
    assert "`[nts]`, a one-item list (a plain `ts: nts` is refused)" in TEXT
    listed = tmp_path / "products.yml"
    entry = 'products:\n  - {repo: example-php, extension: example, php: ["8.3"], arch: [amd64], '
    listed.write_text(entry + "ts: [nts]}\n", encoding="utf-8")
    assert config.load_products(listed).products[0].ts == ("nts",)
    listed.write_text(entry + "ts: nts}\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="expected a list"):
        config.load_products(listed)


def test_the_name_limits_in_the_guide_are_the_ones_the_code_applies() -> None:
    assert config.REPO_NAME.fullmatch("a" * 100) and not config.REPO_NAME.fullmatch("a" * 101)
    assert not config.REPO_NAME.fullmatch("example.")
    assert config.EXTENSION_NAME.fullmatch("e" * 32)
    assert not config.EXTENSION_NAME.fullmatch("e" * 33)
    assert feed.ASSET_NAME.fullmatch("a" * 128) and not feed.ASSET_NAME.fullmatch("a" * 129)
    assert "at most 100 characters" in TEXT
    assert "up to 31 lower-case letters or digits" in TEXT
    assert "at most 128 characters" in TEXT


def test_the_size_limits_in_the_guide_are_the_ones_the_code_applies() -> None:
    assert cache.MAX_ASSET_BYTES == 512 * MIB
    assert verify.MAX_SMALL_FILE_BYTES == MIB
    assert "at most 512 MiB" in TEXT
    assert TEXT.count("at most 1 MiB") == 2


def test_the_retry_schedule_in_the_guide_is_the_one_the_admit_stage_uses() -> None:
    assert admit.BACKOFF_SECONDS == (HOUR, 6 * HOUR, 24 * HOUR)
    assert admit.QUARANTINE_ATTEMPTS == 5
    assert admit.QUARANTINE_AGE_SECONDS == 3 * 24 * HOUR
    assert "after 1 hour, 6 hours and then daily" in FLAT
    assert "After 5 attempts over 3 days it is quarantined" in FLAT


def test_the_webhook_settings_match_the_receiver() -> None:
    receiver = (ROOT / "web" / "sync.php").read_text(encoding="utf-8")
    htaccess = (ROOT / "web" / "docroot.htaccess").read_text(encoding="utf-8")
    assert "RewriteRule ^hooks/sync$ sync.php [L]" in htaccess
    assert "`https://pkg.rabib.me/hooks/sync`" in TEXT
    assert "=== 'published'" in receiver
    assert "Only the `published` action starts a check" in TEXT


def test_the_guide_carries_no_fingerprint_and_no_host_detail() -> None:
    assert not re.search(r"\b[0-9A-F]{40}\b", TEXT)
    assert not re.search(r"\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b", TEXT)
    hosts = set(re.findall(r"https://([a-z0-9.-]+)", TEXT))
    assert hosts <= {"pkg.rabib.me", "github.com", "token.actions.githubusercontent.com"}
