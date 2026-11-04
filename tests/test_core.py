import csv
import io
import json

from iocforge.cli import main
from iocforge.core import export_csv, export_json, export_stix, extract


def test_refanged_and_dedup():
    data = "hxxps://Evil[.]example/path and hxxps://Evil[.]example/path and bad[.]example"
    results = extract(data)
    assert {tuple(x.values()) for x in results} == {("url", "https://evil.example/path"), ("domain", "bad.example")}


def test_ip_validation():
    assert {x["value"] for x in extract("8.8.8.8 999.999.999.999 192.168.1.1") if x["type"] == "ipv4"} == {"8.8.8.8"}
    assert any(x["value"] == "192.168.1.1" for x in extract("192.168.1.1", include_private=True))


def test_hashes():
    values = ["a" * 32, "b" * 40, "c" * 64]
    result = extract(" ".join(values))
    assert {x["type"] for x in result} == {"md5", "sha1", "sha256"}


def test_exporters():
    items = extract("example.org 8.8.8.8")
    assert json.loads(export_json(items))["count"] == 2
    assert len(list(csv.DictReader(io.StringIO(export_csv(items))))) == 2
    stix = json.loads(export_stix(items))
    assert stix["type"] == "bundle" and len(stix["objects"]) == 2


def test_cli(tmp_path):
    source = tmp_path / "sample.txt"
    target = tmp_path / "out.json"
    source.write_text("malicious.example", encoding="utf-8")
    assert main(["extract", str(source), "--output", str(target)]) == 0
    assert json.loads(target.read_text())["count"] == 1


def test_cli_missing_file(tmp_path):
    assert main(["extract", str(tmp_path / "missing.txt")]) == 1


def test_url_does_not_duplicate_host():
    items = extract("https://example.com/path")
    assert items == [{"type": "url", "value": "https://example.com/path"}]
