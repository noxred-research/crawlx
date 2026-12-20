#!/usr/bin/env python3
"""Independent offline WARC and WACZ validator (Python standard library only).

This deliberately shares no code, parser or format knowledge with the Rust archive codec in
`crates/crawlx-storage/src/archive`: it re-derives gzip member boundaries, WARC framing, block and
payload digests, HTTP payload extents, ZIP resource fixity, the package manifest, CDXJ lookup keys
and exact member ranges, and page entry points straight from the bytes. It makes no network
requests, executes no content, and bounds every decompression.

    ci/validate-archive.py warc FILE.warc.gz [FILE...]
    ci/validate-archive.py wacz FILE.wacz

Exit 0 prints one JSON summary line on stdout. Exit 1 prints `invalid: <reason>` on stderr.
Exit 2 is a usage error.
"""
import datetime
import hashlib
import json
import re
import sys
import urllib.parse
import zipfile
import zlib

MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_HEAD_BYTES = 64 * 1024

RECORD_ID = re.compile(r"^<urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}>$")
WARC_DATE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z$")
FIELD_NAME = re.compile(r"^[A-Za-z0-9-]+$")
HTTP_STATUS = re.compile(rb"^HTTP/1\.[01] (\d{3})(?: [^\r\n]*)?$")
HTTP_REQUEST = re.compile(rb"^[A-Z]+ [^ \r\n]+ HTTP/1\.[01]$")
NEEDS_TARGET = {"request", "response", "resource", "revisit", "conversion", "continuation"}
NO_PAYLOAD = {"warcinfo", "metadata"}


class Invalid(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def digest_of(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def check_digest(expected, data, what):
    algorithm, sep, value = expected.partition(":")
    require(sep and algorithm.lower() in ("sha256", "sha-256"), f"{what}: unsupported digest algorithm")
    require(value.lower() == hashlib.sha256(data).hexdigest(), f"{what}: digest mismatch")


def parse_date(value, what):
    match = WARC_DATE.match(value)
    require(match, f"{what}: malformed date {value!r}")
    year, month, day, hour, minute, second, fraction = match.groups()
    micros = int((fraction or "0").ljust(9, "0")[:9]) // 1000
    try:
        return datetime.datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), micros
        )
    except ValueError as error:
        raise Invalid(f"{what}: impossible date {value!r}") from error


def gzip_members(data, what):
    """Split a multi-member gzip file into (offset, length, decompressed). CRC and ISIZE are verified."""
    view = memoryview(data)
    position = 0
    members = []
    require(len(view) > 0, f"{what}: empty gzip file")
    while position < len(view):
        require(bytes(view[position : position + 2]) == b"\x1f\x8b", f"{what}: not a gzip member at {position}")
        inflater = zlib.decompressobj(wbits=31)
        try:
            raw = inflater.decompress(view[position:], MAX_MEMBER_BYTES + 1)
        except zlib.error as error:
            raise Invalid(f"{what}: corrupt gzip member at {position}: {error}") from error
        require(len(raw) <= MAX_MEMBER_BYTES and not inflater.unconsumed_tail, f"{what}: member exceeds the bound")
        require(inflater.eof, f"{what}: truncated gzip member at {position}")
        length = len(view) - position - len(inflater.unused_data)
        members.append((position, length, raw))
        position += length
    return members


def parse_record(raw, what):
    """Parse one uncompressed WARC record: (fields, block)."""
    end = raw.find(b"\r\n\r\n")
    require(0 < end <= MAX_HEAD_BYTES, f"{what}: no bounded header terminator")
    lines = raw[:end].split(b"\r\n")
    require(lines[0] in (b"WARC/1.0", b"WARC/1.1"), f"{what}: bad version line")
    fields = {}
    for line in lines[1:]:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError as error:
            raise Invalid(f"{what}: non-UTF-8 header") from error
        name, sep, value = text.partition(": ")
        require(sep and FIELD_NAME.match(name), f"{what}: malformed header line {text!r}")
        require(value and not any(ord(c) < 32 or ord(c) == 127 for c in value), f"{what}: bad value for {name}")
        key = name.lower()
        require(key not in fields, f"{what}: duplicate header {name}")
        fields[key] = value
    require("content-length" in fields and fields["content-length"].isascii() and fields["content-length"].isdigit(),
            f"{what}: missing or malformed Content-Length")
    length = int(fields["content-length"])
    body = raw[end + 4 :]
    require(len(body) == length + 4, f"{what}: Content-Length {length} disagrees with {len(body) - 4} block bytes")
    require(body.endswith(b"\r\n\r\n"), f"{what}: record is not terminated by CRLF CRLF")
    return fields, body[:length]


def http_payload(block, kind, what):
    """Return (payload, status, content_type) for an HTTP request/response block."""
    end = block.find(b"\r\n\r\n")
    require(end >= 0, f"{what}: HTTP message without a header terminator")
    head = block[:end].split(b"\r\n")
    status = None
    if kind == "response":
        match = HTTP_STATUS.match(head[0])
        require(match, f"{what}: bad HTTP status line")
        status = int(match.group(1))
    else:
        require(HTTP_REQUEST.match(head[0]), f"{what}: bad HTTP request line")
    headers = {}
    for line in head[1:]:
        name, sep, value = line.partition(b":")
        require(sep and name == name.strip() and name, f"{what}: bad HTTP header line")
        headers.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1").strip())
    payload = block[end + 4 :]
    require("transfer-encoding" not in headers, f"{what}: transfer-encoded payload is not a normalized capture")
    # 204 and 304 responses may declare the length of a representation they do not carry.
    if kind == "response" and status not in (204, 304) and "content-length" in headers:
        declared = headers["content-length"]
        require(len(set(declared)) == 1 and declared[0].isdigit(), f"{what}: bad HTTP Content-Length")
        require(int(declared[0]) == len(payload), f"{what}: HTTP Content-Length disagrees with payload length")
    content_type = headers.get("content-type", [None])[0]
    return payload, status, content_type


def validate_record(fields, block, what):
    """Check one record in isolation. Returns its independently derived facts."""
    kind = fields.get("warc-type", "")
    require(FIELD_NAME.match(kind), f"{what}: missing or malformed WARC-Type")
    require(RECORD_ID.match(fields.get("warc-record-id", "")), f"{what}: malformed WARC-Record-ID")
    date = parse_date(fields.get("warc-date", ""), what)
    target = fields.get("warc-target-uri")
    if kind == "warcinfo":
        require(target is None, f"{what}: warcinfo carries a target URI")
    if kind in NEEDS_TARGET:
        require(target is not None, f"{what}: {kind} without WARC-Target-URI")
    if target is not None:
        parsed = urllib.parse.urlsplit(target)
        require(parsed.scheme and parsed.netloc, f"{what}: target URI is not absolute")
        require(not any(ord(c) < 32 for c in target), f"{what}: control character in target URI")
    require("warc-block-digest" in fields, f"{what}: missing WARC-Block-Digest")
    check_digest(fields["warc-block-digest"], block, f"{what}: block")
    status = None
    content_type = None
    payload = None
    if kind in NO_PAYLOAD:
        require("warc-payload-digest" not in fields, f"{what}: {kind} has no defined payload")
    elif kind == "revisit":
        require("warc-payload-digest" in fields, f"{what}: revisit without WARC-Payload-Digest")
        require("warc-refers-to" in fields, f"{what}: revisit without WARC-Refers-To")
    elif "warc-segment-number" not in fields:
        if kind in ("request", "response") and block:
            payload, status, content_type = http_payload(block, kind, what)
        else:
            payload = block
        require("warc-payload-digest" in fields, f"{what}: missing WARC-Payload-Digest")
        check_digest(fields["warc-payload-digest"], payload, f"{what}: payload")
    return {
        "type": kind,
        "id": fields["warc-record-id"],
        "date": date,
        "target": target,
        "payload_digest": fields.get("warc-payload-digest"),
        "refers_to": fields.get("warc-refers-to"),
        "status": status,
        "http_content_type": content_type,
        "segmented": "warc-segment-number" in fields,
    }


def validate_warc_bytes(data, what):
    members = []
    for offset, length, raw in gzip_members(data, what):
        label = f"{what}@{offset}"
        fields, block = parse_record(raw, label)
        record = validate_record(fields, block, label)
        record.update(file=what, offset=offset, length=length)
        members.append(record)
    return members


def link_records(records):
    """Cross-record rules over every record that is validated together."""
    by_id = {}
    for record in records:
        require(record["id"] not in by_id, f"duplicate WARC-Record-ID {record['id']}")
        by_id[record["id"]] = record
    for record in records:
        if record["type"] == "revisit":
            baseline = by_id.get(record["refers_to"])
            require(baseline is not None, f"revisit {record['id']} refers to an unavailable record")
            require(
                baseline["payload_digest"] is not None
                and baseline["payload_digest"].lower() == record["payload_digest"].lower(),
                f"revisit {record['id']} payload digest differs from its baseline",
            )


def surt(url):
    parts = urllib.parse.urlsplit(url)
    require(parts.hostname and not parts.username and not parts.password, f"unindexable URL {url!r}")
    key = ",".join(reversed(parts.hostname.lower().split(".")))
    if parts.port is not None:
        key += f":{parts.port}"
    key += ")" + (parts.path or "/").lower()
    if parts.query:
        key += "?" + parts.query.lower()
    return key


def cdx_stamp(date, millis):
    stamp = date.strftime("%Y%m%d%H%M%S")
    return stamp + f"{date.microsecond // 1000:03d}" if millis else stamp


def safe_path(name):
    parts = name.split("/")
    return (
        bool(name)
        and not name.startswith("/")
        and "\\" not in name
        and all(p not in ("", ".", "..") for p in parts)
        and not any(ord(c) < 32 or ord(c) == 127 for c in name)
    )


def validate_index(name, data, members):
    """`members` maps (archive filename, offset) to the independently parsed record."""
    lines = data.splitlines(keepends=True)
    require(all(line.endswith(b"\n") for line in lines), f"{name}: unterminated line")
    require(lines == sorted(lines), f"{name}: lines are not in byte order")
    seen = set()
    for raw in lines:
        try:
            key, stamp, entry_json = raw[:-1].decode("utf-8").split(" ", 2)
            entry = json.loads(entry_json)
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
            raise Invalid(f"{name}: unreadable line") from error
        require(isinstance(entry, dict) and safe_path(str(entry.get("filename"))), f"{name}: bad filename")
        require(
            all(isinstance(entry.get(f), int) and not isinstance(entry.get(f), bool) and entry[f] >= 0
                for f in ("offset", "length")),
            f"{name}: bad range",
        )
        record = members.get((entry["filename"], entry["offset"]))
        require(record is not None, f"{name}: range {entry['filename']}@{entry['offset']} starts no archive member")
        require(entry["length"] == record["length"], f"{name}: range length is not exactly one gzip member")
        require(entry["url"] == record["target"], f"{name}: indexed URL differs from the record target")
        require(key == surt(entry["url"]), f"{name}: lookup key differs from the URL")
        require(stamp.isdigit() and len(stamp) in (14, 17), f"{name}: malformed timestamp")
        require(stamp == cdx_stamp(record["date"], len(stamp) == 17), f"{name}: timestamp differs from WARC-Date")
        require(record["payload_digest"] is None or entry["digest"].lower() == record["payload_digest"].lower(),
                f"{name}: indexed digest differs from the record")
        require(isinstance(entry.get("mime"), str) and entry["mime"], f"{name}: missing mime")
        if record["http_content_type"] and record["type"] == "response":
            media = record["http_content_type"].split(";")[0].strip().lower()
            require(entry["mime"].lower() == media, f"{name}: mime differs from the HTTP Content-Type")
        if record["type"] == "response":
            require(entry["status"] == record["status"], f"{name}: status differs from the HTTP status line")
        else:
            require(entry["status"] == "-" or isinstance(entry["status"], int), f"{name}: bad status")
        require((entry["filename"], entry["offset"]) not in seen, f"{name}: duplicate range")
        seen.add((entry["filename"], entry["offset"]))
    expected = {k for k, r in members.items() if r["type"] != "warcinfo"}
    require(seen == expected, f"{name}: index does not cover exactly the non-warcinfo archive members")
    return len(lines)


def validate_pages(data, records):
    targets = {(r["target"], r["date"]) for r in records if r["target"] is not None}
    count = 0
    for number, raw in enumerate(data.splitlines()):
        try:
            row = json.loads(raw)
        except json.JSONDecodeError as error:
            raise Invalid(f"pages.jsonl line {number + 1} is not JSON") from error
        require(isinstance(row, dict), "pages.jsonl row is not an object")
        if number == 0 and row.get("format") == "json-pages-1.0":
            continue
        require(isinstance(row.get("url"), str) and isinstance(row.get("ts"), str), "page row lacks url or ts")
        require((row["url"], parse_date(row["ts"], "pages.jsonl")) in targets,
                f"page {row['url']} has no archived record")
        count += 1
    return count


def validate_wacz(path):
    try:
        package = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as error:
        raise Invalid(f"not a readable ZIP: {error}") from error
    with package:
        infos = package.infolist()
        names = [info.filename for info in infos]
        require(len(set(names)) == len(names), "duplicate ZIP entry names")
        require(all(safe_path(n) for n in names), "unsafe ZIP entry name")
        require(names[-2:] == ["datapackage.json", "datapackage-digest.json"],
                "manifest and manifest digest are not the final entries")
        for info in infos:
            require(info.compress_type == zipfile.ZIP_STORED, f"{info.filename}: resource is compressed")
            require(not info.flag_bits & 0x1, f"{info.filename}: encrypted entry")
            require(info.extract_version >= 45, f"{info.filename}: not a ZIP64 entry")
        require(package.testzip() is None, "ZIP CRC check failed")
        manifest_bytes = package.read("datapackage.json")
        try:
            manifest = json.loads(manifest_bytes)
            fixity = json.loads(package.read("datapackage-digest.json"))
        except json.JSONDecodeError as error:
            raise Invalid("package metadata is not JSON") from error
        require(fixity.get("path") == "datapackage.json", "manifest digest names another path")
        check_digest(fixity.get("hash", ""), manifest_bytes, "datapackage.json")
        require(manifest.get("profile") == "data-package" and manifest.get("wacz_version") == "1.1.1",
                "unexpected package profile or WACZ version")
        resources = manifest.get("resources")
        require(isinstance(resources, list), "manifest resources missing")
        paths = [r.get("path") for r in resources]
        require(paths == sorted(paths) and len(set(paths)) == len(paths), "resources are unsorted or duplicated")
        require(set(paths) == set(names[:-2]), "manifest does not describe exactly the data entries")
        contents = {}
        for resource in resources:
            data = package.read(resource["path"])
            require(resource.get("name") == resource["path"].rsplit("/", 1)[-1], f"{resource['path']}: wrong name")
            require(resource.get("bytes") == len(data) == package.getinfo(resource["path"]).file_size,
                    f"{resource['path']}: byte count differs")
            check_digest(resource.get("hash", ""), data, resource["path"])
            contents[resource["path"]] = data
        require("pages/pages.jsonl" in contents, "pages/pages.jsonl missing")
        archives = sorted(p for p in contents if p.startswith("archive/"))
        indexes = sorted(p for p in contents if p.startswith("indexes/"))
        require(archives and indexes, "package lacks an archive or index resource")
        records = []
        members = {}
        kinds = {}
        for name in archives:
            require(name.endswith(".warc.gz"), f"{name}: unsupported archive resource")
            parsed = validate_warc_bytes(contents[name], name)
            kinds[name] = [r["type"] for r in parsed]
            for record in parsed:
                members[(name[len("archive/") :], record["offset"])] = record
            records.extend(parsed)
        link_records(records)
        indexed = sum(validate_index(name, contents[name], members) for name in indexes)
        pages = validate_pages(contents["pages/pages.jsonl"], records)
        return {"format": "wacz", "resources": len(resources), "records": kinds, "indexed": indexed, "pages": pages}


def validate_warc_files(paths):
    records = []
    kinds = {}
    for path in paths:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as error:
            raise Invalid(f"cannot read {path}: {error}") from error
        parsed = validate_warc_bytes(data, path)
        kinds[path] = [r["type"] for r in parsed]
        records.extend(parsed)
    link_records(records)
    return {"format": "warc", "records": kinds}


def main(argv):
    if len(argv) < 3 or argv[1] not in ("warc", "wacz") or (argv[1] == "wacz" and len(argv) != 3):
        sys.stderr.write(__doc__)
        return 2
    try:
        summary = validate_warc_files(argv[2:]) if argv[1] == "warc" else validate_wacz(argv[2])
    except Invalid as error:
        sys.stderr.write(f"invalid: {error}\n")
        return 1
    except (KeyError, TypeError, AttributeError, ValueError, IndexError) as error:
        # Hostile JSON of the wrong shape: still a rejection, never a traceback.
        sys.stderr.write(f"invalid: malformed structure ({type(error).__name__}: {error})\n")
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
