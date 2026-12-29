"""ZeroLock - Phase 1 Setup Script (Windows / Python 3).

Initializes:
  - .\\monitored_workspace\\ with realistic organizational files and 2 hidden canary decoys
  - .\\.aegis_vault\\ as an isolated backup directory with Read-Only (stat.S_IREAD) snapshots
  - vault.db SQLite database in WAL mode with `files` and `incidents` tables

Dynamically scans .\\monitored_workspace\\ using os.walk() with normalized relative paths,
computes SHA-256 hashes and byte-level Shannon entropy, copies clean snapshots into
.\\.aegis_vault\\, marks vaulted files Read-Only, and upserts baseline rows as CLEAN.
"""

from __future__ import annotations

import collections
import ctypes
import datetime
import hashlib
import math
import os
import shutil
import sqlite3
import stat
import struct
import zipfile
import zlib
from xml.sax.saxutils import escape

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.path.join(BASE_DIR, "monitored_workspace")
VAULT_DIR = os.path.join(BASE_DIR, ".aegis_vault")
DB_PATH = os.path.join(BASE_DIR, "vault.db")

CHUNK_SIZE = 65536
FILE_ATTRIBUTE_HIDDEN = 0x02


def normalize_relative_path(full_path: str, root_dir: str) -> str:
    """Return a consistent POSIX-style relative path regardless of Windows '\\' separators."""
    rel = os.path.relpath(full_path, root_dir)
    return os.path.normpath(rel).replace("\\", "/")


def set_windows_hidden(file_path: str) -> None:
    """Set the Windows Hidden attribute on dot-prefixed canary decoy files."""
    if os.name != "nt":
        return
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(file_path)
        if attrs != -1 and not (attrs & FILE_ATTRIBUTE_HIDDEN):
            ctypes.windll.kernel32.SetFileAttributesW(file_path, attrs | FILE_ATTRIBUTE_HIDDEN)
    except Exception:
        pass


def build_minimal_xlsx(sheet_name: str, rows: list[list[str | int | float]], dest_path: str) -> None:
    """Create a valid uncompressed (ZIP_STORED) OOXML .xlsx file for low natural entropy."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{escape(sheet_name)}" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    def col_letter(idx: int) -> str:
        result = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            result = chr(65 + rem) + result
        return result

    row_xml_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells: list[str] = []
        for c_idx, value in enumerate(row):
            ref = f"{col_letter(c_idx)}{r_idx}"
            if isinstance(value, (int, float)):
                cells.append(f'<c r="{ref}"><v>{value}</v></c>')
            else:
                cells.append(
                    f'<c r="{ref}" t="inlineStr"><is><t>{escape(str(value))}</t></is></c>'
                )
        row_xml_parts.append(f'    <row r="{r_idx}">{"".join(cells)}</row>')

    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
        "  <sheetData>\n"
        + "\n".join(row_xml_parts)
        + "\n  </sheetData>\n</worksheet>"
    )

    with zipfile.ZipFile(dest_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)


def build_minimal_docx(paragraphs: list[str], dest_path: str) -> None:
    """Create a valid uncompressed (ZIP_STORED) OOXML .docx file with readable decoy text."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    para_xml = "\n".join(
        f'    <w:p><w:r><w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>'
        for line in paragraphs
    )
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">\n'
        "  <w:body>\n"
        + para_xml
        + "\n    <w:sectPr/>\n  </w:body>\n</w:document>"
    )

    with zipfile.ZipFile(dest_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("word/document.xml", document)


def build_minimal_pdf(lines: list[str], dest_path: str) -> None:
    """Create a valid PDF 1.4 file with an uncompressed ASCII content stream."""

    def pdf_escape(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream_cmds = ["BT", "/F1 11 Tf", "50 760 Td", "15 TL"]
    for idx, line in enumerate(lines):
        escaped = pdf_escape(line)
        stream_cmds.append(f"({escaped}) Tj" if idx == 0 else f"T* ({escaped}) Tj")
    stream_cmds.append("ET")
    stream_data = ("\n".join(stream_cmds) + "\n").encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n"
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\n"
            b"endobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"endstream\nendobj\n"
        ),
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)

    xref_pos = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    output.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )

    with open(dest_path, "wb") as f:
        f.write(output)


def build_minimal_png(dest_path: str, width: int = 128, height: int = 128) -> None:
    """Create a valid RGB PNG using uncompressed DEFLATE blocks (low natural entropy)."""

    def chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    raw_scanlines = bytearray()
    for y in range(height):
        raw_scanlines.append(0)  # Filter type 0 (None)
        if y < 20:
            rgb = (24, 52, 92)
        elif y < 32:
            rgb = (232, 238, 245)
        elif y < 104:
            rgb = (248, 250, 252)
        else:
            rgb = (218, 226, 236)
        raw_scanlines.extend(bytes(rgb) * width)

    compressor = zlib.compressobj(level=0)
    idat_payload = compressor.compress(bytes(raw_scanlines)) + compressor.flush()
    ihdr_payload = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)

    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr_payload)
        + chunk(b"IDAT", idat_payload)
        + chunk(b"IEND", b"")
    )

    with open(dest_path, "wb") as f:
        f.write(png_bytes)


def populate_workspace(workspace_dir: str) -> list[str]:
    """Create .\\monitored_workspace\\ and populate sample organizational files and canary decoys."""
    os.makedirs(workspace_dir, exist_ok=True)
    created: list[str] = []

    # Organizational file 1: payroll_2026.xlsx
    payroll_path = os.path.join(workspace_dir, "payroll_2026.xlsx")
    if not os.path.exists(payroll_path):
        build_minimal_xlsx(
            sheet_name="Payroll_2026",
            rows=[
                ["Employee ID", "Full Name", "Department", "Role", "Base Salary (USD)", "Bonus (USD)", "Period"],
                ["EMP-1001", "Aarav Mehta", "Engineering", "Staff Engineer", 142000, 18000, "2026-Q4"],
                ["EMP-1002", "Clara Jensen", "Finance", "Controller", 128000, 15000, "2026-Q4"],
                ["EMP-1003", "David Okonkwo", "Security", "Detection Lead", 136000, 16500, "2026-Q4"],
                ["EMP-1004", "Elena Torres", "Product", "Group PM", 134000, 14000, "2026-Q4"],
                ["EMP-1005", "Hiroshi Sato", "Operations", "SRE Manager", 131000, 13500, "2026-Q4"],
                ["EMP-1006", "Maya Nair", "Legal", "Commercial Counsel", 145000, 17500, "2026-Q4"],
                ["EMP-1007", "Noah Lindqvist", "Design", "Principal Designer", 124000, 12000, "2026-Q4"],
                ["EMP-1008", "Sophia Patel", "HR", "People Partner", 102000, 9500, "2026-Q4"],
                ["TOTAL", "8 Employees", "All Departments", "Active Roster", 1042000, 116000, "FY2026"],
            ],
            dest_path=payroll_path,
        )
        created.append(payroll_path)

    # Organizational file 2: client_contracts.pdf
    contracts_path = os.path.join(workspace_dir, "client_contracts.pdf")
    if not os.path.exists(contracts_path):
        build_minimal_pdf(
            lines=[
                "NORTHSTAR ENTERPRISE SYSTEMS - MASTER SERVICES AGREEMENT SUMMARY",
                "Classification: Internal Confidential | Review Cycle: FY2026",
                "------------------------------------------------------------------------",
                "1. Meridian Logistics Corp | Contract: MSA-2026-0142",
                "   Term: 2026-01-01 to 2027-12-31 | Annual Value: USD 480,000",
                "   SLA Target: 99.95% Uptime | Contact: procurement@meridian.example",
                "",
                "2. Crestview Healthcare Group | Contract: MSA-2026-0189",
                "   Term: 2026-03-15 to 2028-03-14 | Annual Value: USD 725,000",
                "   Compliance: HIPAA BAA Addendum Executed | SLA: 99.99%",
                "",
                "3. Harborview Financial Partners | Contract: MSA-2026-0211",
                "   Term: 2026-06-01 to 2027-05-31 | Annual Value: USD 610,000",
                "   Renewal Notice: 60 Days Prior | Residency: US-East Backup Vault",
                "",
                "4. Payment & Liability Terms",
                "   Net 30 invoicing on milestone sign-off. Liability capped at 12 months",
                "   of paid fees. Renewals require Finance and Legal dual approval.",
            ],
            dest_path=contracts_path,
        )
        created.append(contracts_path)

    # Organizational file 3: design_specs.png
    design_path = os.path.join(workspace_dir, "design_specs.png")
    if not os.path.exists(design_path):
        build_minimal_png(design_path, width=128, height=128)
        created.append(design_path)

    # Organizational file 4: q4_budget.csv
    budget_path = os.path.join(workspace_dir, "q4_budget.csv")
    if not os.path.exists(budget_path):
        csv_content = "\n".join(
            [
                "Department,Category,Planned_USD,Actual_USD,Variance_USD,Status,Notes",
                "Engineering,Cloud Infrastructure,185000,179400,5600,On Track,Reserved instances lowered compute spend",
                "Engineering,Developer Tooling,42000,41250,750,On Track,Annual license renewals completed",
                "Security,Endpoint Protection,68000,67100,900,On Track,Includes canary monitoring rollout",
                "Security,Penetration Testing,35000,35000,0,Completed,External Q4 audit finalized",
                "Finance,Audit & Advisory,54000,56200,-2200,Review,Additional tax filing support",
                "Operations,Backup & Storage,49000,46800,2200,On Track,Vault retention tier optimized",
                "Product,Customer Research,28000,25900,2100,On Track,Enterprise design partner interviews",
                "Marketing,Demand Generation,92000,94500,-2500,Review,Q4 security summit sponsorship",
                "HR,Learning & Development,31000,27600,3400,On Track,Incident response workshops scheduled",
                "Total,All Categories,584000,573750,10250,Healthy,Net Q4 savings of 1.75 percent",
            ]
        ) + "\n"
        with open(budget_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(csv_content)
        created.append(budget_path)

    # Hidden canary decoy 1: .sys_canary_keys.xlsx
    canary_xlsx_path = os.path.join(workspace_dir, ".sys_canary_keys.xlsx")
    if not os.path.exists(canary_xlsx_path):
        build_minimal_xlsx(
            sheet_name="Internal_Keys_Decoy",
            rows=[
                ["Record ID", "Service Name", "Key Purpose", "Placeholder Value (Decoy)", "Owner", "Environment", "Notes"],
                ["KEY-001", "core-billing-gateway", "Webhook Signing Reference", "DECOY-REF-BILLING-ALPHA-0001", "Platform Ops", "Production-Decoy", "Restricted decoy record"],
                ["KEY-002", "archive-storage-node", "Snapshot Verification Tag", "DECOY-REF-ARCHIVE-BRAVO-0002", "Storage Team", "Production-Decoy", "Quarterly rotation schedule"],
                ["KEY-003", "sso-federation-hub", "Directory Sync Handle", "DECOY-REF-IDENTITY-CHARLIE-0003", "Identity Team", "Production-Decoy", "Hardware token paired"],
                ["KEY-004", "analytics-warehouse", "Batch Ingestion Label", "DECOY-REF-WAREHOUSE-DELTA-0004", "Data Eng", "Staging-Decoy", "Nightly export marker"],
                ["KEY-005", "treasury-export-api", "Settlement Audit Marker", "DECOY-REF-TREASURY-ECHO-0005", "Treasury Ops", "Production-Decoy", "Dual approval required"],
                ["KEY-006", "zerolock-canary-tripwire", "Integrity Monitoring Decoy", "DECOY-TRIPWIRE-DO-NOT-MODIFY", "Security Ops", "Canary", "Synthetic canary tripwire"],
            ],
            dest_path=canary_xlsx_path,
        )
        set_windows_hidden(canary_xlsx_path)
        created.append(canary_xlsx_path)

    # Hidden canary decoy 2: .vault_credentials.docx
    canary_docx_path = os.path.join(workspace_dir, ".vault_credentials.docx")
    if not os.path.exists(canary_docx_path):
        build_minimal_docx(
            paragraphs=[
                "INTERNAL SECURITY NOTICE - RESTRICTED RECOVERY RECORD (DECOY)",
                "Classification: Executive Recovery Index | File ID: CANARY-DOC-2026-02",
                "This document is a realistic non-random decoy file monitored by ZeroLock.",
                "Any unauthorized read-modify-write, encryption, rename, or deletion event",
                "against this file signals high-confidence ransomware activity.",
                "",
                "Recovery Console Host: vault-recovery.internal.example",
                "Service Account Alias: svc-backup-coordinator-decoy",
                "Primary Vault Reference: DECOY-RECOVERY-SLOT-01-NORTHSTAR",
                "Secondary Vault Reference: DECOY-RECOVERY-SLOT-02-MERIDIAN",
                "Escalation Distribution: incident-response@internal.example",
                "",
                "Response Checklist:",
                "1. Verify baseline SHA-256 hashes inside ZeroLock storage.",
                "2. Log incident details and terminate the offending process.",
                "3. Restore affected files from Read-Only vault snapshots.",
            ],
            dest_path=canary_docx_path,
        )
        set_windows_hidden(canary_docx_path)
        created.append(canary_docx_path)

    return created


def calculate_sha256_and_entropy(file_path: str) -> tuple[str, float]:
    """Compute a file's SHA-256 hex digest and byte-level Shannon entropy (0.0 - 8.0)."""
    sha256 = hashlib.sha256()
    counts: collections.Counter[int] = collections.Counter()
    total_bytes = 0

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
            counts.update(chunk)
            total_bytes += len(chunk)

    if total_bytes == 0:
        return sha256.hexdigest(), 0.0

    entropy = -sum(
        (count / total_bytes) * math.log2(count / total_bytes)
        for count in counts.values()
    )
    return sha256.hexdigest(), round(entropy, 4)


def init_db(db_path: str) -> sqlite3.Connection:
    """Initialize vault.db in WAL mode with the required `files` and `incidents` tables."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            file_path TEXT PRIMARY KEY,
            baseline_sha256 TEXT,
            current_sha256 TEXT,
            entropy REAL,
            is_canary INTEGER,
            status TEXT,
            last_updated TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            file_path TEXT,
            entropy REAL,
            threat_score INTEGER,
            action_taken TEXT
        )
        """
    )
    conn.commit()
    return conn


def copy_snapshot_readonly(src_path: str, rel_path: str, vault_dir: str) -> str:
    """Copy a clean snapshot into .\\.aegis_vault\\ and mark it Read-Only with stat.S_IREAD."""
    vault_path = os.path.join(vault_dir, rel_path.replace("/", os.sep))
    os.makedirs(os.path.dirname(vault_path), exist_ok=True)

    # Clear Read-Only bit temporarily when updating an existing snapshot on re-run.
    if os.path.exists(vault_path):
        os.chmod(vault_path, stat.S_IWRITE | stat.S_IREAD)

    shutil.copy2(src_path, vault_path)
    os.chmod(vault_path, stat.S_IREAD)
    return vault_path


def detect_is_canary(file_name: str) -> int:
    """Dynamically identify canary decoy files by hidden dot-prefix or 'canary' keyword."""
    return 1 if (file_name.startswith(".") or "canary" in file_name.lower()) else 0


def scan_and_vault(
    workspace_dir: str, vault_dir: str, conn: sqlite3.Connection
) -> list[tuple[str, str, float, int, str]]:
    """Walk workspace_dir dynamically, snapshot to vault_dir, and record CLEAN baselines."""
    os.makedirs(vault_dir, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    cursor = conn.cursor()
    results: list[tuple[str, str, float, int, str]] = []

    for root, dirs, files in os.walk(workspace_dir):
        dirs.sort()
        for file_name in sorted(files):
            src_path = os.path.join(root, file_name)
            if not os.path.isfile(src_path):
                continue

            rel_path = normalize_relative_path(src_path, workspace_dir)
            sha256_hex, entropy = calculate_sha256_and_entropy(src_path)
            is_canary = detect_is_canary(file_name)
            vault_path = copy_snapshot_readonly(src_path, rel_path, vault_dir)

            cursor.execute(
                """
                INSERT INTO files (
                    file_path,
                    baseline_sha256,
                    current_sha256,
                    entropy,
                    is_canary,
                    status,
                    last_updated
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    baseline_sha256 = excluded.baseline_sha256,
                    current_sha256 = excluded.current_sha256,
                    entropy = excluded.entropy,
                    is_canary = excluded.is_canary,
                    status = excluded.status,
                    last_updated = excluded.last_updated
                """,
                (
                    rel_path,
                    sha256_hex,
                    sha256_hex,
                    entropy,
                    is_canary,
                    "CLEAN",
                    now_iso,
                ),
            )
            results.append((rel_path, sha256_hex, entropy, is_canary, vault_path))

    conn.commit()
    return results


def main() -> None:
    print("[ZeroLock] Starting Phase 1 setup...")

    created = populate_workspace(WORKSPACE_DIR)
    print(f"[ZeroLock] Workspace: {WORKSPACE_DIR} ({len(created)} new file(s) created)")

    os.makedirs(VAULT_DIR, exist_ok=True)
    print(f"[ZeroLock] Vault dir: {VAULT_DIR}")

    conn = init_db(DB_PATH)
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        print(f"[ZeroLock] Database:  {DB_PATH} (journal_mode={journal_mode})")

        records = scan_and_vault(WORKSPACE_DIR, VAULT_DIR, conn)
        print(f"\n[ZeroLock] Vaulted and baselined {len(records)} file(s):\n")
        print(f"  {'Relative Path':<32} {'Canary':<7} {'Entropy':<8} {'Status':<7} {'SHA-256 (prefix)'}")
        print(f"  {'-' * 32} {'-' * 7} {'-' * 8} {'-' * 7} {'-' * 20}")
        for rel_path, sha256_hex, entropy, is_canary, _ in records:
            canary_label = "YES" if is_canary else "NO"
            print(f"  {rel_path:<32} {canary_label:<7} {entropy:<8.4f} {'CLEAN':<7} {sha256_hex[:16]}...")
    finally:
        conn.close()

    print("\n[ZeroLock] Phase 1 complete. All vault copies set to Read-Only (stat.S_IREAD).")


if __name__ == "__main__":
    main()

