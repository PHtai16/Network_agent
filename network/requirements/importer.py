"""Multi-format project document importer with path-traversal and plaintext-secret guards."""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
from pathlib import Path, PureWindowsPath

import docx
import openpyxl
from pypdf import PdfReader

from core.exceptions import ValidationError
from network.requirements.models import ImportedFileContent
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor

logger = logging.getLogger(__name__)

_SUPPORTED_TEXT_EXTS = {".txt", ".md", ".cfg", ".conf", ".yaml", ".yml"}
_SUPPORTED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".svg"}
_SUPPORTED_EXTENSIONS = (
    _SUPPORTED_TEXT_EXTS | {".csv", ".xlsx", ".docx", ".pdf"} | _SUPPORTED_IMAGE_EXTS
)

_PLAINTEXT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(pppoe[-_\s]*password\s*[:=]\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(api[-_\s]*key\s*[:=]\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(enable\s+secret(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(password\s*(?:[:=]|\s+\d+)?\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(pre-shared-key\s+|psk\s*[:=]\s*)(\S+)", re.IGNORECASE),
)


class DocumentImporter:
    """Reads DOCX, PDF, XLSX, CSV, TXT, CFG, and image diagrams without keeping raw secrets."""

    def __init__(self, project_files_root: Path, *, redactor: SecretRedactor) -> None:
        self._root = project_files_root
        self._redactor = redactor

    def sanitize_filename(self, filename: str) -> str:
        """Validate filename strictly against directory traversal or absolute paths."""
        raw = filename.strip()
        if not raw:
            raise ValidationError("Filename must not be empty")
        if "/" in raw or "\\" in raw or ".." in raw:
            raise ValidationError(f"Unsafe filename rejected (path traversal): {filename}")
        cleaned = PureWindowsPath(raw).name
        if cleaned != raw or cleaned.startswith("."):
            raise ValidationError(f"Invalid filename rejected: {filename}")
        ext = Path(cleaned).suffix.lower()
        if ext not in _SUPPORTED_EXTENSIONS:
            raise ValidationError(
                f"Unsupported file format '{ext}'. Supported: {sorted(_SUPPORTED_EXTENSIONS)}"
            )
        return cleaned

    def import_bytes(
        self,
        *,
        project_id: str,
        filename: str,
        raw_bytes: bytes,
    ) -> ImportedFileContent:
        """Parse bytes from supported office/config/image files and store a secret-safe copy."""
        safe_name = self.sanitize_filename(filename)
        ext = Path(safe_name).suffix.lower()
        if not raw_bytes:
            raise ValidationError(f"Uploaded file '{safe_name}' is empty")

        extracted_text = ""
        tabular_rows: list[dict[str, str]] = []
        warnings: list[str] = []

        if ext in _SUPPORTED_TEXT_EXTS:
            extracted_text = raw_bytes.decode("utf-8", errors="replace")
        elif ext == ".csv":
            decoded = raw_bytes.decode("utf-8", errors="replace")
            extracted_text, tabular_rows = self._read_csv(decoded)
        elif ext == ".xlsx":
            extracted_text, tabular_rows = self._read_xlsx(raw_bytes)
        elif ext == ".docx":
            extracted_text, tabular_rows = self._read_docx(raw_bytes)
        elif ext == ".pdf":
            extracted_text = self._read_pdf(raw_bytes)
        elif ext in _SUPPORTED_IMAGE_EXTS:
            extracted_text = f"Network diagram image asset: {safe_name} ({len(raw_bytes)} bytes)"
            warnings.append(
                "Diagram image stored for topology reference; manual text review recommended."
            )

        sanitized_text, secrets_found_text = self._scrub_secrets(extracted_text)
        sanitized_rows: list[dict[str, str]] = []
        secrets_found_rows = False
        for row in tabular_rows:
            cleaned_row: dict[str, str] = {}
            for k, v in row.items():
                cleaned_val, found = self._scrub_secrets(v)
                secrets_found_rows = secrets_found_rows or found
                is_secret_col = "password" in k.lower() or "secret" in k.lower()
                cleaned_row[k] = REDACTED_TOKEN if is_secret_col else cleaned_val
            sanitized_rows.append(cleaned_row)

        secrets_redacted = secrets_found_text or secrets_found_rows
        if secrets_redacted:
            warnings.append(
                "Plaintext credentials detected in uploaded file and scrubbed before storage. "
                "Store real device/PPPoE credentials in Credential Vault only."
            )

        project_dir = self._root / project_id
        project_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(raw_bytes).hexdigest()

        # Never write unredacted plaintext secrets to project storage
        if ext in _SUPPORTED_TEXT_EXTS or ext == ".csv":
            target_path = project_dir / f"{digest[:12]}_{safe_name}"
            target_path.write_text(sanitized_text, encoding="utf-8")
        elif secrets_redacted:
            target_path = project_dir / f"{digest[:12]}_{safe_name}.redacted.txt"
            target_path.write_text(sanitized_text, encoding="utf-8")
        else:
            target_path = project_dir / f"{digest[:12]}_{safe_name}"
            target_path.write_bytes(raw_bytes)

        return ImportedFileContent(
            filename=safe_name,
            file_type=ext.lstrip("."),
            sha256=digest,
            extracted_text=sanitized_text,
            tabular_rows=sanitized_rows,
            secrets_redacted=secrets_redacted,
            warnings=warnings,
            storage_path=str(target_path),
        )

    def _scrub_secrets(self, text: str) -> tuple[str, bool]:
        redacted = self._redactor.redact_text(text)
        changed = redacted != text
        for pattern in _PLAINTEXT_SECRET_PATTERNS:
            new_text, count = pattern.subn(rf"\1{REDACTED_TOKEN}", redacted)
            if count > 0:
                changed = True
                redacted = new_text
        return redacted, changed

    @staticmethod
    def _read_csv(text: str) -> tuple[str, list[dict[str, str]]]:
        reader = csv.DictReader(io.StringIO(text))
        rows = [
            {str(k).strip(): str(v).strip() for k, v in row.items() if k is not None}
            for row in reader
        ]
        return text, rows

    @staticmethod
    def _read_xlsx(raw_bytes: bytes) -> tuple[str, list[dict[str, str]]]:
        workbook = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=True, read_only=True)
        try:
            lines: list[str] = []
            rows: list[dict[str, str]] = []
            for sheet in workbook.worksheets:
                sheet_rows = list(sheet.iter_rows(values_only=True))
                if not sheet_rows:
                    continue
                headers = [
                    str(cell).strip() if cell is not None else f"col_{idx}"
                    for idx, cell in enumerate(sheet_rows[0])
                ]
                for row_vals in sheet_rows[1:]:
                    if not any(v is not None and str(v).strip() for v in row_vals):
                        continue
                    row_dict = {
                        headers[idx]: str(val).strip() if val is not None else ""
                        for idx, val in enumerate(row_vals)
                        if idx < len(headers)
                    }
                    rows.append(row_dict)
                    lines.append(" | ".join(f"{k}: {v}" for k, v in row_dict.items() if v))
            return "\n".join(lines), rows
        finally:
            workbook.close()

    @staticmethod
    def _read_docx(raw_bytes: bytes) -> tuple[str, list[dict[str, str]]]:
        document = docx.Document(io.BytesIO(raw_bytes))
        paragraphs = [p.text.strip() for p in document.paragraphs if p.text.strip()]
        rows: list[dict[str, str]] = []
        for table in document.tables:
            if not table.rows:
                continue
            headers = [cell.text.strip() for cell in table.rows[0].cells]
            for tr in table.rows[1:]:
                row_dict = {
                    headers[idx]: cell.text.strip()
                    for idx, cell in enumerate(tr.cells)
                    if idx < len(headers)
                }
                if any(row_dict.values()):
                    rows.append(row_dict)
                    paragraphs.append(" | ".join(f"{k}: {v}" for k, v in row_dict.items() if v))
        return "\n".join(paragraphs), rows

    @staticmethod
    def _read_pdf(raw_bytes: bytes) -> str:
        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = [(page.extract_text() or "").strip() for page in reader.pages]
        return "\n".join(p for p in pages if p)
