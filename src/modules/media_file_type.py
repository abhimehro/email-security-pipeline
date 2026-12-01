"""Media file type and metadata analysis helpers."""

from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from ..utils.sanitization import sanitize_for_logging
from ..utils.security_validators import sanitize_filename


def _is_path_traversal_attempt(self, path: str) -> bool:
    """Check if a path string contains traversal attempts or absolute paths."""
    if path.startswith(("/", "\\")):
        return True
    if ".." in path:
        return True

    # Simplifies the Windows drive check to avoid "Complex Conditional" flag
    # We only check the first two chars if the string is long enough
    if len(path) < 2:
        return False

    return path[0].isalpha() and path[1] == ":"


def _normalize_extension_candidate(filename: str) -> str:
    """Normalize a filename candidate for extension matching."""
    # Strip whitespace/nulls and trailing dots (Windows can still execute "malware.exe.")
    return filename.lower().strip().replace("\0", "").rstrip(".")


def _extension_candidates(*filenames: str) -> list[str]:
    """Return filename variants an OS/scanner may honor.

    SECURITY: Classic bypass is ``malware.exe\\0.pdf``. Some platforms
    truncate at the null while scanners that only check the full string see
    ``.pdf``. Evaluate each supplied name, its pre-null prefix, and its
    sanitized form. Sanitization collapses ``payload.b<at`` → ``payload.bat``
    and ``payload.t<ar`` → ``payload.tar``; those dangerous/archive
    extensions must stay gated even when analysis prefers the raw name.
    """
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        if not name or name in seen:
            return
        seen.add(name)
        candidates.append(name)

    for filename in filenames:
        if not filename:
            continue
        _add(filename)
        if "\0" in filename:
            _add(filename.split("\0", 1)[0])
        sanitized = sanitize_filename(filename)
        if sanitized != "unnamed_attachment":
            _add(sanitized)
    return candidates


def any_candidate_endswith(
    filename: str,
    suffixes: tuple[str, ...] | str,
    *extra_filenames: str,
) -> bool:
    """True if any null-byte/sanitize-aware filename candidate ends with *suffixes*."""
    for candidate in _extension_candidates(filename, *extra_filenames):
        normalized = _normalize_extension_candidate(candidate)
        if normalized.endswith(suffixes):
            return True
    return False


def _score_extension_candidate(
    self, filename_lower: str, safe_display: str
) -> tuple[float, list[str]]:
    """Score a single normalized filename for dangerous/suspicious extensions."""
    score = 0.0
    warnings: list[str] = []

    # Optimization: tuple-based endswith() is ~10-15x faster than looping
    if filename_lower.endswith(self.DANGEROUS_EXTENSIONS):
        score += 5.0  # Very high score for dangerous files
        warnings.append(f"Dangerous file type: {safe_display}")

    if filename_lower.endswith(self.SUSPICIOUS_EXTENSIONS):
        score += 3.0
        warnings.append(f"Suspicious file extension: {safe_display}")

    if len(filename_lower.split(".")) > 2:
        score += 1.5
        warnings.append(f"Multiple extensions detected: {safe_display}")

    return score, warnings


def _merge_extension_verdict(
    score: float,
    warnings: list[str],
    candidate_score: float,
    candidate_warnings: list[str],
) -> tuple[float, list[str]]:
    """Keep the strongest score and union unique warning strings."""
    score = max(score, candidate_score)
    for warning in candidate_warnings:
        if warning not in warnings:
            warnings.append(warning)
    return score, warnings


def _check_file_extension(
    self, filename: str, *extra_filenames: str
) -> Tuple[float, List[str]]:
    """Check if file extension is dangerous (including null-byte truncation)."""
    score = 0.0
    warnings: list[str] = []
    # SECURITY: Never put raw attacker-controlled names into alerts/logs.
    safe_display = sanitize_for_logging(
        sanitize_filename(filename) or "unnamed_attachment"
    )

    seen: set[str] = set()
    for candidate in _extension_candidates(filename, *extra_filenames):
        filename_lower = _normalize_extension_candidate(candidate)
        if not filename_lower or filename_lower in seen:
            continue
        seen.add(filename_lower)
        candidate_score, candidate_warnings = _score_extension_candidate(
            self, filename_lower, safe_display
        )
        score, warnings = _merge_extension_verdict(
            score, warnings, candidate_score, candidate_warnings
        )

    return score, warnings


def _check_riff_container(self, data: bytes) -> Optional[str]:
    """Check for specific media types within a RIFF container."""
    if len(data) >= 12:
        format_type = data[8:12]
        if format_type == b"AVI ":
            return "avi"
        elif format_type == b"WAVE":
            return "wav"
        elif format_type == b"WEBP":
            return "webp"
    return None


def _detect_magic_signature_offset_0(self, data: bytes) -> Optional[str]:
    """Check magic signatures with offset 0."""
    if data.startswith(self.MAGIC_PREFIXES_OFFSET_0):
        for sig, name in self.MAGIC_SIGNATURES_OFFSET_0:
            if data.startswith(sig):
                return name
    return None


def _detect_file_type(self, data: bytes) -> Optional[str]:
    """Detect file type from magic bytes."""
    if not data or len(data) < 4:
        return None

    # Check RIFF container (AVI, WAV, WEBP)
    if data.startswith(b"RIFF"):
        return self._check_riff_container(data)

    # Optimization: Fast check for all signatures with offset 0
    name = _detect_magic_signature_offset_0(self, data)
    if name:
        return name

    # Check signatures with non-zero offset
    if len(data) >= 8 and data[4:8] == b"ftyp":  # Common for MP4/MOV
        return "mp4"

    return None


def _check_content_type_mismatch(
    self, filename: str, content_type: str, data: bytes
) -> Tuple[float, str]:
    """Check if actual file content matches declared content type."""
    actual_type = self._detect_file_type(data)

    if actual_type:
        return self._validate_signature_match(filename, actual_type)
    else:
        return self._validate_missing_signature(filename)


def _safe_attachment_display_name(filename: str) -> str:
    """Sanitize attachment names before they enter alerts/logs."""
    return sanitize_for_logging(sanitize_filename(filename) or "unnamed_attachment")


def _score_sig_candidate(
    self, filename_lower: str, actual_type: str, safe_display: str
) -> Tuple[float, str]:
    """Score one normalized filename candidate against a detected signature."""
    # Special case for executables disguised as documents
    if actual_type == "exe" and not filename_lower.endswith(".exe"):
        return 5.0, "Executable disguised as another file type"

    expected_exts = self.EXPECTED_EXTENSIONS.get(actual_type)
    if expected_exts and not filename_lower.endswith(expected_exts):
        return 2.0, f"File type mismatch: {safe_display} (detected {actual_type})"

    return 0.0, ""


def _validate_signature_match(
    self, filename: str, actual_type: str
) -> Tuple[float, str]:
    """Keep the strongest signature verdict across null-byte name candidates."""
    best_score = 0.0
    best_msg = ""
    safe_display = _safe_attachment_display_name(filename)
    seen: set[str] = set()
    for candidate in _extension_candidates(filename):
        filename_lower = _normalize_extension_candidate(candidate)
        if not filename_lower or filename_lower in seen:
            continue
        seen.add(filename_lower)
        score, msg = _score_sig_candidate(
            self, filename_lower, actual_type, safe_display
        )
        if score > best_score:
            best_score = score
            best_msg = msg
    return best_score, best_msg


# Map extensions to expected descriptions for missing-signature errors.
# Note: '.exe'/'.dll' are also handled when a PE signature is detected.
_STRICT_VALIDATION_EXTS_DEFAULT: dict[str, str] = {
    ".exe": "executable",
    ".dll": "executable",
    ".zip": "archive",
    ".pdf": "PDF",
    ".png": "PNG image",
    ".jpg": "JPEG image",
    ".jpeg": "JPEG image",
    ".gif": "GIF image",
    ".mp4": "MP4 video",
    ".avi": "AVI video",
    ".mkv": "MKV video",
    ".wav": "WAV audio",
    ".mov": "QuickTime video",
    ".wmv": "WMV video",
    ".flv": "FLV video",
    ".ogg": "Ogg audio/video",
    ".flac": "FLAC audio",
    ".m4a": "M4A audio",
}


def _critical_media_exts(self, strict_exts: dict[str, str]) -> set[str]:
    """Media extensions that must score critical when signatures are missing."""
    media_exts = getattr(self, "MEDIA_EXTENSIONS", [])
    return {
        ext for ext in strict_exts if ext in media_exts or ext == ".wav"
    }


def _ensure_strict_validation_maps(
    self,
) -> tuple[dict[str, str], set[str], tuple[str, ...]]:
    """Lazily initialize strict missing-signature extension maps on the class."""
    cls = self.__class__
    # Use getattr/setattr so Codacy does not flag protected-member access on
    # the lazy class caches that already use underscore-prefixed names.
    strict = getattr(cls, "_STRICT_VALIDATION_EXTS", None)
    if strict is None:
        strict = dict(_STRICT_VALIDATION_EXTS_DEFAULT)
        setattr(cls, "_STRICT_VALIDATION_EXTS", strict)
    critical = getattr(cls, "_CRITICAL_MEDIA_EXTS", None)
    if critical is None:
        critical = _critical_media_exts(self, strict)
        setattr(cls, "_CRITICAL_MEDIA_EXTS", critical)
    exts_tuple = getattr(cls, "_STRICT_VALIDATION_EXTS_TUPLE", None)
    if exts_tuple is None:
        exts_tuple = tuple(strict.keys())
        setattr(cls, "_STRICT_VALIDATION_EXTS_TUPLE", exts_tuple)
    return strict, critical, exts_tuple


def _validate_missing_signature(self, filename: str) -> Tuple[float, str]:
    """Score missing signatures across every null-byte filename candidate."""
    # Type not detected. Validate that if any extension candidate claims a
    # known type, it matches. This prevents processing invalid/corrupt media.
    strict_validation_exts, critical_media_exts, exts_tuple = (
        _ensure_strict_validation_maps(self)
    )

    best_score = 0.0
    best_msg = ""
    seen: set[str] = set()
    for candidate in _extension_candidates(filename):
        filename_lower = _normalize_extension_candidate(candidate)
        if not filename_lower or filename_lower in seen:
            continue
        seen.add(filename_lower)
        if not filename_lower.endswith(exts_tuple):
            continue
        score, msg = _evaluate_missing_signature_match(
            filename_lower,
            exts_tuple,
            strict_validation_exts,
            critical_media_exts,
        )
        if score > best_score:
            best_score = score
            best_msg = msg

    return best_score, best_msg


def _check_large_size_anomaly(self, filename: str, size: int) -> Tuple[float, str]:
    """Check for unusually large file size anomalies."""
    if size > self.MAX_ATTACHMENT_SIZE_MB * 1024 * 1024:
        safe = _safe_attachment_display_name(filename)
        size_mb = round(size / (1024 * 1024), 1)
        return (
            1.5,
            f"Unusually large attachment: {safe} ({size_mb}MB)",
        )
    return 0.0, ""


def _check_small_media_size_anomaly(
    self, filename: str, size: int
) -> Tuple[float, str]:
    """Check for suspiciously small media files."""
    # SECURITY: Gate on null-byte candidates so ``tiny.mp4\0.pdf`` still
    # scores as small media (sanitized display alone loses the .mp4 prefix).
    if not any_candidate_endswith(filename, self.MEDIA_EXTENSIONS):
        return 0.0, ""
    if size < self.MIN_MEDIA_FILE_SIZE_BYTES:
        safe = _safe_attachment_display_name(filename)
        return 1.0, f"Suspiciously small media file: {safe} ({size} bytes)"
    return 0.0, ""


def _check_size_anomaly(self, filename: str, size: int) -> Tuple[float, str]:
    """Check for unusual file sizes."""
    large_score, large_warning = _check_large_size_anomaly(self, filename, size)
    if large_warning:
        return large_score, large_warning

    small_score, small_warning = _check_small_media_size_anomaly(self, filename, size)
    if small_warning:
        return small_score, small_warning

    return 0.0, ""


def _evaluate_missing_signature_match(
    filename_lower: str,
    exts_tuple: Tuple[str, ...],
    strict_validation_exts: Dict[str, str],
    critical_media_exts: Set[str],
) -> Tuple[float, str]:
    """Evaluate missing-signature matches; tuple order matches dict insertion."""
    for ext in exts_tuple:
        if filename_lower.endswith(ext):
            type_desc = strict_validation_exts[ext]
            # Return 5.0 (Critical) for media files so they do not reach deepfake analysis
            # which could trigger vulnerabilities in processing libraries (e.g., OpenCV).
            # 5.0 is chosen to fail the `threat_score < 5.0` gate.
            if ext in critical_media_exts:
                return (
                    5.0,
                    f"Invalid file signature for {ext}: expected {type_desc} signature but none found",
                )
            return (
                2.0,
                f"Invalid file signature for {ext}: expected {type_desc} signature but none found",
            )
    return 0.0, ""


def _is_nested_archive(self, filename_lower: str) -> bool:
    """Check if filename is a nested archive type. Assumes filename_lower is already lowercase."""
    # Optimization: O(1) loop iteration using tuple-based endswith() check
    return filename_lower.endswith(self.ARCHIVE_EXTENSIONS)


def _is_zip_magic_or_extension(
    raw_filename: str, data: bytes, *extra_filenames: str
) -> bool:
    """Check if file starts with ZIP magic bytes or has a .zip name candidate."""
    if data and data.startswith(b"PK\x03\x04"):
        return True
    return any_candidate_endswith(raw_filename, ".zip", *extra_filenames)


def _inspect_zip_archive(
    self,
    filename: str,
    raw_filename: str,
    data: bytes,
    result: dict,
    *extra_filenames: str,
) -> None:
    """Inspect Zip archive if applicable."""
    if not _is_zip_magic_or_extension(raw_filename, data, *extra_filenames):
        return
    zip_score, zip_warnings = self._inspect_zip_contents(filename, data)
    result["score"] += zip_score
    result["suspicious_attachments"].extend(zip_warnings)


def _inspect_tar_archive(
    self,
    filename: str,
    raw_filename: str,
    data: bytes,
    result: dict,
    *extra_filenames: str,
) -> None:
    """Inspect Tar archive if applicable."""
    # SECURITY: Gate on null-byte + sanitized candidates so ``payload.tar\0.jpg``
    # and ``payload.t<ar`` still deep-inspect as tar (no PK magic fallback).
    if not any_candidate_endswith(
        raw_filename, (".tar", ".tar.gz", ".tgz", ".gz"), *extra_filenames
    ):
        return
    tar_score, tar_warnings = self._inspect_tar_contents(filename, data)
    result["score"] += tar_score
    result["suspicious_attachments"].extend(tar_warnings)


def _analyze_attachment_metadata(self, attachment: dict) -> dict:
    """
    Analyze attachment metadata and basic properties.
    Returns a dict with scores and warnings.
    """
    # Prefer the raw analysis name (preserves null bytes) when the parser
    # supplied one; fall back to filename for hand-built attachments/tests.
    # SECURITY: `_extension_candidates` also unions the sanitized form, so
    # scrubbed names like ``payload.b<at`` / ``payload.t<ar`` still gate as
    # ``.bat`` / ``.tar`` even when analysis prefers the raw string. Pass both
    # fields into candidate expansion so a distinct display name is never
    # dropped.
    analysis_filename = attachment.get("analysis_filename") or ""
    display_filename = attachment.get("filename") or ""
    filename = analysis_filename or display_filename
    # Keep sanitized display among candidates alongside raw/pre-null forms.
    extra_names: tuple[str, ...] = ()
    if (
        analysis_filename
        and display_filename
        and display_filename != analysis_filename
    ):
        extra_names = (display_filename,)
    # SECURITY: Display/log form is sanitized; gating checks keep the raw
    # name so null-byte truncation bypasses remain detectable.
    display_name = _safe_attachment_display_name(
        display_filename or filename
    )
    content_type = attachment.get("content_type", "")
    size = attachment.get("size", 0)
    data = attachment.get("data", b"")
    truncated = attachment.get("truncated", False)

    result = {
        "score": 0.0,
        "size_anomalies": [],
        "file_type_warnings": [],
        "suspicious_attachments": [],
    }

    if truncated:
        result["size_anomalies"].append(
            f"Attachment truncated for scanning: {display_name}"
        )

    # These helpers are mixin methods on MediaAuthenticityAnalyzer; call via
    # self so instance mocks in tests keep working.
    # pylint: disable=protected-access
    ext_score, ext_warnings = self._check_file_extension(filename, *extra_names)
    result["score"] += ext_score
    result["file_type_warnings"].extend(ext_warnings)

    mismatch_score, mismatch_warnings = self._check_content_type_mismatch(
        filename, content_type, data
    )
    result["score"] += mismatch_score
    if mismatch_warnings:
        result["suspicious_attachments"].append(
            f"{display_name}: {mismatch_warnings}"
        )

    # Pass raw filename for candidate-aware media size gating; warnings are
    # sanitized inside the size helpers.
    size_score, size_warning = self._check_size_anomaly(filename, size)
    result["score"] += size_score
    if size_warning:
        result["size_anomalies"].append(size_warning)
    # pylint: enable=protected-access

    _inspect_zip_archive(
        self, display_name, filename, data, result, *extra_names
    )
    _inspect_tar_archive(
        self, display_name, filename, data, result, *extra_names
    )

    return result
