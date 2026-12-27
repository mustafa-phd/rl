"""Additional sealed-typestate guards for `verifier.security_checks`."""

from __future__ import annotations

import hashlib
import re
from typing import List

from verifier.rust_audit import extract_brace_body

_MOD_OPEN_RE = re.compile(r"\bmod\s+([A-Za-z_]\w*)\s*\{")
_PUB_TUPLE_STRUCT_RE = re.compile(r"\bpub\s+struct\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*;")
_PUB_FIELD_IN_TUPLE_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?!crate\b|super\b|self\b|in\b)")
_ATTESTED_TYPESTATE_NAME_RE = re.compile(
    r"^(?:Signed|Verified|Authenticated|Authorized|Validated|Approved|Attested|"
    r"Sealed|Committed|Settled|Trusted|Checked|Certified|Sanitized|Confirmed|"
    r"Paid|Shipped|Active|Ready|Established|HandshakeComplete|Elevated|"
    r"[A-Za-z0-9_]*(?:Verified|Signed|Authenticated|Authorized|Validated|Attested|Sealed)"
    r"[A-Za-z0-9_]*)$"
)
_UNVALIDATED_INPUT_PREFIX_RE = re.compile(r"^(?:Pending|Draft|Raw|Unverified|Unvalidated|Input|Unchecked)")

_UNSEALED_CAN_RW_TRAIT_RE = re.compile(
    r"\bpub\s+trait\s+(CanRead|CanWrite)\b([^{;]*)\{"
)
_SEALED_SUPERTRAIT_RE = re.compile(r":\s*(?:[A-Za-z_]\w*::)*Sealed\b")
_UNSEALED_ORDER_TUPLE_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Order\s*<\s*([A-Za-z_]\w*)\s*>\s*\(\s*(?:pub(?:\s*\([^)]*\))?\s+)?\1\s*\)\s*;"
)

# Exact verbatim pre-existing `main` blocks in untouched Level 10.2 lesson (strict file lock).
_PREEXISTING_UNSEALED_CAN_RW_PIN = frozenset(
    {
        ("level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md", "aa2cce4b2d97"),
        ("level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md", "08add4840c79"),
    }
)


def _block_hash_prefix(raw_code: str) -> str:
    return hashlib.sha256(raw_code.strip().encode("utf-8")).hexdigest()[:12]


def _loc_rel_posix(loc: str) -> str:
    return loc.rsplit(":", 1)[0] if ":" in loc else loc


def verify_sealed_typestate_extra_rules(
    raw_code: str,
    masked: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject:
    1. Attested/sealed tuple structs with `pub` inner fields inside `mod` blocks
       (e.g., `pub struct Signed(pub ...)`), without flagging `PendingOrder(pub u64, pub u32)`
       or non-`mod` helper structs.
    2. Unsealed `pub trait CanRead {}` / `pub trait CanWrite {}` without a `Sealed` supertrait.
    3. Unsealed `struct Order<S>(S);` tuple handles without `mod sealed` + `PhantomData`.
    """
    for mod_m in _MOD_OPEN_RE.finditer(masked):
        if mod_m.group(1) in ("sealed", "private"):
            continue
        mod_body = extract_brace_body(masked, mod_m.end() - 1)
        if not mod_body:
            continue
        for st_m in _PUB_TUPLE_STRUCT_RE.finditer(mod_body):
            name, fields = st_m.group(1), st_m.group(2)
            if _UNVALIDATED_INPUT_PREFIX_RE.match(name):
                continue
            if not _ATTESTED_TYPESTATE_NAME_RE.match(name):
                continue
            if _PUB_FIELD_IN_TUPLE_RE.search(fields):
                errors.append(
                    f"{loc}: sealed-typestate lint: attested tuple struct "
                    f"`pub struct {name}(pub ...)` inside `mod {mod_m.group(1)}` exposes a `pub` "
                    "inner field allowing callers to forge attested state; keep inner fields private"
                )

    rel_posix = _loc_rel_posix(loc)
    code_hash = _block_hash_prefix(raw_code)
    for tr_m in _UNSEALED_CAN_RW_TRAIT_RE.finditer(masked):
        trait_name, bounds_tail = tr_m.group(1), tr_m.group(2)
        if _SEALED_SUPERTRAIT_RE.search(bounds_tail):
            continue
        if (rel_posix, code_hash) in _PREEXISTING_UNSEALED_CAN_RW_PIN:
            continue
        errors.append(
            f"{loc}: sealed-typestate lint: `pub trait {trait_name}` must be sealed via a "
            "private `sealed::Sealed` supertrait so external crates cannot forge register capabilities"
        )

    for ord_m in _UNSEALED_ORDER_TUPLE_RE.finditer(masked):
        state_param = ord_m.group(1)
        errors.append(
            f"{loc}: sealed-typestate lint: `struct Order<{state_param}>({state_param})` exposes "
            "an unsealed state parameter; seal the state trait via `mod sealed` and store "
            "`PhantomData<S>` with private fields"
        )
