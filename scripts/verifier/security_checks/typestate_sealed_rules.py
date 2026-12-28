"""Additional sealed-typestate guards for `verifier.security_checks`."""

from __future__ import annotations

import re
from typing import List

from verifier.core import MOD_SEALED_OR_PRIVATE_RE, find_struct_pub_fields, split_top_level_commas
from verifier.rust_audit import extract_brace_body

_MOD_OPEN_RE = re.compile(r"\bmod\s+([A-Za-z_]\w*)\s*\{")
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
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Order\s*<((?:[^<>]|<[^<>]*>)+)>\s*\(([^)]*)\)([^{;(]*);",
    re.S,
)
_UNSEALED_ORDER_BRACE_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Order\s*<((?:[^<>]|<[^<>]*>)+)>([^{;(]*)\{"
)
_PUB_FIELD_IN_BRACE_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+[A-Za-z_]\w*\s*:")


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
        for name, _kind, inner in find_struct_pub_fields(mod_body, tuple_only=True):
            if _UNVALIDATED_INPUT_PREFIX_RE.match(name):
                continue
            if not _ATTESTED_TYPESTATE_NAME_RE.match(name):
                continue
            if re.fullmatch(r"pub(?:\s*\([^)]*\))?\s*\(\s*\)", inner.strip()):
                continue
            errors.append(
                f"{loc}: sealed-typestate lint: attested tuple struct "
                f"`pub struct {name}(pub ...)` inside `mod {mod_m.group(1)}` exposes a `pub` "
                "inner field allowing callers to forge attested state; keep inner fields private"
            )

    for tr_m in _UNSEALED_CAN_RW_TRAIT_RE.finditer(masked):
        trait_name, bounds_tail = tr_m.group(1), tr_m.group(2)
        if _SEALED_SUPERTRAIT_RE.search(bounds_tail):
            continue
        errors.append(
            f"{loc}: sealed-typestate lint: `pub trait {trait_name}` must be sealed via a "
            "private `sealed::Sealed` supertrait so external crates cannot forge register capabilities"
        )

    has_sealed_mod = MOD_SEALED_OR_PRIVATE_RE.search(masked) is not None

    def _has_sealed_state_bound(generics_inner: str, where_tail: str) -> bool:
        type_params = [
            p.strip()
            for p in split_top_level_commas(generics_inner)
            if p.strip() and not p.strip().startswith("'") and not p.strip().startswith("const ")
        ]
        return bool(type_params) and all(
            ":" in p
            or bool(re.search(rf"\bwhere\b[^;{{(]*\b{re.escape(p.split('=')[0].strip())}\s*:", where_tail))
            for p in type_params
        )

    for ord_m in _UNSEALED_ORDER_TUPLE_RE.finditer(masked):
        generics_inner, inner, where_tail = ord_m.group(1), ord_m.group(2), ord_m.group(3)
        if (
            "PhantomData" not in inner
            or re.search(r"\bpub\b", inner)
            or not _has_sealed_state_bound(generics_inner, where_tail)
            or not has_sealed_mod
        ):
            errors.append(
                f"{loc}: sealed-typestate lint: `struct Order<{generics_inner.strip()}>({inner.strip()})` exposes "
                "an unsealed or public-field state handle; seal the state trait via `mod sealed`, bind `S: State`, "
                "and store `PhantomData<S>` with private fields"
            )

    for ord_bm in _UNSEALED_ORDER_BRACE_RE.finditer(masked):
        generics_inner, where_tail = ord_bm.group(1), ord_bm.group(2)
        body = extract_brace_body(masked, ord_bm.end() - 1)
        if body is not None and (
            _PUB_FIELD_IN_BRACE_RE.search(body)
            or "PhantomData" not in body
            or not _has_sealed_state_bound(generics_inner, where_tail)
            or not has_sealed_mod
        ):
            errors.append(
                f"{loc}: sealed-typestate lint: `struct Order<{generics_inner.strip()}>` must keep all fields "
                "private, include `PhantomData`, bind its state parameter to a sealed trait (e.g., `S: State`), "
                "and define `mod sealed` in scope"
            )
