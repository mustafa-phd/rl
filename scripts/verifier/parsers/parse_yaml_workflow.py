"""Submodule `parse_yaml_workflow` for `verifier.parsers`."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .cargo_workspace_resolver import (
    YamlParseError, _BLOCK_SCALAR_HEADER_RE, _check_unsupported_yaml_value_prefix,
    _parse_double_quoted_str, _parse_single_quoted_str, _strip_yaml_inline_comment,
)
from .yaml_flow_parser import _FlowParser, _flow_collection_is_balanced, _split_yaml_mapping_line


class _YamlWorkflowParser:
    """Line-oriented YAML workflow parser with fail-closed validation."""

    def __init__(self, raw_lines: List[str]) -> None:
        self.raw_lines = raw_lines
        self.n = len(raw_lines)

    def _next_significant(self, idx: int) -> int:
        while idx < self.n:
            s = self.raw_lines[idx].strip()
            if not s or s.startswith("#"):
                idx += 1
                continue
            return idx
        return self.n

    def _line_indent(self, idx: int) -> int:
        raw = self.raw_lines[idx]
        return len(raw) - len(raw.lstrip(" "))

    def _collect_flow(self, initial: str, next_idx: int) -> Tuple[object, int]:
        parts = [initial]
        idx = next_idx
        while not _flow_collection_is_balanced("\n".join(parts)):
            if idx >= self.n:
                raise YamlParseError("unterminated multi-line YAML flow collection")
            parts.append(self.raw_lines[idx])
            idx += 1
        return _FlowParser("\n".join(parts)).parse(), idx

    def _parse_block_scalar(self, header: str, next_idx: int, parent_indent: int) -> Tuple[str, int]:
        hm = _BLOCK_SCALAR_HEADER_RE.match(header)
        if hm is None:
            raise YamlParseError(f"invalid YAML block scalar header: {header!r}")
        style = hm.group(1)
        chomp = hm.group(2) or hm.group(4) or ""
        explicit_indent = int(hm.group(3)) if hm.group(3) else None

        idx = next_idx
        collected: List[Tuple[Optional[int], str]] = []
        base_indent: Optional[int] = (
            parent_indent + explicit_indent if explicit_indent is not None else None
        )
        while idx < self.n:
            raw = self.raw_lines[idx]
            if not raw.strip():
                collected.append((None, ""))
                idx += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if base_indent is None:
                if ind <= parent_indent:
                    break
                base_indent = ind
            elif ind < base_indent:
                break
            collected.append((ind, raw[base_indent:]))
            idx += 1

        trailing_blanks = 0
        while collected and collected[-1][0] is None:
            collected.pop()
            trailing_blanks += 1

        if style == "|":
            body = "\n".join(line_text for _, line_text in collected)
        else:
            out_parts: List[str] = []
            prev_normal = False
            for ind, line_text in collected:
                if ind is None:
                    out_parts.append("\n")
                    prev_normal = False
                elif base_indent is not None and ind > base_indent:
                    if out_parts and not out_parts[-1].endswith("\n"):
                        out_parts.append("\n")
                    out_parts.append(line_text + "\n")
                    prev_normal = False
                else:
                    out_parts.append((" " + line_text) if prev_normal else line_text)
                    prev_normal = True
            body = "".join(out_parts)

        if not collected:
            return ("\n" * trailing_blanks) if chomp == "+" else "", idx
        if chomp == "-":
            return body.rstrip("\n"), idx
        if chomp == "+":
            return body + "\n" + ("\n" * trailing_blanks), idx
        return body.rstrip("\n") + "\n", idx

    def _parse_inline_value(
        self, raw_val: str, next_idx: int, parent_indent: int
    ) -> Tuple[object, int]:
        cleaned = _strip_yaml_inline_comment(raw_val).strip()
        if not cleaned:
            return None, next_idx
        if cleaned[0] in ("{", "["):
            return self._collect_flow(cleaned, next_idx)
        if cleaned[0] in ("|", ">"):
            return self._parse_block_scalar(cleaned, next_idx, parent_indent)
        if cleaned[0] == '"':
            val, end_pos = _parse_double_quoted_str(cleaned, 0)
            if cleaned[end_pos:].strip():
                raise YamlParseError(
                    f"unexpected trailing characters after double-quoted scalar: {cleaned!r}"
                )
            return val, next_idx
        if cleaned[0] == "'":
            val, end_pos = _parse_single_quoted_str(cleaned, 0)
            if cleaned[end_pos:].strip():
                raise YamlParseError(
                    f"unexpected trailing characters after single-quoted scalar: {cleaned!r}"
                )
            return val, next_idx
        _check_unsupported_yaml_value_prefix(cleaned)
        parts = [cleaned]
        idx = next_idx
        while idx < self.n:
            s = self.raw_lines[idx].strip()
            if not s or s.startswith("#"):
                break
            ind = self._line_indent(idx)
            if ind <= parent_indent:
                break
            if s.startswith("- ") or s == "-" or _split_yaml_mapping_line(s) is not None:
                break
            cont = _strip_yaml_inline_comment(s).strip()
            if cont:
                parts.append(cont)
            idx += 1
        return " ".join(parts), idx

    def _parse_block_sequence(self, start_idx: int, seq_indent: int) -> Tuple[List[object], int]:
        items: List[object] = []
        idx = start_idx
        while True:
            idx = self._next_significant(idx)
            if idx >= self.n:
                break
            ind = self._line_indent(idx)
            if ind < seq_indent:
                break
            if ind > seq_indent:
                raise YamlParseError(
                    f"line {idx + 1}: unexpected indentation inside YAML sequence"
                )
            stripped = self.raw_lines[idx].strip()
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            after_dash = self.raw_lines[idx][ind + 1 :]
            after_stripped = after_dash.strip()
            if not after_stripped or after_stripped.startswith("#"):
                nxt = self._next_significant(idx + 1)
                if nxt >= self.n or self._line_indent(nxt) <= seq_indent:
                    items.append(None)
                    idx = idx + 1
                else:
                    val, idx = self._parse_node(nxt, self._line_indent(nxt))
                    items.append(val)
                continue

            ws_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
            item_indent = ind + 1 + ws_after_dash
            kv = _split_yaml_mapping_line(after_stripped)
            if kv is not None and after_stripped[0] not in ("{", "["):
                key, rest = kv
                if key == "<<":
                    raise YamlParseError("unsupported YAML merge key '<<'")
                item_map: Dict[str, object] = {}
                val, idx = self._parse_mapping_value(rest, idx, item_indent)
                item_map[key] = val
                idx = self._parse_mapping_entries_into(item_map, idx, item_indent)
                items.append(item_map)
            else:
                val, idx = self._parse_inline_value(after_stripped, idx + 1, item_indent)
                items.append(val)
        return items, idx

    def _parse_mapping_value(
        self, rest: str, idx: int, map_indent: int
    ) -> Tuple[object, int]:
        if rest and not rest.startswith("#"):
            return self._parse_inline_value(rest, idx + 1, map_indent)
        nxt = self._next_significant(idx + 1)
        if nxt < self.n and self._line_indent(nxt) > map_indent:
            return self._parse_node(nxt, self._line_indent(nxt))
        if (
            nxt < self.n
            and self._line_indent(nxt) == map_indent
            and (self.raw_lines[nxt].strip() == "-" or self.raw_lines[nxt].strip().startswith("- "))
        ):
            return self._parse_block_sequence(nxt, map_indent)
        return None, idx + 1

    def _parse_mapping_entries_into(
        self, mapping: Dict[str, object], start_idx: int, map_indent: int
    ) -> int:
        idx = start_idx
        while True:
            idx = self._next_significant(idx)
            if idx >= self.n:
                break
            stripped = self.raw_lines[idx].strip()
            if stripped in ("---", "..."):
                if stripped == "---":
                    raise YamlParseError(
                        f"line {idx + 1}: multiple YAML documents are not supported"
                    )
                idx += 1
                rem = self._next_significant(idx)
                if rem < self.n:
                    raise YamlParseError(
                        f"line {rem + 1}: unexpected content after YAML document end '...'"
                    )
                break
            ind = self._line_indent(idx)
            if ind < map_indent:
                break
            if ind > map_indent:
                raise YamlParseError(
                    f"line {idx + 1}: unexpected indentation inside YAML mapping"
                )
            if stripped == "-" or stripped.startswith("- "):
                break
            kv = _split_yaml_mapping_line(stripped)
            if kv is None:
                raise YamlParseError(f"line {idx + 1}: malformed YAML mapping entry: {stripped!r}")
            key, rest = kv
            if key == "<<":
                raise YamlParseError(f"line {idx + 1}: unsupported YAML merge key '<<'")
            if key in mapping:
                raise YamlParseError(f"line {idx + 1}: duplicate YAML mapping key {key!r}")
            val, idx = self._parse_mapping_value(rest, idx, map_indent)
            mapping[key] = val
        return idx

    def _parse_node(self, start_idx: int, node_indent: int) -> Tuple[object, int]:
        stripped = self.raw_lines[start_idx].strip()
        if stripped == "-" or stripped.startswith("- "):
            return self._parse_block_sequence(start_idx, node_indent)
        if stripped[0] in ("{", "["):
            return self._collect_flow(stripped, start_idx + 1)
        if _split_yaml_mapping_line(stripped) is not None:
            mapping: Dict[str, object] = {}
            next_idx = self._parse_mapping_entries_into(mapping, start_idx, node_indent)
            return mapping, next_idx
        return self._parse_inline_value(stripped, start_idx + 1, node_indent)

    def parse(self) -> Dict[str, object]:
        idx = self._next_significant(0)
        if idx < self.n and self.raw_lines[idx].strip() == "---":
            idx = self._next_significant(idx + 1)
        if idx >= self.n:
            return {}
        if self._line_indent(idx) != 0:
            raise YamlParseError(f"line {idx + 1}: root YAML node must not be indented")
        root_val, next_idx = self._parse_node(idx, 0)
        rem = self._next_significant(next_idx)
        if rem < self.n:
            if self.raw_lines[rem].strip() == "...":
                rem = self._next_significant(rem + 1)
            if rem < self.n:
                raise YamlParseError(f"line {rem + 1}: unexpected trailing YAML content")
        if not isinstance(root_val, dict):
            raise YamlParseError("GitHub Actions workflow root must be a YAML mapping")
        return root_val


def parse_yaml_workflow(text: str) -> Dict[str, object]:
    """Parse a GitHub Actions YAML workflow into a Python dict, failing closed on errors."""
    raw_lines = text.splitlines()
    for line_no, raw in enumerate(raw_lines, start=1):
        if raw.lstrip(" ").startswith("\t"):
            raise YamlParseError(f"line {line_no}: tab indentation is invalid in YAML")
    return _YamlWorkflowParser(raw_lines).parse()
