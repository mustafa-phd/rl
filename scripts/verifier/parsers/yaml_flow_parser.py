"""Submodule `yaml_flow_parser` for `verifier.parsers`."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .cargo_workspace_resolver import (
    YamlParseError, _check_unsupported_yaml_value_prefix, _parse_double_quoted_str,
    _parse_single_quoted_str,
)


class _FlowParser:
    """Recursive-descent parser for YAML flow mappings `{...}` and sequences `[...]`."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0

    def _skip_ws_and_comments(self) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in " \t\r\n":
                self.pos += 1
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse(self) -> object:
        self._skip_ws_and_comments()
        val = self._parse_value()
        self._skip_ws_and_comments()
        if self.pos != self.n:
            raise YamlParseError(
                f"unexpected trailing content in YAML flow expression: {self.text[self.pos:]!r}"
            )
        return val

    def _parse_value(self) -> object:
        self._skip_ws_and_comments()
        if self.pos >= self.n:
            raise YamlParseError("unexpected end of YAML flow expression")
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_mapping()
        if ch == "[":
            return self._parse_sequence()
        if ch == '"':
            val, self.pos = _parse_double_quoted_str(self.text, self.pos)
            return val
        if ch == "'":
            val, self.pos = _parse_single_quoted_str(self.text, self.pos)
            return val
        if ch in ("}", "]", ","):
            raise YamlParseError(f"unexpected flow delimiter {ch!r}")
        return self._parse_plain_scalar(stop_on_colon=False)

    def _parse_key(self) -> str:
        self._skip_ws_and_comments()
        if self.pos >= self.n:
            raise YamlParseError("unexpected end of YAML flow mapping key")
        ch = self.text[self.pos]
        if ch == '"':
            val, self.pos = _parse_double_quoted_str(self.text, self.pos)
            return val
        if ch == "'":
            val, self.pos = _parse_single_quoted_str(self.text, self.pos)
            return val
        if ch in ("{", "[", "}", "]", ","):
            raise YamlParseError(f"unsupported or invalid flow mapping key starting with {ch!r}")
        key = self._parse_plain_scalar(stop_on_colon=True)
        if not key:
            raise YamlParseError("empty key in YAML flow mapping")
        return key

    def _parse_plain_scalar(self, *, stop_on_colon: bool) -> str:
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (",", "]", "}", "\r", "\n"):
                break
            if ch == "#" and self.pos > start and self.text[self.pos - 1].isspace():
                break
            if stop_on_colon and ch == ":":
                nxt = self.text[self.pos + 1] if self.pos + 1 < self.n else ""
                if not nxt or nxt in " \t\r\n,]}":
                    break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        _check_unsupported_yaml_value_prefix(raw)
        return raw

    def _parse_mapping(self) -> Dict[str, object]:
        assert self.text[self.pos] == "{"
        self.pos += 1
        result: Dict[str, object] = {}
        self._skip_ws_and_comments()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return result
        while True:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] == "}":
                self.pos += 1
                return result
            key = self._parse_key()
            if key == "<<":
                raise YamlParseError("unsupported YAML merge key '<<'")
            if key in result:
                raise YamlParseError(f"duplicate key {key!r} in YAML flow mapping")
            self._skip_ws_and_comments()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise YamlParseError(f"expected ':' after key {key!r} in YAML flow mapping")
            self.pos += 1
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] in (",", "}"):
                val: object = None
            else:
                val = self._parse_value()
            result[key] = val
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == "}":
                self.pos += 1
                return result
            raise YamlParseError(
                f"expected ',' or '}}' in YAML flow mapping, got {self.text[self.pos]!r}"
            )

    def _parse_sequence(self) -> List[object]:
        assert self.text[self.pos] == "["
        self.pos += 1
        result: List[object] = []
        self._skip_ws_and_comments()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return result
        while True:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow sequence '['")
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            result.append(self._parse_value())
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow sequence '['")
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            raise YamlParseError(
                f"expected ',' or ']' in YAML flow sequence, got {self.text[self.pos]!r}"
            )


def _split_yaml_mapping_line(content: str) -> Optional[Tuple[str, str]]:
    """Split a block mapping line `key: rest` into `(decoded_key, raw_rest)`, or None."""
    n = len(content)
    if not content:
        return None
    if content[0] == '"':
        key, after = _parse_double_quoted_str(content, 0)
        rest_part = content[after:].lstrip(" ")
        if rest_part.startswith(":") and (len(rest_part) == 1 or rest_part[1].isspace()):
            return key, rest_part[1:].strip()
        return None
    if content[0] == "'":
        key, after = _parse_single_quoted_str(content, 0)
        rest_part = content[after:].lstrip(" ")
        if rest_part.startswith(":") and (len(rest_part) == 1 or rest_part[1].isspace()):
            return key, rest_part[1:].strip()
        return None

    # Unquoted key: scan to first `:` followed by whitespace or EOL
    for i, ch in enumerate(content):
        if ch == ":":
            if i + 1 == n or content[i + 1].isspace():
                key = content[:i].strip()
                if not key:
                    return None
                _check_unsupported_yaml_value_prefix(key)
                return key, content[i + 1 :].strip()
    return None


def _flow_collection_is_balanced(text: str) -> bool:
    """Return True if all `{}` and `[]` in `text` are balanced (respecting quotes/comments)."""
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif not in_single and not in_double:
            if ch == "#" and (i == 0 or text[i - 1].isspace()):
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch in ("{", "["):
                depth += 1
            elif ch in ("}", "]"):
                depth -= 1
                if depth < 0:
                    raise YamlParseError(f"unexpected closing delimiter {ch!r}")
        i += 1
    if in_single or in_double:
        return False
    return depth == 0
