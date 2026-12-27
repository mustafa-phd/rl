"""Lazy PEP 562 facade for `verifier.parsers`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    '.parse_fence_info': (
        'CargoWorkspaceContext', 'FeatureActivation', '_FENCE_INFO_SPLIT_RE', '_HTTP_SCHEME_RE',
        '_parse_commonmark_link_destination', '_parse_commonmark_link_text_end',
        '_skip_inline_code_span', 'collect_all_declared_dep_extra_features',
        'expand_feature_activations', 'extract_markdown_http_link_urls', 'is_rust_fence_info',
        'parse_fence_info_tokens',
    ),
    '.cargo_workspace_resolver': (
        'CargoWorkspaceResolver', 'YamlParseError', '_BLOCK_SCALAR_HEADER_RE',
        '_YAML_ANCHOR_OR_ALIAS_RE', '_YAML_EXPLICIT_TAG_RE',
        '_check_unsupported_yaml_value_prefix', '_parse_double_quoted_str',
        '_parse_single_quoted_str', '_strip_yaml_inline_comment',
        'get_shared_workspace_resolver',
    ),
    '.yaml_flow_parser': ('_FlowParser', '_flow_collection_is_balanced', '_split_yaml_mapping_line'),
    '.parse_yaml_workflow': ('_YamlWorkflowParser', 'parse_yaml_workflow'),
}
_SYMBOL_TO_MODULE: Dict[str, str] = {sym: mod for mod, syms in _EXPORTS.items() for sym in syms}
_STDLIB_EXPORTS = frozenset({'pathlib', 're'})

def __getattr__(name: str) -> Any:
    mod_name = _SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name, __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    if name in _STDLIB_EXPORTS:
        val = importlib.import_module(name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_SYMBOL_TO_MODULE) | set(_STDLIB_EXPORTS))
