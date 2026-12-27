"""Non-Rust structured parsers for scripts/verifier/:
  1. Markdown fenced-code info-string tokenizer & CommonMark HTTP link extractor.
  2. Cargo workspace manifest / feature activation resolver.
  3. GitHub Actions YAML workflow parser.

All Rust 2024 lexing and AST checks live in compiled Rust inside `ex-guard-audit`.
"""

from __future__ import annotations


import pathlib
import re

from .parse_fence_info import (
    CargoWorkspaceContext, FeatureActivation, _FENCE_INFO_SPLIT_RE, _HTTP_SCHEME_RE,
    _parse_commonmark_link_destination, _parse_commonmark_link_text_end,
    _skip_inline_code_span, collect_all_declared_dep_extra_features,
    expand_feature_activations, extract_markdown_http_link_urls, is_rust_fence_info,
    parse_fence_info_tokens,
)
from .cargo_workspace_resolver import (
    CargoWorkspaceResolver, YamlParseError, _BLOCK_SCALAR_HEADER_RE, _YAML_ANCHOR_OR_ALIAS_RE,
    _YAML_EXPLICIT_TAG_RE, _check_unsupported_yaml_value_prefix, _parse_double_quoted_str,
    _parse_single_quoted_str, _strip_yaml_inline_comment, get_shared_workspace_resolver,
)
from .yaml_flow_parser import _FlowParser, _flow_collection_is_balanced, _split_yaml_mapping_line
from .parse_yaml_workflow import _YamlWorkflowParser, parse_yaml_workflow
