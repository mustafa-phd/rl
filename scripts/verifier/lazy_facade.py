"""Layer-0 PEP 562 lazy facade factory shared by `scripts/verifier/**/__init__.py`."""

from __future__ import annotations

import importlib
from typing import AbstractSet, Any, Callable, Dict, List, Mapping, MutableMapping, Tuple


def make_lazy_facade(
    package_name: str,
    namespace: MutableMapping[str, Any],
    exports: Mapping[str, Tuple[str, ...]] = (),
    *,
    stdlib_exports: AbstractSet[str] = frozenset(),
    submodules: AbstractSet[str] = frozenset(),
) -> Tuple[Dict[str, str], Callable[[str], Any], Callable[[], List[str]]]:
    """Build `(symbol_to_module, __getattr__, __dir__)` for a PEP 562 lazy package facade."""
    symbol_to_module: Dict[str, str] = (
        {sym: mod for mod, syms in exports.items() for sym in syms}
        if isinstance(exports, Mapping)
        else {}
    )
    stdlib_set = frozenset(stdlib_exports)
    submod_set = frozenset(submodules)

    def _lazy_getattr(name: str) -> Any:
        mod_name = symbol_to_module.get(name)
        if mod_name is not None:
            mod = importlib.import_module(mod_name, package_name)
            val = getattr(mod, name)
            namespace[name] = val
            return val
        if name in submod_set:
            mod = importlib.import_module(f".{name}", package_name)
            namespace[name] = mod
            return mod
        if name in stdlib_set:
            val = importlib.import_module(name)
            namespace[name] = val
            return val
        raise AttributeError(f"module {package_name!r} has no attribute {name!r}")

    def _lazy_dir() -> List[str]:
        return sorted(set(namespace) | set(symbol_to_module) | submod_set | stdlib_set)

    return symbol_to_module, _lazy_getattr, _lazy_dir
