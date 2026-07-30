"""
Configuration Loader (Hydra)
=============================
Loads YAML configuration from configs/config.yaml via Hydra's compose API,
which is safe to call outside the standard @hydra.main() decorator
(compatible with Streamlit's non-standard entry point).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from omegaconf import DictConfig, OmegaConf

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "configs"
_CONFIG_NAME = "config"

_cached_cfg: DictConfig | None = None


def load_config(overrides: list[str] | None = None) -> DictConfig:
    """
    Load Hydra config using the compose API (no @hydra.main required).

    Args:
        overrides: Optional list of Hydra override strings, e.g.
                   ["httpx.threads=100", "ai.model=gpt-4o-mini"]

    Returns:
        OmegaConf DictConfig with the merged configuration.
    """
    global _cached_cfg
    if _cached_cfg is not None and not overrides:
        return _cached_cfg

    try:
        from hydra import compose, initialize_config_dir
        from hydra.core.global_hydra import GlobalHydra

        # Clear any existing Hydra state (important in Streamlit reruns)
        GlobalHydra.instance().clear()

        with initialize_config_dir(
            config_dir=str(_CONFIG_DIR.resolve()),
            job_name="red_team_scanner",
            version_base=None,
        ):
            cfg = compose(config_name=_CONFIG_NAME, overrides=overrides or [])

        _cached_cfg = cfg
        return cfg

    except ImportError:
        # Fallback: plain OmegaConf YAML load (no Hydra required)
        cfg_path = _CONFIG_DIR / f"{_CONFIG_NAME}.yaml"
        cfg = OmegaConf.load(cfg_path)
        _cached_cfg = cfg
        return cfg


def get(key: str, default: Any = None) -> Any:
    """
    Convenience accessor for dot-notation config keys.

    Example:
        get("httpx.threads")        → 50
        get("ai.model")             → "gpt-4o"
        get("missing.key", "fallback") → "fallback"
    """
    cfg = load_config()
    try:
        keys = key.split(".")
        node = cfg
        for k in keys:
            node = node[k]
        return node
    except (KeyError, Exception):
        return default


def resolve_tool_path(tool_name: str) -> str:
    """
    Resolve the binary path for a Go tool (httpx / katana / nuclei).
    Priority order:
      1. configs/config.yaml tools.<tool_name>_bin (if non-empty)
      2. System PATH (which <tool_name>)
      3. ~/go/bin/<tool_name>

    Args:
        tool_name: One of 'httpx', 'katana', 'nuclei'.

    Returns:
        Absolute path string to the tool binary.

    Raises:
        FileNotFoundError if the binary cannot be located.
    """
    import shutil

    cfg_key = f"tools.{tool_name}_bin"
    configured = get(cfg_key, "")

    if configured:
        p = Path(configured).expanduser()
        if p.is_file():
            return str(p)

    # System PATH
    found = shutil.which(tool_name)
    if found:
        return found

    # ~/go/bin fallback
    go_bin = Path.home() / "go" / "bin" / tool_name
    if go_bin.is_file():
        return str(go_bin)

    raise FileNotFoundError(
        f"Cannot locate '{tool_name}' binary. "
        f"Install it with: go install github.com/projectdiscovery/{tool_name}/...@latest"
    )
