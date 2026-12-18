"""Hooks: extra work around a tunnel (keep a file in sync, tell an app about the new port).
Configured per instance as `hooks: [{"type": ..., ...options}]`. Register new ones in HOOKS."""
from .base import Hook
from .qbittorrent import QbittorrentHook
from .server_env_file import ServerEnvFileHook

HOOKS = {"qbittorrent": QbittorrentHook, "server_env_file": ServerEnvFileHook}

__all__ = ["Hook", "HOOKS"]
