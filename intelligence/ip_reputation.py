"""
intelligence/ip_reputation.py

Tracks a rolling reputation score per source IP, plus explicit
whitelist/blacklist management and sliding-window rate limiting. Kept
in-memory (with periodic decay) for speed, with hooks for the storage
layer to persist violations for audit purposes.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Set

from configs.config_loader import get_config


@dataclass
class IPProfile:
    score: float = 0.0
    last_seen: float = field(default_factory=time.time)
    last_decay: float = field(default_factory=time.time)
    request_timestamps: Deque[float] = field(default_factory=deque)
    violation_count: int = 0


class IPReputationTracker:
    """Thread-safe, in-memory per-IP behaviour + reputation tracker."""

    def __init__(self) -> None:
        cfg = get_config().data
        self.default_score = cfg.ip_reputation.default_score
        self.violation_increment = cfg.ip_reputation.violation_increment
        self.decay_per_hour = cfg.ip_reputation.decay_per_hour
        self.max_score = cfg.ip_reputation.max_score

        self.rate_window_seconds = cfg.rate_limiting.window_seconds
        self.rate_max_requests = cfg.rate_limiting.max_requests_per_window
        self.rate_sub_windows = cfg.rate_limiting.sliding_sub_windows
        self.burst_penalty = cfg.rate_limiting.burst_penalty

        self._profiles: Dict[str, IPProfile] = defaultdict(IPProfile)
        self._whitelist: Set[str] = set()
        self._blacklist: Set[str] = set()
        self._lock = threading.Lock()

    # -- reputation -----------------------------------------------------
    def _decay(self, profile: IPProfile) -> None:
        now = time.time()
        hours_elapsed = (now - profile.last_decay) / 3600.0
        if hours_elapsed > 0:
            profile.score = max(0.0, profile.score - hours_elapsed * self.decay_per_hour)
            profile.last_decay = now

    def record_violation(self, ip: str) -> None:
        with self._lock:
            profile = self._profiles[ip]
            self._decay(profile)
            profile.score = min(self.max_score, profile.score + self.violation_increment)
            profile.violation_count += 1
            profile.last_seen = time.time()

    def get_reputation_score(self, ip: str) -> float:
        with self._lock:
            profile = self._profiles[ip]
            self._decay(profile)
            return profile.score

    # -- rate limiting / behaviour profiling -----------------------------
    def register_request(self, ip: str) -> float:
        """Registers a request timestamp and returns a 0-100 behaviour score
        derived from sliding-window request velocity (adaptive rate limiting)."""
        now = time.time()
        with self._lock:
            profile = self._profiles[ip]
            profile.last_seen = now
            profile.request_timestamps.append(now)

            window_start = now - self.rate_window_seconds
            while profile.request_timestamps and profile.request_timestamps[0] < window_start:
                profile.request_timestamps.popleft()

            request_count = len(profile.request_timestamps)
            sub_window = self.rate_window_seconds / max(self.rate_sub_windows, 1)
            recent_start = now - sub_window
            recent_count = sum(1 for t in profile.request_timestamps if t >= recent_start)

            ratio = request_count / max(self.rate_max_requests, 1)
            behaviour_score = min(100.0, ratio * 100)

            # burst detection: disproportionate share of requests in the most
            # recent sub-window relative to the full window average
            expected_per_sub_window = request_count / max(self.rate_sub_windows, 1)
            if recent_count > expected_per_sub_window * 2 and recent_count > 5:
                behaviour_score = min(100.0, behaviour_score + self.burst_penalty)

            return behaviour_score

    def is_rate_limited(self, ip: str) -> bool:
        with self._lock:
            profile = self._profiles[ip]
            window_start = time.time() - self.rate_window_seconds
            active = [t for t in profile.request_timestamps if t >= window_start]
            return len(active) > self.rate_max_requests

    # -- whitelist / blacklist -------------------------------------------
    def whitelist(self, ip: str) -> None:
        with self._lock:
            self._whitelist.add(ip)
            self._blacklist.discard(ip)

    def blacklist(self, ip: str) -> None:
        with self._lock:
            self._blacklist.add(ip)
            self._whitelist.discard(ip)

    def remove_from_lists(self, ip: str) -> None:
        with self._lock:
            self._whitelist.discard(ip)
            self._blacklist.discard(ip)

    def is_whitelisted(self, ip: str) -> bool:
        return ip in self._whitelist

    def is_blacklisted(self, ip: str) -> bool:
        return ip in self._blacklist

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "whitelist": sorted(self._whitelist),
                "blacklist": sorted(self._blacklist),
                "tracked_ips": len(self._profiles),
            }


_tracker_instance: IPReputationTracker | None = None


def get_ip_tracker() -> IPReputationTracker:
    global _tracker_instance
    if _tracker_instance is None:
        _tracker_instance = IPReputationTracker()
    return _tracker_instance
