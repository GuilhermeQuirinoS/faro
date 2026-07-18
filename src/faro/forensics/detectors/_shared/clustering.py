"""Shared clustering primitives — moved from ``detect.py`` verbatim.

Union–Find + cluster lettering.  Generic; reusable by any detector.
"""

from __future__ import annotations


class _UnionFind:
    """Disjoint-set / union–find data structure for connected components."""

    def __init__(self, items):
        self.parent = {x: x for x in items}

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        self.parent[self.find(a)] = self.find(b)


def _letter(idx: int) -> str:
    """0→A, 1→B, … 25→Z, 26→AA, 27→AB, …"""
    letters = ""
    idx += 1
    while idx:
        idx, rem = divmod(idx - 1, 26)
        letters = chr(65 + rem) + letters
    return letters
