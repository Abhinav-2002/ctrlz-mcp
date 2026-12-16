"""Foreign-key cascade traversal and topological ordering utilities."""

from __future__ import annotations

from collections import deque

from ..core.types import ForeignKeyEdge, TableMetadata


def cascade_descendants(
    schema: dict[str, TableMetadata],
    root_table: str,
) -> list[tuple[int, ForeignKeyEdge]]:
    """BFS over ON DELETE CASCADE and ON DELETE SET NULL edges starting at root_table.

    Only CASCADE edges propagate further down the tree; SET NULL edges terminate at the child.
    Includes a visited edge/node guard against self-referential or cyclic FKs.
    """
    result: list[tuple[int, ForeignKeyEdge]] = []
    queue: deque[tuple[str, int]] = deque([(root_table, 1)])
    visited_cascade_edges: set[tuple[str, str, tuple[str, ...]]] = set()

    while queue:
        parent, depth = queue.popleft()
        meta = schema.get(parent)
        if not meta:
            continue
        for edge in meta.fk_children:
            action = edge.on_delete.upper()
            if action not in {"CASCADE", "SET NULL"}:
                continue
            key = (edge.parent_table, edge.child_table, tuple(edge.child_columns))
            if key in visited_cascade_edges:
                continue
            visited_cascade_edges.add(key)
            result.append((depth, edge))
            if action == "CASCADE" and edge.child_table != parent:
                queue.append((edge.child_table, depth + 1))
    return result


def topological_restore_order(
    schema: dict[str, TableMetadata],
    tables: list[str],
) -> list[str]:
    """Order tables so parents are re-inserted before children (for undoing DELETEs)."""
    table_set = list(dict.fromkeys(tables))
    in_set = set(table_set)
    indegree: dict[str, int] = {t: 0 for t in table_set}
    adj: dict[str, set[str]] = {t: set() for t in table_set}

    for child in table_set:
        meta = schema.get(child)
        if not meta:
            continue
        for edge in meta.fk_parents:
            p = edge.parent_table
            if p in in_set and p != child and child not in adj[p]:
                adj[p].add(child)
                indegree[child] += 1

    q = deque([t for t in table_set if indegree[t] == 0])
    ordered: list[str] = []
    while q:
        cur = q.popleft()
        ordered.append(cur)
        for nxt in sorted(adj[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                q.append(nxt)

    # Append any cyclic fallback preserving original order
    for t in table_set:
        if t not in ordered:
            ordered.append(t)
    return ordered


def topological_delete_order(
    schema: dict[str, TableMetadata],
    tables: list[str],
) -> list[str]:
    """Order tables so children are deleted before parents (for undoing INSERTs)."""
    return list(reversed(topological_restore_order(schema, tables)))
