"""Per-file clean restore-point selection.

For each file, walk its version chain; the restore point is the newest version
that precedes the first flagged (suspicious) transition. Files never flagged
are restored to their newest version, so legitimate recent edits are kept
(unlike whole-snapshot rollback).
"""


def select_restore_points(versions_by_file, flagged):
    """versions_by_file: {path: [v0, v1, ...] sorted}
    flagged: set of (path, v) meaning transition (prev -> v) was flagged."""
    out = {}
    for path, vs in versions_by_file.items():
        choice = vs[-1]
        for i, v in enumerate(vs):
            if (path, v) in flagged:
                choice = vs[i - 1] if i > 0 else None
                break
        out[path] = choice
    return out
