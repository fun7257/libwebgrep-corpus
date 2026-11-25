"""Walk tree Python fixture module."""
MARKER = "WALK_TREE_NEEDLE"

def summarize(items: list[str]) -> int:
    return sum(len(x) for x in items)
