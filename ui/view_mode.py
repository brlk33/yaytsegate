"""The detailed view (spec item 106): full paths, every file of an app and technical details. Off by default."""
ADVANCED = [False]


def advanced():
    """True when the person asked for the detailed view in Settings → App."""
    return ADVANCED[0]
