"""Stand-in for crewai.hooks: keeps the hooks and treats an error in one as CrewAI does (the call then runs)."""
BEFORE, AFTER = [], []
register_before_tool_call_hook = BEFORE.append
register_after_tool_call_hook = AFTER.append


def blocked(context):
    for hook in BEFORE:
        try:
            if hook(context) is False:
                return True
        except Exception:  # noqa: BLE001
            pass
    return False
