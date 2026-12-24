"""Stand-in for praisonaiagents.hooks, only for test/hook-rules.test.ts. The test in examples/ uses the real package."""
HOOKS = {}


class HookResult:
    def __init__(self, decision="allow", reason=None):
        self.decision, self.reason = decision, reason

    @classmethod
    def allow(cls, reason=None):
        return cls("allow", reason)

    @classmethod
    def deny(cls, reason):
        return cls("deny", reason)


def add_hook(event, fn, matcher=None):
    HOOKS[event] = fn
    return event
