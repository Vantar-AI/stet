"""Stand-in for claude-agent-sdk, only for test/hook-rules.test.ts. The tests in examples/ use the real package."""
from dataclasses import dataclass, field


@dataclass
class HookMatcher:
    matcher: object = None
    hooks: list = field(default_factory=list)
    timeout: object = None
    on_failure: object = None
