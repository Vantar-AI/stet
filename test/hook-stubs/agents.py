"""Stand-in for openai-agents, only for test/hook-rules.test.ts. The tests in examples/ use the real package."""


class RunContextWrapper:
    def __class_getitem__(cls, _):
        return cls


class ToolGuardrailFunctionOutput:
    def __init__(self, kind, info=None):
        self.kind, self.info = kind, info

    @classmethod
    def allow(cls, info=None):
        return cls("allow", info)

    @classmethod
    def reject_content(cls, message, info=None):
        return cls("reject_content", message)


class ToolInputGuardrailData:
    pass


class ToolOutputGuardrailData:
    pass


def function_tool(fn=None, *, timeout=None, timeout_behavior="error_as_result", timeout_error_function=None):
    return fn


def tool_input_guardrail(name=None):
    return lambda fn: fn


tool_output_guardrail = tool_input_guardrail
