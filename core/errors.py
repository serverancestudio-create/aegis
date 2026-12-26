"""Project errors."""


class AegisError(Exception):
    pass


class ScopeError(AegisError):
    pass


class BlockedError(AegisError):
    """An action was blocked by the Scope & Safety engine."""


class ValidationError(AegisError):
    pass


class SandboxUnavailable(AegisError):
    pass


class CancelledError(AegisError):
    pass
