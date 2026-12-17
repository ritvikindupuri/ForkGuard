"""Error types shared across ForkGuard."""


class ForkGuardError(Exception):
    status = 400


class NotFound(ForkGuardError):
    status = 404


class InvalidTransition(ForkGuardError):
    status = 409


class VersionConflict(ForkGuardError):
    status = 409


class SandboxNotRunnable(ForkGuardError):
    status = 409


class RuntimeUnavailable(ForkGuardError):
    status = 500
