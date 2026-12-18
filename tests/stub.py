"""A stand-in for util.sh: records each command and answers from a list of rules."""
import subprocess


class StubSh:
    def __init__(self, rules=()):
        """rules: (prefix tuple, returncode, stdout). The first rule whose prefix starts the
        command answers it; unmatched commands succeed with empty output."""
        self.rules = list(rules)
        self.calls = []

    def __call__(self, *args, check=True, ns=None, timeout=60):
        self.calls.append(list(args))
        for prefix, rc, out in self.rules:
            if tuple(args[:len(prefix)]) == tuple(prefix):
                if isinstance(rc, BaseException):
                    raise rc
                if check and rc != 0:
                    raise RuntimeError(f"{args} failed")
                return subprocess.CompletedProcess(list(args), rc, out, "")
        return subprocess.CompletedProcess(list(args), 0, "", "")
