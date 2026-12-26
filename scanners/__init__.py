"""Scanner registry."""
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult)  # noqa: F401
from scanners.source_semgrep import SemgrepScanner  # noqa: F401
from scanners.source_bandit import BanditScanner  # noqa: F401
from scanners.secrets_gitleaks import GitleaksScanner  # noqa: F401
from scanners.deps_trivy import TrivyScanner  # noqa: F401
from scanners.missing_tools import (CppcheckScanner, FlawfinderScanner,  # noqa: F401
                                    OsvScanner, ShellcheckScanner)


def default_scanners():
    return [SemgrepScanner(), BanditScanner(), GitleaksScanner(),
            TrivyScanner(), CppcheckScanner(), ShellcheckScanner(),
            FlawfinderScanner(), OsvScanner()]
