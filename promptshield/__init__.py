"""PromptShield — a security firewall for LLM applications."""
from .firewall import OutputVerdict, PromptShield, ShieldConfig, Verdict

__all__ = ["PromptShield", "ShieldConfig", "Verdict", "OutputVerdict"]
__version__ = "1.2.0"
