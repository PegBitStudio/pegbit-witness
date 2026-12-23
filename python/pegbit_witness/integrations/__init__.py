"""
PegBit Witness — Framework Integrations (LangChain, LlamaIndex, OpenAI)
"""

from .langchain import WitnessCallbackHandler
from .openai import wrap_openai

__all__ = ["WitnessCallbackHandler", "wrap_openai"]
