"""Shared LLM factory — uses Ollama llama3.1:8b for all nodes (free, local).
Switch to ChatOpenAI when the OpenAI account has credits."""
import os
import re


def get_llm():
    """Return the configured LLM. Prefers Ollama for local dev."""
    openai_key = os.getenv("OPENAI_API_KEY", "")
    use_ollama = os.getenv("USE_OLLAMA", "true").lower() != "false"

    if use_ollama or not openai_key:
        from langchain_ollama import ChatOllama
        return ChatOllama(
            model=os.getenv("OLLAMA_MODEL", "llama3.1:8b"),
            temperature=0,
            format="json",
        )
    else:
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(model="gpt-4o-mini", temperature=0)


def extract_json(text: str) -> dict:
    """Extract JSON from LLM output robustly — handles markdown fences and prose."""
    # Try direct parse first
    try:
        return json_loads(text.strip())
    except Exception:
        pass

    # Strip markdown fences
    clean = re.sub(r"```(?:json)?", "", text).replace("```", "").strip()
    try:
        return json_loads(clean)
    except Exception:
        pass

    # Find first {...} block
    match = re.search(r"\{.*\}", clean, re.DOTALL)
    if match:
        try:
            return json_loads(match.group(0))
        except Exception:
            pass

    return {}


def json_loads(s: str) -> dict:
    import json
    return json.loads(s)
