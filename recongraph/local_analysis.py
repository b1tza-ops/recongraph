"""Send an aggregate triage brief to the local Ollama API on explicit request."""
from __future__ import annotations

import json
import re
import unicodedata

import requests

from .assessment import analysis_brief

OLLAMA_ENDPOINT = "http://127.0.0.1:11434/api/generate"
MAX_RESPONSE_BYTES = 256 * 1024
_MODEL_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}")


def analyze(summary: dict, model: str) -> str:
    if not _MODEL_NAME.fullmatch(model) or model.lower().endswith((":cloud", "-cloud")):
        raise ValueError("Specify an installed local Ollama model, for example llama3.2")
    request = {
        "model": model,
        "prompt": analysis_brief(summary),
        "stream": False,
        "options": {"num_predict": 768},
    }
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.post(OLLAMA_ENDPOINT, json=request, timeout=(3, 120), stream=True,
                              allow_redirects=False) as response:
                if response.status_code != 200:
                    raise ValueError(f"Local Ollama returned HTTP {response.status_code}. Check the installed model.")
                body = bytearray()
                for chunk in response.iter_content(chunk_size=4096):
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ValueError("Local Ollama response exceeds the size limit")
    except requests.RequestException as ex:
        raise ValueError("Could not get a response from Ollama on localhost:11434") from ex

    try:
        payload = json.loads(body)
        text = payload["response"]
        if payload.get("done") is not True or not isinstance(text, str):
            raise ValueError("Incomplete response")
    except (KeyError, TypeError, ValueError, RecursionError) as ex:
        raise ValueError("Local Ollama returned an invalid generation response") from ex
    # Terminal escape sequences and formatting controls must not be interpreted as commands.
    clean = "".join(ch for ch in text if ch in "\n\t" or not unicodedata.category(ch).startswith("C")).strip()
    if not clean:
        raise ValueError("Local Ollama returned an empty analysis")
    return clean
