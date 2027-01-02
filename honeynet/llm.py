"""The only file that talks to the model.

Any OpenAI-compatible chat API. Settings come from the environment or a .env file:
    LLM_BASE_URL   e.g. https://api.example.com/v1
    LLM_API_KEY
    LLM_MODEL
    LLM_TIMEOUT    seconds to wait for one reply (default 600). Slow hosted models need it.
Each one can be set for a single step by adding _<STEP>, e.g. LLM_MODEL_PCAP_VERDICT, or
LLM_BASE_URL_SURICATA_VERDICT=http://localhost:11434/v1 to send only Suricata to a local Ollama.

Uses only the standard library, so there is nothing extra to install.
Retries 429/5xx a few times. TODO: a disk cache, and a tool-using agent loop (run_agent).
"""
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request

from .config import REPO_ROOT

try:
    from dotenv import load_dotenv
    load_dotenv(REPO_ROOT / ".env")
except ImportError:
    pass


def _ssl_context():
    """python.org builds on macOS ship without root certificates; certifi has them."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return None


RETRIES = 3
RETRY_CODES = {429, 500, 502, 503, 504}


def setting(step, name, default=""):
    """NAME_<STEP> if set, else NAME, else the default."""
    return os.getenv(f"{name}_{step.upper()}") or os.getenv(name) or default


def model_for(step):
    return setting(step, "LLM_MODEL")


def configured(step):
    return bool(setting(step, "LLM_BASE_URL") and setting(step, "LLM_API_KEY") and model_for(step))


def check(step="pcap_verdict"):
    """Test the settings with one tiny request. Prints what it finds, never the key. Returns True if it works."""
    base, key, model = setting(step, "LLM_BASE_URL"), setting(step, "LLM_API_KEY"), model_for(step)
    print(f"Settings for step {step}")
    print(f"LLM_BASE_URL: {base or 'MISSING'}")
    print(f"LLM_API_KEY:  {'set (' + str(len(key)) + ' characters)' if key else 'MISSING'}")
    print(f"LLM_MODEL:    {model or 'MISSING'}")
    if not (base and key and model):
        print(f"\nFill in the missing values in {REPO_ROOT / '.env'} (see .env.example).")
        return False
    try:
        reply = chat(step, "Reply with the single word: ok", "ping", timeout=60)
    except urllib.error.HTTPError as e:
        hints = {401: "the key is wrong or expired", 403: "the key is not allowed to use this model",
                 404: "wrong LLM_BASE_URL (it usually ends in /v1) or wrong model name",
                 429: "rate limited, wait a bit and retry"}
        print(f"\nFAILED: HTTP {e.code}, {hints.get(e.code, 'see the message below')}")
        print(e.read().decode(errors="replace")[:300])
        return False
    except Exception as e:
        print(f"\nFAILED: {type(e).__name__}: {e}")
        return False
    print(f"\nOK. The model replied: {reply.strip()[:80]!r}")
    return True


def parse_json(text):
    """A reply's JSON without a <think> block or ``` fences. Raises ValueError if it is not JSON."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    return json.loads(text.removeprefix("```json").removeprefix("```").removesuffix("```").strip())


def chat(step, system, user, timeout=None):
    """Send one system+user message, return the model's text reply."""
    timeout = timeout or float(setting(step, "LLM_TIMEOUT", "600"))
    url = setting(step, "LLM_BASE_URL").rstrip("/")
    if not url.endswith("/chat/completions"):  # accept either the base URL or the full endpoint
        url += "/chat/completions"
    body = json.dumps({
        "model": model_for(step),
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "temperature": 0,
    }).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {setting(step, 'LLM_API_KEY')}"})
    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
                return json.load(resp)["choices"][0]["message"]["content"]
        except urllib.error.HTTPError as e:
            # 429 and 5xx are usually temporary (rate limit, overloaded provider); anything else is our mistake
            if e.code not in RETRY_CODES or attempt == RETRIES:
                raise
            wait = 5 * 3 ** attempt  # 5s, 15s, 45s
            print(f"LLM returned HTTP {e.code}, retrying in {wait}s ({attempt + 1}/{RETRIES})", flush=True)
            time.sleep(wait)
