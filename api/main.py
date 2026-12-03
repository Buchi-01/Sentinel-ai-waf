"""
api/main.py

FastAPI application entrypoint. Wires the SentinelMiddleware (WAF
enforcement) and the management API routes together, and exposes a couple
of intentionally vulnerable-looking demo endpoints purely so the WAF has
something to protect when you run it locally.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

from api.middleware import SentinelMiddleware
from api.routes import router
from configs.config_loader import get_config
from storage.logger import get_logger

logger = get_logger("sentinel.main")

app = FastAPI(
    title="SentinelAI-WAF",
    description="AI-powered Web Application Firewall with ML-based threat detection.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SentinelMiddleware)

app.include_router(router)


# ---------------------------------------------------------------------------
# Demo "protected application" endpoints. In a real deployment SentinelAI-WAF
# sits in front of your actual application; these exist only so you can send
# traffic through the WAF locally and see Allow/Log/CAPTCHA/Block in action.
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def demo_storefront() -> str:
    return """
<!DOCTYPE html>
<html>
<head>
<title>ShopDemo — Protected by SentinelAI-WAF</title>
<style>
  body { font-family: -apple-system, Arial, sans-serif; max-width: 640px; margin: 60px auto; background: #0f1117; color: #e6e6e6; }
  h1 { color: #4da3ff; }
  input, button { padding: 10px; font-size: 15px; border-radius: 6px; border: 1px solid #333; }
  input { width: 70%; background: #1c1f28; color: #fff; }
  button { background: #4da3ff; color: #000; border: none; cursor: pointer; margin-left: 6px; }
  #result { margin-top: 20px; padding: 15px; border-radius: 8px; white-space: pre-wrap; }
  .ok { background: #143d1f; border: 1px solid #2e7d32; }
  .blocked { background: #3d1414; border: 1px solid #c62828; }
</style>
</head>
<body>
  <h1>🛒 ShopDemo</h1>
  <p>A fake online store, protected behind SentinelAI-WAF. Try a normal search, then try an attack payload.</p>
  <input id="q" placeholder="Search products..." value="running shoes">
  <button onclick="doSearch()">Search</button>
  <div id="result"></div>

<script>
async function doSearch() {
  const q = document.getElementById('q').value;
  const resultDiv = document.getElementById('result');
  resultDiv.className = '';
  resultDiv.textContent = 'Loading...';
  try {
    const resp = await fetch('/demo/search?q=' + encodeURIComponent(q));
    const data = await resp.json();
    if (resp.status === 403 || resp.status === 429) {
      resultDiv.className = 'blocked';
      resultDiv.textContent = '🚫 BLOCKED BY SENTINELAI-WAF\\n\\n' + JSON.stringify(data, null, 2);
    } else {
      resultDiv.className = 'ok';
      resultDiv.textContent = '✅ Request allowed\\n\\n' + JSON.stringify(data, null, 2);
    }
  } catch (e) {
    resultDiv.className = 'blocked';
    resultDiv.textContent = 'Error: ' + e;
  }
}
</script>
</body>
</html>
"""


@app.get("/demo/search")
def demo_search(q: str = "") -> dict:
    return {"query": q, "results": []}


@app.post("/demo/login")
def demo_login(payload: dict) -> dict:
    return {"received": payload}


@app.get("/demo/products/{product_id}")
def demo_product(product_id: str) -> dict:
    return {"product_id": product_id}


@app.on_event("startup")
def on_startup() -> None:
    cfg = get_config().data
    logger.info(
        "SentinelAI-WAF starting | environment=%s | enforce_mode=%s",
        cfg.app.environment, cfg.app.enforce_mode,
    )


if __name__ == "__main__":
    import uvicorn

    cfg = get_config().data
    uvicorn.run("api.main:app", host=cfg.app.api_host, port=cfg.app.api_port, reload=True)