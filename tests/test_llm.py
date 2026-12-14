"""The client for the optional LLM, tested against a tiny local HTTP server instead of a real model."""

import asyncio
import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mirage import llm


@pytest.fixture
def fake_api():
    """Returns (url, requests, reply). Change reply["body"] to choose the answer."""
    requests, reply = [], {"body": {}}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append((dict(self.headers), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(reply["body"]).encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1/chat/completions", requests, reply
    server.shutdown()
    server.server_close()


def test_sends_the_question_and_cleans_the_answer(cfg, fake_api):
    url, requests, reply = fake_api
    reply["body"] = {"choices": [{"message": {"content": "<think>hmm</think>\n```bash\ntotal 0\n```"}}]}
    messages = [{"role": "user", "content": "ls"}]
    answer = asyncio.run(llm.chat(replace(cfg, llm_url=url, llm_api_key="test-key"), messages))
    headers, payload = requests[0]
    assert answer == "total 0"
    assert payload["messages"] == messages and headers["Authorization"] == "Bearer test-key"


def test_strange_answer_is_an_llm_error(cfg, fake_api):
    url, _, reply = fake_api
    reply["body"] = {"error": "overloaded"}
    with pytest.raises(llm.LLMError, match="unexpected response"):
        asyncio.run(llm.chat(replace(cfg, llm_url=url), []))


def test_no_server_is_an_llm_error(cfg):
    with pytest.raises(llm.LLMError):
        asyncio.run(llm.chat(replace(cfg, llm_url="http://127.0.0.1:9/"), []))
