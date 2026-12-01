"""http-openai Embedder: any OpenAI-compatible /embeddings service
(vLLM, Ollama, TEI, DashScope, Azure OpenAI, ...)."""
import httpx

from ..spi.embedder import Embedder


class HttpEmbedder(Embedder):
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ):
        if not base_url or not model:
            raise ValueError("HttpEmbedder requires base_url and model")
        self.model = model
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        # explicit configured endpoint; do not inherit ambient proxy env
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"), timeout=timeout, headers=headers,
            trust_env=False, transport=transport,
        )

    def embed(self, texts: list[str]) -> list[list[float]]:
        resp = self._client.post("/embeddings", json={"model": self.model, "input": texts})
        resp.raise_for_status()
        data = resp.json()["data"]
        if len(data) != len(texts):
            raise ValueError(f"embeddings response has {len(data)} items for {len(texts)} inputs")
        return [d["embedding"] for d in sorted(data, key=lambda d: d.get("index", 0))]

    def close(self) -> None:
        self._client.close()
