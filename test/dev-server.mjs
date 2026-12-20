// 로컬 미리보기: Node http → Web Request 로 변환해 worker.fetch 호출.
import http from "node:http";
import worker from "../src/worker.js";

const PORT = process.env.PORT || 8787;
const server = http.createServer(async (req, res) => {
  const url = "http://" + (req.headers.host || "127.0.0.1:" + PORT) + req.url;
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const request = new Request(url, {
    method: req.method,
    headers: req.headers,
    body: ["GET", "HEAD"].includes(req.method) ? undefined : body,
  });
  try {
    const resp = await worker.fetch(request, {});
    res.statusCode = resp.status;
    resp.headers.forEach((v, k) => res.setHeader(k, v));
    res.end(Buffer.from(await resp.arrayBuffer()));
  } catch (e) {
    res.statusCode = 500;
    res.end("dev-server error: " + String(e));
  }
});
server.listen(PORT, "127.0.0.1", () => console.log("dev server on http://127.0.0.1:" + PORT));
