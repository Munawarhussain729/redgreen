package sandbox

// probeJS runs inside the probe container, which is attached only to the
// internal network. It is the only code that sends requests, and it can
// reach only the host "app". It sends no credentials and reads no environment.
const probeJS = `// redgreen sandbox probe. Sends requests only to the app alias.
const http = require("http");
const fs = require("fs");
const HOST = "app";
const TIMEOUT_MS = 5000;
const spec = JSON.parse(fs.readFileSync("/probe/spec.json", "utf8"));

function send(method, path, body) {
  return new Promise((resolve) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const headers = data === null ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(data) };
    const req = http.request({ host: HOST, port: spec.port, method: method, path: path, headers: headers, timeout: TIMEOUT_MS }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (c) => { if (text.length < 4096) text += c; });
      res.on("end", () => resolve({ status: res.statusCode, body: text.slice(0, 4096) }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ error: e.message }));
    if (data !== null) req.write(data);
    req.end();
  });
}

async function waitReady() {
  const deadline = Date.now() + spec.readyTimeoutMs;
  while (Date.now() < deadline) {
    const r = await send("GET", spec.readyPath);
    if (r.status !== undefined) return true;
    await new Promise((s) => setTimeout(s, 250));
  }
  return false;
}

(async () => {
  const out = { ready: false, before: {}, write: {}, after: {} };
  try {
    out.ready = await waitReady();
    if (out.ready) {
      out.before = await send("GET", spec.readPath);
      const body = ["POST", "PUT", "PATCH"].includes(spec.method) ? {} : undefined;
      out.write = await send(spec.method, spec.path, body);
      out.after = await send("GET", spec.readPath);
    }
  } catch (e) {
    out.error = String(e && e.message);
  }
  process.stdout.write("\n" + JSON.stringify(out) + "\n");
})();
`

// probeSpec is the request the probe replays. The host is fixed in probeJS.
type probeSpec struct {
	Port           int    `json:"port"`
	ReadyPath      string `json:"readyPath"`
	ReadyTimeoutMs int    `json:"readyTimeoutMs"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	ReadPath       string `json:"readPath"`
}

// probeResult is the probe's single JSON line on stdout.
type probeResult struct {
	Ready  bool     `json:"ready"`
	Error  string   `json:"error,omitempty"`
	Before Response `json:"before"`
	Write  Response `json:"write"`
	After  Response `json:"after"`
}

func (p probeResult) observation() Observation {
	return Observation{Ready: p.Ready, Error: p.Error, Before: p.Before, Write: p.Write, After: p.After}
}
