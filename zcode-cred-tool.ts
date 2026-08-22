/**
 * Standalone helper: read this machine's identity, decrypt/encrypt
 * zcode-proxy credentials.json using the same AES-GCM scheme as the proxy.
 * Does not modify zcode-proxy itself.
 */
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

const KIND = "zcode-proxy-credential";
const VERSION = 1;
const UI_PORT = 17880;

interface MachineId {
  homedir: string;
  platform: string;
  arch: string;
  secret?: string;
}

interface Credential {
  apiKey: string;
  secret?: string;
  provider: "zai" | "bigmodel";
  expiresAt?: number;
  userId?: string;
  jwt?: string;
}

interface Portable {
  kind: typeof KIND;
  version: number;
  exportedAt: string;
  source?: { homedir: string; platform: string; arch: string; store: string };
  credential: Credential;
}

function seedOf(id: MachineId): string {
  return id.secret ?? `${id.homedir}-${id.platform}-${id.arch}`;
}

function deriveKey(seed: string): Uint8Array {
  const hash = new Uint8Array(32);
  const seedBytes = new TextEncoder().encode(seed);
  for (let i = 0; i < seedBytes.length; i++) hash[i % 32] ^= seedBytes[i];
  return hash;
}

async function aesKey(seed: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", deriveKey(seed), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encrypt(plaintext: string, seed: string): Promise<string> {
  const key = await aesKey(seed);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  const combined = new Uint8Array(iv.length + encrypted.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(encrypted), iv.length);
  return Buffer.from(combined).toString("base64");
}

async function decrypt(ciphertext: string, seed: string): Promise<string> {
  const key = await aesKey(seed);
  const combined = Buffer.from(ciphertext, "base64");
  const iv = combined.slice(0, 12);
  const data = combined.slice(12);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
  return new TextDecoder().decode(decrypted);
}

function preview(key: string): string {
  if (!key) return "(empty)";
  if (key.length <= 12) return `${key.slice(0, 2)}…`;
  return `${key.slice(0, 6)}…${key.slice(-4)}`;
}

function parseArgs(argv: string[]): { cmd: string; rest: string[]; flags: Record<string, string> } {
  const cmd = argv[0] ?? "ui";
  const rest: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") { rest.push(...argv.slice(i + 1)); break; }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq >= 0) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const name = a.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("-")) { flags[name] = next; i++; }
        else flags[name] = "1";
      }
    } else {
      rest.push(a);
    }
  }
  return { cmd, rest, flags };
}

function machineId(flags: Record<string, string>): MachineId {
  const id: MachineId = {
    homedir: flags.homedir ?? homedir(),
    platform: flags.platform ?? process.platform,
    arch: flags.arch ?? process.arch,
  };
  const secret = flags.secret ?? process.env.ZCODE_PROXY_CREDENTIAL_SECRET?.trim();
  if (secret) id.secret = secret;
  return id;
}

function storePath(flags: Record<string, string>, id: MachineId): string {
  if (flags.file) return resolve(flags.file);
  const dir = flags["store-dir"] ?? process.env.ZCODE_PROXY_STORE_DIR?.trim() ?? join(id.homedir, ".zcode-proxy");
  return join(dir, "credentials.json");
}

function readStoreFile(path: string): { encrypted: string } {
  if (!existsSync(path)) throw new Error(`store not found: ${path}`);
  const parsed = JSON.parse(readFileSync(path, "utf-8")) as { encrypted?: unknown };
  if (typeof parsed.encrypted !== "string" || !parsed.encrypted) {
    throw new Error(`${path} is not a zcode-proxy credentials.json (missing encrypted)`);
  }
  return { encrypted: parsed.encrypted };
}

async function decryptStore(path: string, id: MachineId): Promise<Credential> {
  const { encrypted } = readStoreFile(path);
  try {
    return JSON.parse(await decrypt(encrypted, seedOf(id))) as Credential;
  } catch {
    throw new Error(`decrypt failed for ${path} with seed ${seedOf(id)} (wrong machine identity or secret)`);
  }
}

async function writeStore(path: string, cred: Credential, id: MachineId): Promise<void> {
  mkdirSync(dirname(path), { recursive: true });
  const encrypted = await encrypt(JSON.stringify(cred), seedOf(id));
  writeFileSync(path, JSON.stringify({ encrypted }), { mode: 0o600 });
}

function writeJson(path: string, value: unknown): void {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
}

function unwrapPortable(input: unknown): Credential {
  if (input == null || typeof input !== "object") throw new Error("import body must be JSON");
  const root = input as Record<string, unknown>;
  if (typeof root.encrypted === "string" && root.kind !== KIND) {
    throw new Error("this is a machine-locked credentials.json; run unwrap/export, not import");
  }
  const inner =
    root.kind === KIND && root.credential && typeof root.credential === "object" ? root.credential
    : root.bundle && typeof root.bundle === "object" && (root.bundle as Record<string, unknown>).kind === KIND
      ? (root.bundle as Record<string, unknown>).credential
    : root.credential && typeof root.credential === "object" ? root.credential
    : root;
  const cred = inner as Record<string, unknown>;
  const provider = cred.provider;
  if (provider !== "zai" && provider !== "bigmodel") throw new Error("credential.provider must be zai or bigmodel");
  const apiKey = typeof cred.apiKey === "string" ? cred.apiKey.trim() : "";
  const jwt = typeof cred.jwt === "string" ? cred.jwt.trim() : "";
  if (!apiKey && !jwt) throw new Error("credential needs apiKey or jwt");
  const out: Credential = { provider, apiKey: apiKey || jwt };
  if (typeof cred.secret === "string" && cred.secret.trim()) out.secret = cred.secret.trim();
  if (jwt) out.jwt = jwt;
  if (typeof cred.userId === "string" && cred.userId.trim()) out.userId = cred.userId.trim();
  if (typeof cred.expiresAt === "number" && Number.isFinite(cred.expiresAt)) out.expiresAt = cred.expiresAt;
  return out;
}

function toPortable(cred: Credential, id: MachineId, store: string): Portable {
  return {
    kind: KIND,
    version: VERSION,
    exportedAt: new Date().toISOString(),
    source: { homedir: id.homedir, platform: id.platform, arch: id.arch, store },
    credential: cred,
  };
}

function summarize(cred: Credential): string {
  return [
    `provider=${cred.provider}`,
    `apiKey=${preview(cred.apiKey)}`,
    `jwt=${cred.jwt ? "yes " + preview(cred.jwt) : "no"}`,
    `userId=${cred.userId ?? "-"}`,
  ].join("  ");
}

function accountView(cred: Credential) {
  return {
    provider: cred.provider,
    apiKeyPreview: preview(cred.apiKey),
    hasJwt: Boolean(cred.jwt),
    jwtPreview: cred.jwt ? preview(cred.jwt) : null,
    userId: cred.userId ?? null,
  };
}

function zcodeConfigPath(home: string): string {
  return join(home, ".zcode", "v2", "config.json");
}

function userIdFromJwt(jwt: string): string | undefined {
  try {
    const parts = jwt.split(".");
    if (parts.length < 2) return undefined;
    const json = Buffer.from(parts[1]!, "base64url").toString("utf-8");
    const payload = JSON.parse(json) as { user_id?: unknown; sub?: unknown };
    const id = payload.user_id ?? payload.sub;
    return typeof id === "string" || typeof id === "number" ? String(id) : undefined;
  } catch {
    return undefined;
  }
}

function fromZcode(provider: "zai" | "bigmodel", home: string): Credential {
  const configPath = zcodeConfigPath(home);
  if (!existsSync(configPath)) throw new Error(`ZCode config not found: ${configPath}. Log in with the ZCode app first.`);
  const config = JSON.parse(readFileSync(configPath, "utf-8")) as {
    provider?: Record<string, { options?: { apiKey?: string }; enabled?: boolean }>;
  };
  const apiKey = config.provider?.[`builtin:${provider}-coding-plan`]?.options?.apiKey?.trim() ?? "";
  const jwt = config.provider?.[`builtin:${provider}-start-plan`]?.options?.apiKey?.trim() ?? "";
  if (!apiKey && !jwt) throw new Error(`no ${provider} apiKey/jwt in ${configPath}`);
  const cred: Credential = { provider, apiKey: apiKey || jwt };
  if (jwt) {
    cred.jwt = jwt;
    const userId = userIdFromJwt(jwt);
    if (userId) cred.userId = userId;
  }
  return cred;
}

function detectZcodeProvider(home: string): "zai" | "bigmodel" | null {
  const order: Array<"zai" | "bigmodel"> = ["zai", "bigmodel"];
  for (const provider of order) {
    const peek = peekZcode(provider, home);
    if (peek.hasJwt) return provider;
  }
  for (const provider of order) {
    const peek = peekZcode(provider, home);
    if (peek.hasApiKey) return provider;
  }
  return null;
}

function peekZcode(provider: "zai" | "bigmodel", home: string) {
  const path = zcodeConfigPath(home);
  if (!existsSync(path)) {
    return { exists: false, path, provider, hasApiKey: false, hasJwt: false, apiKeyPreview: null as string | null, jwtPreview: null as string | null };
  }
  try {
    const cred = fromZcode(provider, home);
    return {
      exists: true,
      path,
      provider,
      hasApiKey: Boolean(cred.apiKey),
      hasJwt: Boolean(cred.jwt),
      apiKeyPreview: preview(cred.apiKey),
      jwtPreview: cred.jwt ? preview(cred.jwt) : null,
    };
  } catch {
    return { exists: true, path, provider, hasApiKey: false, hasJwt: false, apiKeyPreview: null as string | null, jwtPreview: null as string | null };
  }
}

async function statusPayload(id: MachineId, store: string) {
  const out: Record<string, unknown> = {
    ok: true,
    role: id.platform === "win32" ? "export" : "import",
    homedir: id.homedir,
    platform: id.platform,
    arch: id.arch,
    seed: seedOf(id),
    store,
    storeDir: dirname(store),
    exists: existsSync(store),
    decrypt: null as string | null,
    account: null as ReturnType<typeof accountView> | null,
    zcode: {
      selected: detectZcodeProvider(id.homedir),
      zai: peekZcode("zai", id.homedir),
      bigmodel: peekZcode("bigmodel", id.homedir),
    },
  };
  if (existsSync(store)) {
    const st = statSync(store);
    out.size = st.size;
    out.mtime = st.mtime.toISOString();
    try {
      const cred = await decryptStore(store, id);
      out.decrypt = "ok";
      out.account = accountView(cred);
    } catch (err) {
      out.decrypt = "fail";
      out.error = (err as Error).message;
    }
  }
  return out;
}

function help(): string {
  return `zcode-cred-tool — Windows export, Linux import

UI (default):  zcode-cred-tool.exe
               ./zcode-cred-tool-linux-x64
CLI:
  export [out.json]     Windows: decrypt local store → portable JSON
  import [in.json]      Linux: portable JSON → ~/.zcode-proxy/credentials.json
  status                machine identity + decrypt check
  ui                    open local web UI (127.0.0.1 only)
  from-zcode            extract ZCode ~/.zcode/v2 keys to portable JSON (default)
                        add --write to also encrypt into the proxy store

Linux multi-proxy import:
  import pack.json --store-dir /path/to/proxy/.credentials

Push into a running glm-proxy (same JSON as the manager top bar):
  push [portable.json] --port 8081 [--key PROXY_API_KEY]
`;
}

function openBrowser(url: string): void {
  try {
    if (process.platform === "win32") {
      spawn("cmd.exe", ["/c", "start", "", url], { detached: true, stdio: "ignore", windowsHide: true }).unref();
    } else if (process.platform === "darwin") {
      spawn("open", [url], { detached: true, stdio: "ignore" }).unref();
    } else {
      spawn("xdg-open", [url], { detached: true, stdio: "ignore" }).unref();
    }
  } catch { /* copy URL from the console */ }
}

function guessProxyKey(explicit?: string): string | undefined {
  const t = explicit?.trim();
  if (t) return t;
  const env = process.env.ZCODE_PROXY_KEY?.trim();
  if (env) return env;
  for (const p of [join(process.cwd(), "config.yaml")]) {
    if (!existsSync(p)) continue;
    const text = readFileSync(p, "utf-8");
    const m = /^\s*proxyApiKey:\s*["']?([^"'\s#]+)/m.exec(text);
    if (m?.[1]) return m[1];
  }
  return undefined;
}

async function pushToProxy(port: number, key: string | undefined, bundle: Portable): Promise<unknown> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid proxy port");
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (key) headers.authorization = `Bearer ${key}`;
  let resp: Response;
  try {
    resp = await fetch(`http://127.0.0.1:${port}/auth/import-credential`, {
      method: "POST",
      headers,
      body: JSON.stringify({ bundle }),
    });
  } catch (err) {
    throw new Error(`cannot reach glm-proxy on :${port}: ${(err as Error).message}`);
  }
  const text = await resp.text();
  let parsed: unknown = text;
  try { parsed = JSON.parse(text) as unknown; } catch { /* keep text */ }
  if (!resp.ok) {
    const obj = parsed as { error?: { message?: string } };
    const msg = obj?.error?.message || text.slice(0, 240) || `HTTP ${resp.status}`;
    if (resp.status === 401) throw new Error("proxy rejected the key — fill 反代 Key (config.yaml proxyApiKey)");
    throw new Error(msg);
  }
  return parsed;
}

function flagsFromQuery(id: MachineId, storeDir?: string | null, file?: string | null): { id: MachineId; store: string } {
  const flags: Record<string, string> = {};
  if (storeDir && storeDir.trim()) flags["store-dir"] = storeDir.trim();
  if (file && file.trim()) flags.file = file.trim();
  return { id, store: storePath(flags, id) };
}

function readBody(req: import("node:http").IncomingMessage): Promise<string> {
  return new Promise((resolveBody, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on("end", () => resolveBody(Buffer.concat(chunks).toString("utf-8")));
    req.on("error", reject);
  });
}

const UI_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>密钥工具</title>
  <style>
    :root { --bg:#12141a; --card:#1c2028; --line:#2c3340; --text:#e8eaef; --muted:#8b93a7; --acc:#6d8cff; --ok:#3dd68c; --bad:#ff6b6b; --warn:#e7b549; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:ui-sans-serif,system-ui,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:720px; margin:0 auto; padding:28px 18px 48px; }
    h1 { font-size:22px; margin:0 0 6px; }
    .sub { color:var(--muted); margin:0 0 22px; line-height:1.5; }
    .card { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:16px 18px; margin-bottom:14px; }
    h2 { font-size:14px; margin:0 0 12px; color:var(--muted); font-weight:600; letter-spacing:.04em; text-transform:uppercase; }
    .row { display:flex; justify-content:space-between; gap:12px; padding:7px 0; border-bottom:1px solid var(--line); font-size:14px; }
    .row:last-child { border-bottom:0; }
    .k { color:var(--muted); }
    .v { text-align:right; word-break:break-all; font-family:ui-monospace,Consolas,monospace; }
    .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; background:var(--muted); }
    .dot.ok { background:var(--ok); } .dot.bad { background:var(--bad); } .dot.wait { background:var(--warn); }
    label { display:block; font-size:13px; color:var(--muted); margin:0 0 6px; }
    input[type=text] { width:100%; background:#151820; border:1px solid var(--line); color:var(--text); border-radius:10px; padding:10px 12px; }
    .actions { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }
    button { border:1px solid var(--line); background:#151820; color:var(--text); border-radius:10px; padding:10px 14px; cursor:pointer; font:inherit; }
    button.primary { background:var(--acc); border-color:var(--acc); color:#fff; }
    button:disabled { opacity:.5; cursor:not-allowed; }
    .hint { color:var(--muted); font-size:12px; line-height:1.5; margin-top:10px; }
    .toast { position:fixed; bottom:20px; left:50%; transform:translateX(-50%); background:var(--card); border:1px solid var(--line); padding:8px 14px; border-radius:10px; opacity:0; transition:opacity .2s; pointer-events:none; }
    .toast.show { opacity:1; }
    .hidden { display:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>密钥工具</h1>
    <p class="sub">从本机 ZCode 登录态提取密钥，或解密反代凭证库导出 JSON。只监听 127.0.0.1。</p>
    <div class="card">
      <h2>本机</h2>
      <div class="row"><span class="k">角色</span><span class="v" id="role">—</span></div>
      <div class="row"><span class="k">系统</span><span class="v" id="plat">—</span></div>
      <div class="row"><span class="k">用户目录</span><span class="v" id="home">—</span></div>
      <div class="row"><span class="k">存储文件</span><span class="v" id="store">—</span></div>
      <div class="row"><span class="k">解密</span><span class="v" id="dec"><span class="dot" id="dot"></span><span id="dec-text">读取中</span></span></div>
      <div class="row"><span class="k">账号</span><span class="v" id="acct">—</span></div>
    </div>
    <div class="card">
      <h2>存储目录</h2>
      <label for="storeDir">多开反代时改成该实例的凭证目录</label>
      <input id="storeDir" type="text" spellcheck="false" placeholder="默认 ~/.zcode-proxy 或 %USERPROFILE%\\.zcode-proxy"/>
      <div class="hint">Linux 多开示例：项目目录/.credentials 或 .credentials-8082。改完会重新读取状态。</div>
    </div>
    <div class="card" id="box-zcode">
      <h2>从 ZCode 提取密钥</h2>
      <div class="row"><span class="k">ZCode 配置</span><span class="v" id="zpath">—</span></div>
      <div class="row"><span class="k">coding-plan</span><span class="v" id="zkey">—</span></div>
      <div class="row"><span class="k">start-plan JWT</span><span class="v" id="zjwt">—</span></div>
      <div class="actions"><button class="primary" id="btn-zcode" type="button">读取 ZCode 并提取密钥</button></div>
      <div class="hint">读取 %USERPROFILE%\\.zcode\\v2\\config.json，下载 zcode-proxy-credential.json。不会写入反代目录；要给正在跑的端口用，走下方「推送到 glm-proxy」或反代顶栏「导入凭证」。</div>
    </div>
    <div class="card" id="box-push">
      <h2>推送到 glm-proxy</h2>
      <label for="proxyPort">目标端口（当前标签那一路，例如 8081 / 8082）</label>
      <input id="proxyPort" type="text" spellcheck="false" value="8081"/>
      <label for="proxyKey" style="margin-top:10px">反代 Key（config.yaml 的 proxyApiKey，可留空自动读）</label>
      <input id="proxyKey" type="text" spellcheck="false" placeholder="留空则尝试当前目录 config.yaml"/>
      <div class="actions">
        <button class="primary" id="btn-push-store" type="button">解密本机并推送</button>
        <button id="btn-push-file" type="button">选择 JSON 并推送</button>
        <input id="push-file" type="file" accept="application/json,.json" class="hidden"/>
      </div>
      <div class="hint">与 glm-proxy 多开顶栏「导入凭证」是同一份 zcode-proxy-credential.json。推送到正在运行的端口会立即生效，不必重启。</div>
    </div>
    <div class="card" id="box-export">
      <h2>Windows 导出</h2>
      <div class="actions"><button class="primary" id="btn-export" type="button">导出 JSON 到下载</button></div>
      <div class="hint">把下载的 zcode-proxy-credential.json 拷到 Linux，或直接用上方「推送到 glm-proxy」/ 多开顶栏「导入凭证」。不要拷加密的 credentials.json。</div>
    </div>
    <div class="card" id="box-import">
      <h2>Linux 导入</h2>
      <div class="actions">
        <button class="primary" id="btn-pick" type="button">选择 JSON 并导入</button>
        <input id="file" type="file" accept="application/json,.json" class="hidden"/>
      </div>
      <div class="hint">导入后按本机 Linux 身份重新加密。然后重启对应端口的代理。</div>
    </div>
  </div>
  <div class="toast" id="toast"></div>
  <script>
  (function () {
    var toastTimer;
    function $(id) { return document.getElementById(id); }
    function toast(msg) {
      $("toast").textContent = msg;
      $("toast").classList.add("show");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () { $("toast").classList.remove("show"); }, 2400);
    }
    function storeDir() { return ($("storeDir").value || "").trim(); }
    function qs() {
      var d = storeDir();
      return d ? ("?storeDir=" + encodeURIComponent(d)) : "";
    }
    function render(s) {
      if (!s) return;
      $("role").textContent = s.role === "export" ? "Windows 导出端" : "Linux 导入端";
      $("plat").textContent = (s.platform || "") + " / " + (s.arch || "");
      $("home").textContent = s.homedir || "—";
      $("store").textContent = s.store || "—";
      if (!$("storeDir").value && s.storeDir) $("storeDir").value = s.storeDir;
      var ok = s.decrypt === "ok";
      $("dot").className = "dot " + (ok ? "ok" : (s.exists ? "bad" : "wait"));
      $("dec-text").textContent = ok ? "成功" : (s.exists ? (s.error || "失败") : "还没有 credentials.json");
      if (s.account) {
        $("acct").textContent = s.account.provider + " · " + s.account.apiKeyPreview + (s.account.hasJwt ? " · JWT 就绪" : "");
      } else $("acct").textContent = "—";
      if (s.zcode) {
        var sel = s.zcode.selected;
        var z = (sel && s.zcode[sel]) || s.zcode.zai || s.zcode.bigmodel;
        $("zpath").textContent = z && z.exists ? ((sel || "") + " · " + z.path) : "未找到（请先在 ZCode 客户端登录）";
        $("zkey").textContent = z && z.hasApiKey ? (z.apiKeyPreview || "有") : "无";
        $("zjwt").textContent = z && z.hasJwt ? (z.jwtPreview || "有") : "无";
        $("btn-zcode").disabled = !z || !z.exists || (!z.hasApiKey && !z.hasJwt);
      }
      $("box-export").style.opacity = s.role === "export" ? "1" : ".55";
      $("box-import").style.opacity = s.role === "import" ? "1" : ".55";
    }
    function refresh() {
      return fetch("/api/status" + qs()).then(function (r) { return r.json(); }).then(render).catch(function (e) { toast(String(e)); });
    }
    $("btn-export").onclick = function () {
      fetch("/api/export" + qs(), { method: "POST" }).then(function (r) {
        return r.json().then(function (j) { return { ok: r.ok, j: j }; });
      }).then(function (x) {
        if (!x.ok || !x.j.bundle) { toast((x.j && x.j.error) || "导出失败"); return; }
        var blob = new Blob([JSON.stringify(x.j.bundle, null, 2)], { type: "application/json" });
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "zcode-proxy-credential.json";
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(a.href);
        toast("已导出 JSON");
      }).catch(function (e) { toast(String(e)); });
    };
    $("btn-zcode").onclick = function () {
      fetch("/api/from-zcode", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ extract: true, storeDir: storeDir() })
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
        .then(function (x) {
          if (!x.ok || !x.j.bundle) { toast((x.j && x.j.error) || "提取失败"); return; }
          var blob = new Blob([JSON.stringify(x.j.bundle, null, 2)], { type: "application/json" });
          var a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = "zcode-proxy-credential.json";
          document.body.appendChild(a); a.click(); a.remove();
          URL.revokeObjectURL(a.href);
          toast("已提取密钥 JSON");
        }).catch(function (e) { toast(String(e)); });
    };
    function pushBody(extra) {
      extra = extra || {};
      extra.port = Number(($("proxyPort").value || "8081").trim());
      extra.key = ($("proxyKey").value || "").trim();
      extra.storeDir = storeDir();
      return extra;
    }
    function doPush(body) {
      fetch("/api/push", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body)
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
        .then(function (x) {
          if (!x.ok) { toast((x.j && x.j.error) || "推送失败"); return; }
          var a = x.j.account;
          toast("已推送到 :" + x.j.port + (a && a.provider ? (" · " + a.provider) : ""));
        }).catch(function (e) { toast(String(e)); });
    }
    $("btn-push-store").onclick = function () { doPush(pushBody({})); };
    $("btn-push-file").onclick = function () { $("push-file").click(); };
    $("push-file").onchange = function () {
      var f = this.files && this.files[0];
      this.value = "";
      if (!f) return;
      var reader = new FileReader();
      reader.onload = function () {
        var parsed;
        try { parsed = JSON.parse(String(reader.result || "")); }
        catch (e) { toast("JSON 无效"); return; }
        doPush(pushBody({ bundle: parsed }));
      };
      reader.readAsText(f);
    };
    $("btn-pick").onclick = function () { $("file").click(); };
    $("file").onchange = function () {
      var f = this.files && this.files[0];
      this.value = "";
      if (!f) return;
      var reader = new FileReader();
      reader.onload = function () {
        var parsed;
        try { parsed = JSON.parse(String(reader.result || "")); }
        catch (e) { toast("JSON 无效"); return; }
        fetch("/api/import", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ storeDir: storeDir(), bundle: parsed })
        }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
          .then(function (x) {
            if (!x.ok) { toast((x.j && x.j.error) || "导入失败"); return; }
            toast("已导入，请重启代理");
            refresh();
          }).catch(function (e) { toast(String(e)); });
      };
      reader.readAsText(f);
    };
    var t;
    $("storeDir").addEventListener("change", refresh);
    $("storeDir").addEventListener("input", function () {
      clearTimeout(t); t = setTimeout(refresh, 600);
    });
    refresh();
  })();
  </script>
</body>
</html>`;

function send(res: import("node:http").ServerResponse, status: number, body: string, type: string): void {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store" });
  res.end(body);
}

async function serveUi(id: MachineId, flags: Record<string, string>): Promise<void> {
  const startPort = Number(flags.port) > 0 ? Number(flags.port) : UI_PORT;
  const server = createServer(async (req, res) => {
    try {
      const host = "127.0.0.1";
      const url = new URL(req.url ?? "/", `http://${host}`);
      const method = req.method ?? "GET";
      if (method === "GET" && (url.pathname === "/" || url.pathname === "/ui")) {
        send(res, 200, UI_HTML, "text/html; charset=utf-8");
        return;
      }
      if (method === "GET" && url.pathname === "/api/status") {
        const loc = flagsFromQuery(id, url.searchParams.get("storeDir"), url.searchParams.get("file"));
        send(res, 200, JSON.stringify(await statusPayload(loc.id, loc.store)), "application/json; charset=utf-8");
        return;
      }
      if (method === "POST" && url.pathname === "/api/export") {
        const loc = flagsFromQuery(id, url.searchParams.get("storeDir"), url.searchParams.get("file"));
        const cred = await decryptStore(loc.store, loc.id);
        send(res, 200, JSON.stringify({ ok: true, bundle: toPortable(cred, loc.id, loc.store) }), "application/json; charset=utf-8");
        return;
      }
      if (method === "POST" && url.pathname === "/api/import") {
        const raw = await readBody(req);
        const body = raw.trim() ? JSON.parse(raw) as { storeDir?: string; file?: string; bundle?: unknown } : {};
        const loc = flagsFromQuery(id, body.storeDir ?? url.searchParams.get("storeDir"), body.file);
        const cred = unwrapPortable(body.bundle ?? body);
        await writeStore(loc.store, cred, loc.id);
        send(res, 200, JSON.stringify({ ok: true, store: loc.store, account: accountView(cred) }), "application/json; charset=utf-8");
        return;
      }
      if (method === "POST" && url.pathname === "/api/push") {
        const raw = await readBody(req);
        const body = raw.trim() ? JSON.parse(raw) as { port?: unknown; key?: string; storeDir?: string; file?: string; bundle?: unknown } : {};
        const port = Number(body.port);
        const loc = flagsFromQuery(id, body.storeDir ?? url.searchParams.get("storeDir"), body.file);
        const cred = body.bundle != null ? unwrapPortable(body.bundle) : await decryptStore(loc.store, loc.id);
        const bundle = toPortable(cred, loc.id, loc.store);
        const pushed = await pushToProxy(port, guessProxyKey(body.key), bundle);
        send(res, 200, JSON.stringify({ ok: true, port, account: accountView(cred), result: pushed }), "application/json; charset=utf-8");
        return;
      }
      if (method === "POST" && url.pathname === "/api/from-zcode") {
        const raw = await readBody(req);
        const body = raw.trim() ? JSON.parse(raw) as { storeDir?: string; provider?: string; extract?: boolean } : {};
        const loc = flagsFromQuery(id, body.storeDir ?? url.searchParams.get("storeDir"), null);
        const provider = body.provider === "zai" || body.provider === "bigmodel"
          ? body.provider
          : (detectZcodeProvider(loc.id.homedir) ?? "bigmodel");
        const cred = fromZcode(provider, loc.id.homedir);
        const bundle = toPortable(cred, loc.id, zcodeConfigPath(loc.id.homedir));
        if (body.extract !== false) {
          send(res, 200, JSON.stringify({ ok: true, source: "zcode-extract", account: accountView(cred), bundle }), "application/json; charset=utf-8");
          return;
        }
        await writeStore(loc.store, cred, loc.id);
        send(res, 200, JSON.stringify({ ok: true, source: "zcode", store: loc.store, account: accountView(cred), bundle }), "application/json; charset=utf-8");
        return;
      }
      send(res, 404, JSON.stringify({ error: "not found" }), "application/json; charset=utf-8");
    } catch (err) {
      send(res, 400, JSON.stringify({ ok: false, error: (err as Error).message }), "application/json; charset=utf-8");
    }
  });

  await new Promise<void>((resolveListen, reject) => {
    const tryPort = (port: number, left: number) => {
      const onErr = (err: NodeJS.ErrnoException) => {
        server.off("error", onErr);
        if (err.code === "EADDRINUSE" && left > 0) tryPort(port + 1, left - 1);
        else reject(err);
      };
      server.once("error", onErr);
      server.listen(port, "127.0.0.1", () => {
        server.off("error", onErr);
        resolveListen();
      });
    };
    tryPort(startPort, 12);
  });

  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : startPort;
  const url = `http://127.0.0.1:${port}/`;
  process.stdout.write(`密钥工具 UI  ${url}\n仅本机回环，关掉这个窗口即停止。\n`);
  if (!flags["no-open"]) openBrowser(url);
}

async function main(): Promise<void> {
  const { cmd, rest, flags } = parseArgs(process.argv.slice(2));
  const id = machineId(flags);
  const store = storePath(flags, id);

  if (cmd === "help" || cmd === "-h" || cmd === "--help") {
    process.stdout.write(help());
    return;
  }

  if (cmd === "ui" || cmd === "gui") {
    await serveUi(id, flags);
    return;
  }

  if (cmd === "status") {
    const s = await statusPayload(id, store);
    const lines = [
      `role       ${s.role}`,
      `homedir    ${s.homedir}`,
      `platform   ${s.platform}`,
      `arch       ${s.arch}`,
      `secret     ${id.secret ? "set" : "(none, using homedir-platform-arch)"}`,
      `seed       ${s.seed}`,
      `store      ${s.store}`,
      `exists     ${s.exists}`,
    ];
    if (s.exists) {
      lines.push(`size       ${s.size}  mtime ${s.mtime}`);
      lines.push(`decrypt    ${s.decrypt}`);
      if (s.account) {
        const a = s.account as ReturnType<typeof accountView>;
        lines.push(`account    provider=${a.provider}  apiKey=${a.apiKeyPreview}  jwt=${a.hasJwt ? "yes " + a.jwtPreview : "no"}  userId=${a.userId ?? "-"}`);
      }
      if (s.error) lines.push(`error      ${s.error}`);
    }
    process.stdout.write(lines.join("\n") + "\n");
    return;
  }

  if (cmd === "export") {
    const cred = await decryptStore(store, id);
    const portable = toPortable(cred, id, store);
    const out = rest[0] ?? flags.out ?? "zcode-proxy-credential.json";
    if (flags.stdout) {
      process.stdout.write(JSON.stringify(portable, null, 2) + "\n");
    } else {
      writeJson(out, portable);
      process.stdout.write(`wrote ${resolve(out)}\n${summarize(cred)}\ncopy this file to Linux and run import\n`);
    }
    return;
  }

  if (cmd === "import") {
    const src = rest[0] ?? flags.in ?? "zcode-proxy-credential.json";
    if (!existsSync(src)) throw new Error(`usage: zcode-cred-tool import [portable.json]\nmissing ${resolve(src)}`);
    const cred = unwrapPortable(JSON.parse(readFileSync(src, "utf-8")));
    const out = flags.out ?? store;
    await writeStore(out, cred, id);
    process.stdout.write(`encrypted for ${seedOf(id)}\nwrote ${resolve(out)}\n${summarize(cred)}\nrestart zcode-proxy to pick up the file\n`);
    return;
  }

  if (cmd === "wrap") {
    const src = rest[0] ?? flags.in;
    if (!src) throw new Error("usage: zcode-cred-tool wrap <portable.json> --homedir PATH [--platform --arch] --out credentials.json");
    if (!flags.homedir && !flags.secret && !flags.platform && !flags.arch) {
      throw new Error("wrap needs the target machine: --homedir and optionally --platform --arch");
    }
    const cred = unwrapPortable(JSON.parse(readFileSync(src, "utf-8")));
    const out = flags.out ?? "credentials.json";
    await writeStore(out, cred, id);
    process.stdout.write(`encrypted for ${seedOf(id)}\nwrote ${resolve(out)}\n`);
    return;
  }

  if (cmd === "unwrap") {
    const src = rest[0] ?? store;
    const cred = await decryptStore(src, id);
    const portable = toPortable(cred, id, src);
    const out = flags.out;
    if (!out || flags.stdout) process.stdout.write(JSON.stringify(portable, null, 2) + "\n");
    else {
      writeJson(out, portable);
      process.stdout.write(`wrote ${resolve(out)}\n${summarize(cred)}\n`);
    }
    return;
  }

  if (cmd === "push") {
    const src = rest[0] ?? flags.in;
    const cred = src
      ? unwrapPortable(JSON.parse(readFileSync(src, "utf-8")))
      : await decryptStore(store, id);
    const port = Number(flags.port ?? "8081");
    const bundle = toPortable(cred, id, store);
    const pushed = await pushToProxy(port, guessProxyKey(flags.key), bundle);
    process.stdout.write(`pushed to http://127.0.0.1:${port}/auth/import-credential\n${summarize(cred)}\n${JSON.stringify(pushed)}\n`);
    return;
  }

  if (cmd === "from-zcode") {
    const provider = (flags.provider === "zai" || flags.provider === "bigmodel")
      ? flags.provider
      : (detectZcodeProvider(id.homedir) ?? "bigmodel");
    const cred = fromZcode(provider, id.homedir);
    const portable = toPortable(cred, id, zcodeConfigPath(id.homedir));
    const extractOnly = flags.write !== "1" && flags.write !== "true";
    if (extractOnly || flags.stdout) {
      const out = flags.out ?? (flags.stdout ? null : "zcode-proxy-credential.json");
      if (!out || flags.stdout) process.stdout.write(JSON.stringify(portable, null, 2) + "\n");
      else {
        writeJson(out, portable);
        process.stdout.write(`extracted ${provider} → ${resolve(out)}\n${summarize(cred)}\n`);
      }
      return;
    }
    const out = flags.out ?? store;
    await writeStore(out, cred, id);
    process.stdout.write(`imported ZCode ${provider} → ${resolve(out)}\nencrypted for ${seedOf(id)}\n${summarize(cred)}\nrestart zcode-proxy to pick up the file\n`);
    return;
  }

  throw new Error(`unknown command: ${cmd}\n\n${help()}`);
}

main().catch((err) => {
  process.stderr.write(`${(err as Error).message}\n`);
  process.exit(1);
});
