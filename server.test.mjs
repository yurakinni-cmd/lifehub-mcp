import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { configuration, requestBridge, LimitedLines } from './server.mjs';

const token = randomBytes(32).toString('base64url');
const serverPath = fileURLToPath(new URL('./server.mjs', import.meta.url));
const tool = {
  name: 'list_tasks', description: 'List tasks',
  inputSchema: { type: 'object', properties: { limit: { type: 'integer' } }, additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false },
};

async function bridge(handler) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    requests.push({ path: req.url, body, auth: req.headers.authorization });
    if (handler) return handler(req, res, body);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.url.endsWith('/list') ? { tools: [tool] } : { content: [{ type: 'text', text: JSON.stringify(body) }] }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    server, requests, url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function connect(url) {
  let stderr = '';
  const transport = new StdioClientTransport({
    command: process.execPath, args: [serverPath], stderr: 'pipe',
    env: { LIFEHUB_MCP_URL: url, LIFEHUB_MCP_TOKEN: token },
  });
  transport.stderr?.on('data', (chunk) => { stderr += chunk; });
  const client = new Client({ name: 'lifehub-unit-test', version: '1' });
  await client.connect(transport);
  return { client, transport, stderr: () => stderr };
}

function run(env, input = '') {
  return new Promise((resolve) => {
    const proc = spawn(process.execPath, [serverPath], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    proc.stdout.on('data', (chunk) => { stdout += chunk; });
    proc.stderr.on('data', (chunk) => { stderr += chunk; });
    proc.on('close', (code) => resolve({ code, stdout, stderr }));
    proc.stdin.on('error', () => {});
    proc.stdin.end(input);
  });
}

test('configuration rejects remote, disguised loopback, paths, credentials, missing key', () => {
  assert.equal(configuration({ LIFEHUB_MCP_URL: 'http://127.0.0.1:8791', LIFEHUB_MCP_TOKEN: token }).url.port, '8791');
  for (const raw of [undefined, 'http://example.com:8791', 'https://127.0.0.1:8791', 'http://localhost:8791', 'http://127.1:8791', 'http://2130706433:8791', 'http://127.0.0.1:8791/path', 'http://127.0.0.1:8791/?x=y', 'http://user:pass@127.0.0.1:8791', 'http://127.0.0.1:8791/#x']) {
    assert.throws(() => configuration({ LIFEHUB_MCP_URL: raw, LIFEHUB_MCP_TOKEN: token }));
  }
  assert.throws(() => configuration({ LIFEHUB_MCP_URL: 'http://127.0.0.1:8791' }));
  assert.throws(() => configuration({ LIFEHUB_MCP_URL: 'http://127.0.0.1:8791', LIFEHUB_MCP_TOKEN: `${token}\n` }));
});

test('official SDK client initializes, discovers and calls tools through authenticated bridge', async () => {
  const app = await bridge();
  const host = await connect(app.url);
  try {
    const list = await host.client.listTools();
    assert.deepEqual(list.tools, [tool]);
    const result = await host.client.callTool({ name: tool.name, arguments: { limit: 3 } });
    assert.equal(result.isError, undefined);
    assert.deepEqual(JSON.parse(result.content[0].text), { name: tool.name, arguments: { limit: 3 } });
    assert.deepEqual(app.requests.map((r) => r.path), ['/v1/tools/list', '/v1/tools/call']);
    assert.ok(app.requests.every((r) => r.auth === `Bearer ${token}`));
    assert.equal(host.stderr(), '');
  } finally { await host.client.close(); await app.close(); }
});

test('dynamic revocation is fetched again and app tool errors are preserved', async () => {
  let allow = true;
  const app = await bridge((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.url.endsWith('/list') ? { tools: allow ? [tool] : [] } : { isError: true, content: [{ type: 'text', text: 'Section is locked.' }] }));
  });
  const host = await connect(app.url);
  try {
    assert.equal((await host.client.listTools()).tools.length, 1);
    allow = false;
    assert.equal((await host.client.listTools()).tools.length, 0);
    const result = await host.client.callTool({ name: tool.name });
    assert.equal(result.isError, true);
    assert.equal(result.content[0].text, 'Section is locked.');
  } finally { await host.client.close(); await app.close(); }
});

test('denied access, redirects and malformed results fail closed without leaking response secrets', async () => {
  let scenario = 'auth';
  const secret = 'private_database_payload_do_not_leak';
  const app = await bridge((req, res) => {
    if (scenario === 'auth') { res.writeHead(401); res.end(secret); }
    else if (scenario === 'redirect') { res.writeHead(302, { location: `https://example.com/${secret}` }); res.end(secret); }
    else if (scenario === 'invalid') res.end(JSON.stringify({ content: [{ type: 'image', data: secret }] }));
    else res.end(JSON.stringify({ tools: [{ ...tool, name: '../secret' }] }));
  });
  const host = await connect(app.url);
  try {
    for (scenario of ['auth', 'redirect', 'invalid']) {
      const result = await host.client.callTool({ name: tool.name });
      assert.equal(result.isError, true);
      assert.ok(!JSON.stringify(result).includes(secret));
      assert.ok(!JSON.stringify(result).includes(token));
    }
    scenario = 'bad_tool';
    await assert.rejects(() => host.client.listTools(), /invalid tool description/);
    assert.ok(!host.stderr().includes(token));
    assert.ok(!host.stderr().includes(secret));
  } finally { await host.client.close(); await app.close(); }
});

test('unavailable app returns actionable MCP error and adapter still answers ping', async () => {
  const app = await bridge();
  const url = app.url;
  await app.close();
  const host = await connect(url);
  try {
    const result = await host.client.callTool({ name: tool.name });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /Open the app/);
    await host.client.ping();
  } finally { await host.client.close(); }
});

test('invalid configuration exits with clean stdout and no secret in stderr', async () => {
  const result = await run({ LIFEHUB_MCP_URL: `http://user:${token}@example.com:8791`, LIFEHUB_MCP_TOKEN: token });
  assert.equal(result.code, 1);
  assert.equal(result.stdout, '');
  assert.ok(!result.stderr.includes(token));
  assert.match(result.stderr, /127\.0\.0\.1/);
});

test('line bound spans chunks and resets at newline', async () => {
  const lines = new LimitedLines();
  lines.resume();
  lines.write(Buffer.alloc(200 * 1024, 97));
  lines.write('\n');
  lines.write(Buffer.alloc(200 * 1024, 98));
  const error = once(lines, 'error');
  lines.end(Buffer.alloc(60 * 1024, 98));
  assert.match((await error)[0].message, /size limit/);
});

test('oversized stdio request closes without echoing input or key', async () => {
  const result = await run({ LIFEHUB_MCP_URL: 'http://127.0.0.1:8791', LIFEHUB_MCP_TOKEN: token }, `${token}${'x'.repeat(260 * 1024)}\n`);
  assert.equal(result.code, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /size limit/);
  assert.ok(!result.stderr.includes(token));
});

test('oversized bridge response is rejected', async () => {
  const app = await bridge((_req, res) => { res.end('x'.repeat(2 * 1024 * 1024 + 1)); });
  try {
    await assert.rejects(() => requestBridge(configuration({ LIFEHUB_MCP_URL: app.url, LIFEHUB_MCP_TOKEN: token }), '/v1/tools/list', {}), /size limit/);
  } finally { await app.close(); }
});
