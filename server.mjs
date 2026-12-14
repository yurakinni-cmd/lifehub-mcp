#!/usr/bin/env node
import http from 'node:http';
import { Transform } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const MAX_LINE = 256 * 1024;
const MAX_RESPONSE = 2 * 1024 * 1024;
const TIMEOUT_MS = 10_000;

export function configuration(env = process.env) {
  const raw = env.LIFEHUB_MCP_URL;
  const token = env.LIFEHUB_MCP_TOKEN;
  let url;
  try { url = new URL(raw); } catch { throw new Error('Set LIFEHUB_MCP_URL to the local address shown in LifeHub.'); }
  if (!/^http:\/\/127\.0\.0\.1:[0-9]+\/?$/.test(raw) ||
      url.protocol !== 'http:' || url.hostname !== '127.0.0.1' ||
      !url.port || url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('LIFEHUB_MCP_URL must be http://127.0.0.1:<port>, without credentials, path or query.');
  }
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{32,256}$/.test(token)) {
    throw new Error('Set LIFEHUB_MCP_TOKEN to the connection key shown in LifeHub.');
  }
  return { url, token };
}

// Check each raw line before the SDK decoder sees it. Counting bytes also covers a
// sender that streams an oversized line across many small chunks.
export class LimitedLines extends Transform {
  #length = 0;
  _transform(chunk, encoding, done) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    for (const byte of bytes) {
      if (byte === 10) this.#length = 0;
      else if (++this.#length > MAX_LINE) {
        done(new Error('MCP request exceeds the local size limit.'));
        return;
      }
    }
    done(null, bytes);
  }
}

export class BridgeError extends Error {}

export function requestBridge(config, path, body) {
  return new Promise((resolvePromise, reject) => {
    const bytes = Buffer.from(JSON.stringify(body));
    const request = http.request({
      hostname: '127.0.0.1', port: config.url.port, method: 'POST', path,
      agent: false, // Direct loopback only; do not use proxy configuration.
      headers: {
        authorization: `Bearer ${config.token}`, 'content-type': 'application/json',
        'content-length': bytes.length,
      },
    });
    const fail = (message) => reject(new BridgeError(message));
    const timer = setTimeout(() => request.destroy(new Error('timeout')), TIMEOUT_MS);
    timer.unref();
    request.once('close', () => clearTimeout(timer));
    request.on('error', () => fail('LifeHub is unavailable. Open the app and check its MCP connection settings.'));
    request.on('response', (response) => {
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_RESPONSE) {
          response.destroy();
          fail('LifeHub response exceeds the local size limit. Narrow the request.');
        } else chunks.push(chunk);
      });
      response.on('error', () => fail('LifeHub connection ended before a complete response.'));
      response.on('end', () => {
        if (response.statusCode === 401 || response.statusCode === 403) {
          fail('LifeHub denied access. Check the connection key, sign-in and section permissions.');
          return;
        }
        if (response.statusCode !== 200) {
          fail('LifeHub could not complete the request. Check the app connection settings.');
          return;
        }
        try { resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch { fail('LifeHub returned an invalid response.'); }
      });
    });
    request.end(bytes);
  });
}

function toolsResponse(value) {
  if (!value || !Array.isArray(value.tools) || value.tools.length > 100) throw new BridgeError('LifeHub returned an invalid tool list.');
  return { tools: value.tools.map((tool) => {
    if (!tool || typeof tool.name !== 'string' || !/^[A-Za-z0-9_]{1,64}$/.test(tool.name) ||
        typeof tool.description !== 'string' || tool.description.length > 4000 ||
        !tool.inputSchema || tool.inputSchema.type !== 'object') {
      throw new BridgeError('LifeHub returned an invalid tool description.');
    }
    return {
      name: tool.name, description: tool.description, inputSchema: tool.inputSchema,
      ...(tool.annotations && typeof tool.annotations === 'object' && !Array.isArray(tool.annotations)
        ? { annotations: tool.annotations } : {}),
    };
  }) };
}

function callResponse(value) {
  if (!value || !Array.isArray(value.content) || value.content.length > 100 ||
      value.content.some((item) => !item || item.type !== 'text' || typeof item.text !== 'string') ||
      (value.isError !== undefined && typeof value.isError !== 'boolean')) {
    throw new BridgeError('LifeHub returned an invalid tool result.');
  }
  return { content: value.content.map(({ text }) => ({ type: 'text', text })), ...(value.isError === undefined ? {} : { isError: value.isError }) };
}

export function createServer(config) {
  const server = new Server({ name: 'lifehub-local', version: '0.1.0' }, { capabilities: { tools: {} } });
  // Read permissions on every list/call, so app-side revocation is immediate.
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    try { return toolsResponse(await requestBridge(config, '/v1/tools/list', {})); }
    catch (error) { throw new Error(error instanceof BridgeError ? error.message : 'LifeHub tool list is unavailable.'); }
  });
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    if (!/^[A-Za-z0-9_]{1,64}$/.test(params.name)) return { isError: true, content: [{ type: 'text', text: 'Invalid LifeHub tool name.' }] };
    try {
      return callResponse(await requestBridge(config, '/v1/tools/call', { name: params.name, arguments: params.arguments ?? {} }));
    } catch (error) {
      return { isError: true, content: [{ type: 'text', text: error instanceof BridgeError ? error.message : 'LifeHub could not complete the tool.' }] };
    }
  });
  return server;
}

export async function main() {
  let config;
  try { config = configuration(); }
  catch (error) { process.stderr.write(`${error.message}\n`); process.exitCode = 1; return; }
  const input = new LimitedLines();
  const server = createServer(config);
  const transport = new StdioServerTransport(input, process.stdout);
  let stopping = false;
  const stop = async (failed = false) => {
    if (stopping) return;
    stopping = true;
    process.stdin.unpipe(input);
    process.stdin.pause();
    await server.close();
    process.exitCode = failed ? 1 : 0;
  };
  input.on('error', () => {
    process.stderr.write('MCP request exceeds the local size limit.\n');
    void stop(true);
  });
  process.stdin.on('error', () => { void stop(true); });
  process.stdin.on('end', () => { void stop(); });
  process.once('SIGINT', () => { void stop(); });
  process.once('SIGTERM', () => { void stop(); });
  await server.connect(transport);
  process.stdin.pipe(input);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => {
    process.stderr.write('LifeHub MCP could not start. Check its local connection settings.\n');
    process.exitCode = 1;
  });
}
