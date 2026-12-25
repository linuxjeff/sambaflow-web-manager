import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import type { StoredRemoteConfig } from './backupStorage.ts';
import { decryptStoredSecret } from './streamCrypto.ts';

const S3_MULTIPART_THRESHOLD = 8 * 1024 * 1024; // 8 MiB
const S3_PART_SIZE = 8 * 1024 * 1024; // 8 MiB per part (S3 minimum is 5 MiB)
const REQUEST_TIMEOUT_MS = 120_000;
const TEST_TIMEOUT_MS = 15_000;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const FORBIDDEN_FOLDER_PREFIXES = [
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/boot',
  '/proc',
  '/sys',
  '/dev',
  '/root',
];

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isBlockedIp(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIPv4(ip)) {
    return isBlockedIpv4(ip);
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith('::ffff:')) {
      const tail = ip.slice(7);
      if (net.isIPv4(tail)) return isBlockedIpv4(tail);
      // Hex form like ::ffff:a9fe:a9fe
      const hexParts = tail.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const mapped = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isBlockedIpv4(mapped);
        }
      }
      return true;
    }
    if (ip.startsWith('fe80:') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true; // Link-local
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return true; // Unique local (includes AWS IMDSv2 fd00:ec2::254)
    }
    if (ip.startsWith('ff')) {
      return true; // Multicast
    }
    return false;
  }
  return true;
}

/**
 * Validates external URL protocol (HTTP/HTTPS only) and blocks loopback, private,
 * link-local, and cloud metadata addresses via both literal IP check and DNS lookup.
 */
export async function assertSafeExternalUrl(rawUrl: string): Promise<URL> {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    throw new Error('Informe um endereço URL válido (http:// ou https://).');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Endereço URL inválido.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Apenas protocolos HTTP ou HTTPS são permitidos para destinos externos.');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    throw new Error(
      'Endereço bloqueado por segurança: destinos locais, internos ou de metadados não são permitidos em URLs externas. Para pastas locais/LAN, use o destino "Pasta na Rede / Disco Externo".'
    );
  }

  if (net.isIP(host)) {
    if (isBlockedIp(host)) {
      throw new Error(
        'Endereço IP bloqueado por segurança (loopback, rede privada ou metadados de nuvem).'
      );
    }
    return parsed;
  }

  let resolved: dns.LookupAddress[];
  try {
    resolved = await dns.promises.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new Error(`Não foi possível resolver o domínio "${host}".`);
  }

  if (!resolved.length) {
    throw new Error(`Nenhum endereço IP resolvido para "${host}".`);
  }

  for (const record of resolved) {
    if (isBlockedIp(record.address)) {
      throw new Error(
        `O domínio "${host}" resolve para um endereço IP bloqueado (${record.address}). Conexão recusada por segurança.`
      );
    }
  }

  return parsed;
}

function sendHttpRequest(
  url: URL,
  options: {
    method: string;
    headers?: Record<string, string>;
    body?: Buffer | fs.ReadStream;
    timeoutMs?: number;
  }
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const req = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: options.method,
        headers: options.headers,
        timeout: options.timeoutMs ?? REQUEST_TIMEOUT_MS,
      },
      (res) => {
        // Re-verify connected remote IP against SSRF blocklist (DNS rebinding protection)
        const remoteAddr = res.socket?.remoteAddress;
        if (remoteAddr && isBlockedIp(remoteAddr)) {
          req.destroy(new Error('Conexão bloqueada: destino conectado pertence a faixa proibida.'));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (total < 1024 * 1024) {
            chunks.push(chunk);
            total += chunk.length;
          }
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf-8'),
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('Tempo limite esgotado na comunicação com o servidor remoto.'));
    });
    req.on('error', reject);

    if (options.body instanceof fs.ReadStream) {
      options.body.on('error', (err) => req.destroy(err));
      options.body.pipe(req);
    } else if (Buffer.isBuffer(options.body)) {
      req.end(options.body);
    } else {
      req.end();
    }
  });
}

// --- 1. S3-Compatible Transport (AWS SigV4 + Multipart Upload) ---

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function buildS3Url(
  s3: StoredRemoteConfig['s3'],
  objectKey?: string,
  queryParams?: Record<string, string>
): URL {
  const endpointRaw = (s3.endpoint || `https://s3.${s3.region || 'us-east-1'}.amazonaws.com`).trim();
  const base = new URL(endpointRaw);
  const bucket = s3.bucket.trim();
  if (!bucket || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) {
    throw new Error('Nome do bucket S3 inválido.');
  }

  let pathname: string;
  if (s3.forcePathStyle) {
    const basePath = base.pathname.replace(/\/+$/, '');
    pathname = `${basePath}/${encodeRfc3986(bucket)}`;
  } else {
    base.hostname = `${bucket}.${base.hostname}`;
    pathname = base.pathname.replace(/\/+$/, '');
  }

  if (objectKey) {
    const encodedKey = objectKey
      .replace(/^\/+/, '')
      .split('/')
      .map(encodeRfc3986)
      .join('/');
    pathname = `${pathname}/${encodedKey}`;
  } else if (!pathname.endsWith('/')) {
    pathname = `${pathname}/`;
  }

  base.pathname = pathname || '/';
  base.search = '';
  if (queryParams) {
    const keys = Object.keys(queryParams).sort();
    const qs = keys.map((k) => `${encodeRfc3986(k)}=${encodeRfc3986(queryParams[k])}`).join('&');
    base.search = qs ? `?${qs}` : '';
  }
  return base;
}

function signS3Request(params: {
  method: string;
  url: URL;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  payloadHash: string;
  extraHeaders?: Record<string, string>;
}): Record<string, string> {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const region = (params.region || 'us-east-1').trim();
  const hostHeader = params.url.port
    ? `${params.url.hostname}:${params.url.port}`
    : params.url.hostname;

  const headers: Record<string, string> = {
    host: hostHeader,
    'x-amz-content-sha256': params.payloadHash,
    'x-amz-date': amzDate,
  };
  for (const [k, v] of Object.entries(params.extraHeaders ?? {})) {
    headers[k.toLowerCase()] = v.trim();
  }

  const sortedHeaderKeys = Object.keys(headers).sort();
  const canonicalHeaders = sortedHeaderKeys.map((k) => `${k}:${headers[k]}\n`).join('');
  const signedHeaders = sortedHeaderKeys.join(';');

  const rawQuery = params.url.search.startsWith('?') ? params.url.search.slice(1) : '';
  const canonicalQuery = rawQuery
    ? rawQuery
        .split('&')
        .filter(Boolean)
        .map((pair) => {
          const [k, v = ''] = pair.split('=');
          return `${k}=${v}`;
        })
        .sort()
        .join('&')
    : '';

  const canonicalRequest = [
    params.method.toUpperCase(),
    params.url.pathname || '/',
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    params.payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const finalHeaders: Record<string, string> = { ...headers };
  finalHeaders['authorization'] =
    `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return finalHeaders;
}

function normalizeS3Prefix(prefix: string): string {
  const cleaned = String(prefix || '')
    .trim()
    .replace(/^\/+/, '');
  if (!cleaned) return '';
  return cleaned.endsWith('/') ? cleaned : `${cleaned}/`;
}

function extractXmlTagValues(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g');
  const results: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = re.exec(xml)) !== null) {
    results.push(match[1].trim());
  }
  return results;
}

async function testS3Connection(s3: StoredRemoteConfig['s3'], secretAccessKey: string): Promise<string> {
  if (!s3.bucket.trim() || !s3.accessKeyId.trim() || !secretAccessKey) {
    throw new Error('Preencha Bucket, Access Key ID e Secret Access Key para testar o destino S3.');
  }
  const url = buildS3Url(s3, undefined, {
    'list-type': '2',
    'max-keys': '1',
    prefix: normalizeS3Prefix(s3.prefix),
  });
  await assertSafeExternalUrl(url.toString());

  const headers = signS3Request({
    method: 'GET',
    url,
    region: s3.region,
    accessKeyId: s3.accessKeyId.trim(),
    secretAccessKey,
    payloadHash: sha256Hex(''),
  });
  const res = await sendHttpRequest(url, { method: 'GET', headers, timeoutMs: TEST_TIMEOUT_MS });
  if (res.statusCode >= 200 && res.statusCode < 300) {
    return `Conexão S3 verificada com sucesso (bucket "${s3.bucket}").`;
  }
  throw new Error(`Falha na conexão S3 (HTTP ${res.statusCode}). Verifique credenciais, região e endpoint.`);
}

async function uploadS3File(
  s3: StoredRemoteConfig['s3'],
  secretAccessKey: string,
  localFilePath: string,
  filename: string
): Promise<{ destination: string; key: string }> {
  const stat = await fs.promises.stat(localFilePath);
  const key = `${normalizeS3Prefix(s3.prefix)}${filename}`;

  if (stat.size <= S3_MULTIPART_THRESHOLD) {
    const url = buildS3Url(s3, key);
    await assertSafeExternalUrl(url.toString());
    const headers = signS3Request({
      method: 'PUT',
      url,
      region: s3.region,
      accessKeyId: s3.accessKeyId.trim(),
      secretAccessKey,
      payloadHash: 'UNSIGNED-PAYLOAD',
      extraHeaders: {
        'content-type': 'application/octet-stream',
        'content-length': String(stat.size),
      },
    });
    const stream = fs.createReadStream(localFilePath, { highWaterMark: 64 * 1024 });
    const res = await sendHttpRequest(url, { method: 'PUT', headers, body: stream });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`Erro ao enviar backup para S3 (HTTP ${res.statusCode}).`);
    }
    return { destination: `s3://${s3.bucket}/${key}`, key };
  }

  // S3 Multipart Upload for large files (8 MiB streaming parts)
  const initUrl = buildS3Url(s3, key, { uploads: '' });
  await assertSafeExternalUrl(initUrl.toString());
  const initHeaders = signS3Request({
    method: 'POST',
    url: initUrl,
    region: s3.region,
    accessKeyId: s3.accessKeyId.trim(),
    secretAccessKey,
    payloadHash: sha256Hex(''),
    extraHeaders: { 'content-type': 'application/octet-stream' },
  });
  const initRes = await sendHttpRequest(initUrl, { method: 'POST', headers: initHeaders });
  if (initRes.statusCode < 200 || initRes.statusCode >= 300) {
    throw new Error(`Falha ao iniciar Multipart Upload S3 (HTTP ${initRes.statusCode}).`);
  }
  const uploadId = extractXmlTagValues(initRes.body, 'UploadId')[0];
  if (!uploadId) {
    throw new Error('Resposta S3 não retornou UploadId no Multipart Upload.');
  }

  const completedParts: Array<{ partNumber: number; etag: string }> = [];
  try {
    let offset = 0;
    let partNumber = 1;
    while (offset < stat.size) {
      const end = Math.min(stat.size - 1, offset + S3_PART_SIZE - 1);
      const partLen = end - offset + 1;
      const partUrl = buildS3Url(s3, key, {
        partNumber: String(partNumber),
        uploadId,
      });
      const partHeaders = signS3Request({
        method: 'PUT',
        url: partUrl,
        region: s3.region,
        accessKeyId: s3.accessKeyId.trim(),
        secretAccessKey,
        payloadHash: 'UNSIGNED-PAYLOAD',
        extraHeaders: { 'content-length': String(partLen) },
      });
      const partStream = fs.createReadStream(localFilePath, {
        start: offset,
        end,
        highWaterMark: 64 * 1024,
      });
      const partRes = await sendHttpRequest(partUrl, {
        method: 'PUT',
        headers: partHeaders,
        body: partStream,
      });
      if (partRes.statusCode < 200 || partRes.statusCode >= 300) {
        throw new Error(`Falha na parte ${partNumber} do Multipart Upload S3 (HTTP ${partRes.statusCode}).`);
      }
      const etag = String(partRes.headers.etag || '').trim();
      if (!etag) {
        throw new Error(`ETag ausente na parte ${partNumber} do Multipart Upload S3.`);
      }
      completedParts.push({ partNumber, etag });
      offset = end + 1;
      partNumber += 1;
    }

    const completeXml =
      `<CompleteMultipartUpload>` +
      completedParts
        .map((p) => `<Part><PartNumber>${p.partNumber}</PartNumber><ETag>${p.etag}</ETag></Part>`)
        .join('') +
      `</CompleteMultipartUpload>`;
    const completeBuf = Buffer.from(completeXml, 'utf-8');
    const completeUrl = buildS3Url(s3, key, { uploadId });
    const completeHeaders = signS3Request({
      method: 'POST',
      url: completeUrl,
      region: s3.region,
      accessKeyId: s3.accessKeyId.trim(),
      secretAccessKey,
      payloadHash: sha256Hex(completeBuf),
      extraHeaders: {
        'content-type': 'application/xml',
        'content-length': String(completeBuf.length),
      },
    });
    const completeRes = await sendHttpRequest(completeUrl, {
      method: 'POST',
      headers: completeHeaders,
      body: completeBuf,
    });
    if (completeRes.statusCode < 200 || completeRes.statusCode >= 300) {
      throw new Error(`Falha ao concluir Multipart Upload S3 (HTTP ${completeRes.statusCode}).`);
    }
    return { destination: `s3://${s3.bucket}/${key}`, key };
  } catch (err) {
    // Best-effort abort multipart upload to avoid orphan parts
    try {
      const abortUrl = buildS3Url(s3, key, { uploadId });
      const abortHeaders = signS3Request({
        method: 'DELETE',
        url: abortUrl,
        region: s3.region,
        accessKeyId: s3.accessKeyId.trim(),
        secretAccessKey,
        payloadHash: sha256Hex(''),
      });
      await sendHttpRequest(abortUrl, { method: 'DELETE', headers: abortHeaders, timeoutMs: 10_000 });
    } catch {
      // Ignore abort errors
    }
    throw err;
  }
}

async function pruneS3Backups(
  s3: StoredRemoteConfig['s3'],
  secretAccessKey: string,
  retentionCount: number
): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const prefix = normalizeS3Prefix(s3.prefix);
  const listUrl = buildS3Url(s3, undefined, {
    'list-type': '2',
    prefix: `${prefix}sambaguard-backup-`,
  });
  await assertSafeExternalUrl(listUrl.toString());
  const listHeaders = signS3Request({
    method: 'GET',
    url: listUrl,
    region: s3.region,
    accessKeyId: s3.accessKeyId.trim(),
    secretAccessKey,
    payloadHash: sha256Hex(''),
  });
  const listRes = await sendHttpRequest(listUrl, { method: 'GET', headers: listHeaders });
  if (listRes.statusCode < 200 || listRes.statusCode >= 300) return 0;

  const keys = extractXmlTagValues(listRes.body, 'Key')
    .filter((k) => /sambaguard-backup-[^/]+\.(zip|zip\.enc)$/.test(k))
    .sort()
    .reverse();

  if (keys.length <= keep) return 0;
  let removed = 0;
  for (const oldKey of keys.slice(keep)) {
    try {
      const delUrl = buildS3Url(s3, oldKey);
      const delHeaders = signS3Request({
        method: 'DELETE',
        url: delUrl,
        region: s3.region,
        accessKeyId: s3.accessKeyId.trim(),
        secretAccessKey,
        payloadHash: sha256Hex(''),
      });
      const delRes = await sendHttpRequest(delUrl, { method: 'DELETE', headers: delHeaders });
      if (delRes.statusCode >= 200 && delRes.statusCode < 300) {
        removed += 1;
      }
    } catch {
      // Ignore single delete error
    }
  }
  return removed;
}

// --- 2. WebDAV / NAS Transport ---

function buildWebDavAuthHeader(username: string, password: string): Record<string, string> {
  if (!username && !password) return {};
  const encoded = Buffer.from(`${username}:${password}`, 'utf-8').toString('base64');
  return { authorization: `Basic ${encoded}` };
}

function joinUrlPath(base: URL, segment: string): URL {
  const target = new URL(base.toString());
  const basePath = target.pathname.replace(/\/+$/, '');
  target.pathname = `${basePath}/${encodeURIComponent(segment)}`;
  return target;
}

async function testWebDavConnection(
  webdav: StoredRemoteConfig['webdav'],
  password: string
): Promise<string> {
  const url = await assertSafeExternalUrl(webdav.url);
  const auth = buildWebDavAuthHeader(webdav.username.trim(), password);
  const res = await sendHttpRequest(url, {
    method: 'PROPFIND',
    headers: { ...auth, depth: '0' },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if ((res.statusCode >= 200 && res.statusCode < 300) || res.statusCode === 207) {
    return 'Conexão WebDAV verificada com sucesso.';
  }
  if (res.statusCode === 405) {
    const optRes = await sendHttpRequest(url, {
      method: 'OPTIONS',
      headers: auth,
      timeoutMs: TEST_TIMEOUT_MS,
    });
    if (optRes.statusCode >= 200 && optRes.statusCode < 300) {
      return 'Servidor WebDAV acessível (OPTIONS OK).';
    }
  }
  throw new Error(`Falha na conexão WebDAV (HTTP ${res.statusCode}). Verifique URL e credenciais.`);
}

async function uploadWebDavFile(
  webdav: StoredRemoteConfig['webdav'],
  password: string,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const baseUrl = await assertSafeExternalUrl(webdav.url);
  const targetUrl = joinUrlPath(baseUrl, filename);
  const stat = await fs.promises.stat(localFilePath);
  const headers: Record<string, string> = {
    ...buildWebDavAuthHeader(webdav.username.trim(), password),
    'content-type': 'application/octet-stream',
    'content-length': String(stat.size),
  };
  const stream = fs.createReadStream(localFilePath, { highWaterMark: 64 * 1024 });
  const res = await sendHttpRequest(targetUrl, { method: 'PUT', headers, body: stream });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`Falha no envio WebDAV (HTTP ${res.statusCode}).`);
  }
  return { destination: targetUrl.toString() };
}

async function pruneWebDavBackups(
  webdav: StoredRemoteConfig['webdav'],
  password: string,
  retentionCount: number
): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const baseUrl = await assertSafeExternalUrl(webdav.url);
  const auth = buildWebDavAuthHeader(webdav.username.trim(), password);
  const res = await sendHttpRequest(baseUrl, {
    method: 'PROPFIND',
    headers: { ...auth, depth: '1' },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if (res.statusCode !== 207 && (res.statusCode < 200 || res.statusCode >= 300)) {
    return 0;
  }

  const hrefMatches = Array.from(res.body.matchAll(/<(?:[a-zA-Z0-9_-]+:)?href>([^<]+)<\/(?:[a-zA-Z0-9_-]+:)?href>/gi));
  const filenames = Array.from(
    new Set(
      hrefMatches
        .map((m) => decodeURIComponent(m[1].trim()).split('/').pop() || '')
        .filter((name) => /^sambaguard-backup-[a-zA-Z0-9._-]+\.(zip|zip\.enc)$/.test(name))
    )
  )
    .sort()
    .reverse();

  if (filenames.length <= keep) return 0;
  let removed = 0;
  for (const name of filenames.slice(keep)) {
    try {
      const delUrl = joinUrlPath(baseUrl, name);
      const delRes = await sendHttpRequest(delUrl, {
        method: 'DELETE',
        headers: auth,
        timeoutMs: TEST_TIMEOUT_MS,
      });
      if (delRes.statusCode >= 200 && delRes.statusCode < 300) {
        removed += 1;
      }
    } catch {
      // Ignore individual cleanup error
    }
  }
  return removed;
}

// --- 3. Local / Network Mounted Folder Transport ---

export function validateFolderDestinationPath(rawPath: string): string {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed || trimmed.includes('\0')) {
    throw new Error('Informe um caminho válido para a pasta de destino (ex.: /mnt/backups ou \\\\SERVIDOR\\Backups).');
  }
  const isUnc = trimmed.startsWith('\\\\');
  const resolved = isUnc ? trimmed : path.resolve(trimmed);
  if (!isUnc) {
    if (resolved === '/') {
      throw new Error('O diretório raiz "/" não pode ser usado como destino de backup.');
    }
    for (const prefix of FORBIDDEN_FOLDER_PREFIXES) {
      if (resolved === prefix || resolved.startsWith(`${prefix}/`)) {
        throw new Error(`Diretório de sistema protegido não permitido como destino: "${resolved}".`);
      }
    }
  }
  return resolved;
}

async function testFolderConnection(folderPath: string): Promise<string> {
  const targetDir = validateFolderDestinationPath(folderPath);
  await fs.promises.mkdir(targetDir, { recursive: true });
  const probePath = path.join(
    targetDir,
    `.sambaguard-probe-${crypto.randomBytes(4).toString('hex')}.tmp`
  );
  await fs.promises.writeFile(probePath, 'ok', { mode: 0o600 });
  await fs.promises.unlink(probePath);
  return `Pasta de destino acessível e gravável (${targetDir}).`;
}

async function uploadFolderFile(
  folderPath: string,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const targetDir = validateFolderDestinationPath(folderPath);
  await fs.promises.mkdir(targetDir, { recursive: true });
  const tmpName = `.sambaguard-tmp-${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(targetDir, tmpName);
  const finalPath = path.join(targetDir, filename);

  const rs = fs.createReadStream(localFilePath, { highWaterMark: 64 * 1024 });
  const ws = fs.createWriteStream(tmpPath, { mode: 0o600 });
  try {
    await pipeline(rs, ws);
    await fs.promises.rename(tmpPath, finalPath);
    return { destination: finalPath };
  } catch (err) {
    try {
      await fs.promises.unlink(tmpPath);
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

async function pruneFolderBackups(folderPath: string, retentionCount: number): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const targetDir = validateFolderDestinationPath(folderPath);
  let names: string[];
  try {
    names = await fs.promises.readdir(targetDir);
  } catch {
    return 0;
  }

  const backups = names
    .filter((n) => /^sambaguard-backup-[a-zA-Z0-9._-]+\.(zip|zip\.enc)$/.test(n))
    .sort()
    .reverse();

  if (backups.length <= keep) return 0;
  let removed = 0;
  for (const oldName of backups.slice(keep)) {
    try {
      await fs.promises.unlink(path.join(targetDir, oldName));
      removed += 1;
    } catch {
      // Ignore unlink failure
    }
  }
  return removed;
}

// --- 4. HTTP / HTTPS (PUT / POST) with Bearer Auth ---

async function testHttpConnection(
  httpCfg: StoredRemoteConfig['http'],
  bearerToken: string
): Promise<string> {
  const url = await assertSafeExternalUrl(httpCfg.url);
  const headers: Record<string, string> = {};
  if (bearerToken) {
    headers['authorization'] = `Bearer ${bearerToken}`;
  }
  const res = await sendHttpRequest(url, {
    method: 'HEAD',
    headers,
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if ((res.statusCode >= 200 && res.statusCode < 400) || res.statusCode === 405) {
    return `Endpoint HTTP/HTTPS acessível (HTTP ${res.statusCode}).`;
  }
  throw new Error(`Falha ao testar servidor HTTP/HTTPS (HTTP ${res.statusCode}).`);
}

async function uploadHttpFile(
  httpCfg: StoredRemoteConfig['http'],
  bearerToken: string,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const baseUrl = await assertSafeExternalUrl(httpCfg.url);
  const method = httpCfg.method === 'POST' ? 'POST' : 'PUT';
  const targetUrl = method === 'PUT' && baseUrl.pathname.endsWith('/') ? joinUrlPath(baseUrl, filename) : baseUrl;
  const stat = await fs.promises.stat(localFilePath);
  const headers: Record<string, string> = {
    'content-type': 'application/octet-stream',
    'content-length': String(stat.size),
    'x-backup-filename': filename,
  };
  if (bearerToken) {
    headers['authorization'] = `Bearer ${bearerToken}`;
  }
  const stream = fs.createReadStream(localFilePath, { highWaterMark: 64 * 1024 });
  const res = await sendHttpRequest(targetUrl, { method, headers, body: stream });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`Falha ao enviar backup via HTTP ${method} (HTTP ${res.statusCode}).`);
  }
  return { destination: targetUrl.toString() };
}

// --- Shared Streaming Helpers for Cloud APIs ---

const BACKUP_NAME_RE = /^sambaguard-backup-[a-zA-Z0-9._-]+\.(zip|zip\.enc)$/;
const GDRIVE_CHUNK_SIZE = 8 * 1024 * 1024; // 8 MiB (exact multiple of 256 KiB required by Google Drive)
const ONEDRIVE_CHUNK_SIZE = 320 * 1024 * 32; // 10 MiB (exact multiple of 320 KiB required by Microsoft Graph)
const DROPBOX_CHUNK_SIZE = 8 * 1024 * 1024; // 8 MiB (multiple of 4 MiB recommended by Dropbox)

function encodeBase64Url(input: Buffer | string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

async function readExactFileSlice(
  fh: fs.promises.FileHandle,
  offset: number,
  length: number
): Promise<Buffer> {
  const buf = Buffer.allocUnsafe(length);
  let filled = 0;
  while (filled < length) {
    const { bytesRead } = await fh.read(buf, filled, length - filled, offset + filled);
    if (bytesRead === 0) break;
    filled += bytesRead;
  }
  return filled === length ? buf : buf.subarray(0, filled);
}

function normalizeCloudFolderPath(raw: string, fallback = '/SambaGuardBackups'): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .replace(/\/+$/g, '');
  if (!cleaned || cleaned === '/') return fallback;
  const parts = cleaned.split('/').filter(Boolean);
  for (const seg of parts) {
    if (seg === '.' || seg === '..' || seg.includes('\0')) {
      throw new Error('Caminho de pasta na nuvem inválido.');
    }
  }
  return `/${parts.join('/')}`;
}

function parseJsonSafe<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

// --- 5. Google Drive Transport (OAuth Refresh Token & Service Account RS256 + Resumable Upload) ---

interface GDriveSecrets {
  clientSecret: string;
  refreshToken: string;
  serviceAccountJson: string;
}

async function getGDriveAccessToken(
  gdrive: StoredRemoteConfig['gdrive'],
  secrets: GDriveSecrets
): Promise<string> {
  const tokenUrl = new URL('https://oauth2.googleapis.com/token');

  if (gdrive.authMode === 'service_account') {
    if (!secrets.serviceAccountJson.trim()) {
      throw new Error('Cole o conteúdo do JSON da Conta de Serviço do Google Cloud.');
    }
    const sa = parseJsonSafe<{ client_email?: string; private_key?: string }>(
      secrets.serviceAccountJson
    );
    if (
      !sa ||
      typeof sa.client_email !== 'string' ||
      !sa.client_email.includes('@') ||
      typeof sa.private_key !== 'string' ||
      !sa.private_key.includes('BEGIN')
    ) {
      throw new Error('JSON da Conta de Serviço inválido: campos client_email ou private_key ausentes.');
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const header = encodeBase64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claim = encodeBase64Url(
      JSON.stringify({
        iss: sa.client_email,
        scope: 'https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive',
        aud: 'https://oauth2.googleapis.com/token',
        iat: nowSec,
        exp: nowSec + 3600,
      })
    );
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(`${header}.${claim}`);
    signer.end();
    const signature = encodeBase64Url(signer.sign(sa.private_key));
    const assertion = `${header}.${claim}.${signature}`;

    const form = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }).toString();
    const bodyBuf = Buffer.from(form, 'utf-8');
    const res = await sendHttpRequest(tokenUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': String(bodyBuf.length),
      },
      body: bodyBuf,
      timeoutMs: TEST_TIMEOUT_MS,
    });
    const parsed = parseJsonSafe<{ access_token?: string; error_description?: string; error?: string }>(
      res.body
    );
    if (res.statusCode < 200 || res.statusCode >= 300 || !parsed?.access_token) {
      throw new Error(
        `Falha ao autenticar Conta de Serviço no Google Drive: ${parsed?.error_description || parsed?.error || `HTTP ${res.statusCode}`}`
      );
    }
    return parsed.access_token;
  }

  // OAuth 2.0 Refresh Token (personal @gmail.com or Google Workspace)
  if (!gdrive.clientId.trim() || !secrets.clientSecret || !secrets.refreshToken) {
    throw new Error(
      'Preencha Client ID, Client Secret e Refresh Token para conectar ao Google Drive.'
    );
  }
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: gdrive.clientId.trim(),
    client_secret: secrets.clientSecret,
    refresh_token: secrets.refreshToken,
  }).toString();
  const bodyBuf = Buffer.from(form, 'utf-8');
  const res = await sendHttpRequest(tokenUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'content-length': String(bodyBuf.length),
    },
    body: bodyBuf,
    timeoutMs: TEST_TIMEOUT_MS,
  });
  const parsed = parseJsonSafe<{ access_token?: string; error_description?: string; error?: string }>(
    res.body
  );
  if (res.statusCode < 200 || res.statusCode >= 300 || !parsed?.access_token) {
    throw new Error(
      `Falha ao renovar token do Google Drive: ${parsed?.error_description || parsed?.error || `HTTP ${res.statusCode}`}`
    );
  }
  return parsed.access_token;
}

function validateGDriveId(raw: string, label: string): string {
  const val = String(raw || '').trim();
  if (!val) return '';
  if (!/^[a-zA-Z0-9_-]{3,128}$/.test(val)) {
    throw new Error(`${label} do Google Drive inválido.`);
  }
  return val;
}

async function testGDriveConnection(
  gdrive: StoredRemoteConfig['gdrive'],
  secrets: GDriveSecrets
): Promise<string> {
  const accessToken = await getGDriveAccessToken(gdrive, secrets);
  const folderId = validateGDriveId(gdrive.folderId, 'ID da pasta');

  let folderLabel = 'raiz do Drive';
  if (folderId) {
    const folderUrl = new URL(
      `https://www.googleapis.com/drive/v3/files/${folderId}?fields=id,name,mimeType&supportsAllDrives=true`
    );
    const fRes = await sendHttpRequest(folderUrl, {
      method: 'GET',
      headers: { authorization: `Bearer ${accessToken}` },
      timeoutMs: TEST_TIMEOUT_MS,
    });
    if (fRes.statusCode < 200 || fRes.statusCode >= 300) {
      throw new Error(
        `Pasta "${folderId}" não encontrada ou sem permissão no Google Drive (HTTP ${fRes.statusCode}).`
      );
    }
    const fData = parseJsonSafe<{ name?: string; mimeType?: string }>(fRes.body);
    if (fData?.mimeType && fData.mimeType !== 'application/vnd.google-apps.folder') {
      throw new Error('O ID informado no Google Drive não corresponde a uma pasta.');
    }
    folderLabel = `pasta "${fData?.name || folderId}"`;
  }

  const aboutUrl = new URL(
    'https://www.googleapis.com/drive/v3/about?fields=user(displayName,emailAddress)'
  );
  const aRes = await sendHttpRequest(aboutUrl, {
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}` },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  const aData = parseJsonSafe<{ user?: { displayName?: string; emailAddress?: string } }>(aRes.body);
  const account = aData?.user?.emailAddress || aData?.user?.displayName || 'conta autorizada';
  return `Google Drive conectado com sucesso (${account} · ${folderLabel}).`;
}

async function uploadGDriveFile(
  gdrive: StoredRemoteConfig['gdrive'],
  secrets: GDriveSecrets,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const accessToken = await getGDriveAccessToken(gdrive, secrets);
  const folderId = validateGDriveId(gdrive.folderId, 'ID da pasta');
  const stat = await fs.promises.stat(localFilePath);

  const metaObj: Record<string, unknown> = { name: filename };
  if (folderId) metaObj.parents = [folderId];
  const metaBuf = Buffer.from(JSON.stringify(metaObj), 'utf-8');

  const initUrl = new URL(
    'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true'
  );
  const initRes = await sendHttpRequest(initUrl, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${accessToken}`,
      'content-type': 'application/json; charset=UTF-8',
      'content-length': String(metaBuf.length),
      'x-upload-content-type': 'application/octet-stream',
      'x-upload-content-length': String(stat.size),
    },
    body: metaBuf,
  });
  if (initRes.statusCode < 200 || initRes.statusCode >= 300) {
    throw new Error(`Falha ao iniciar upload retomável no Google Drive (HTTP ${initRes.statusCode}).`);
  }

  const locationRaw = String(initRes.headers.location || '').trim();
  if (!locationRaw) {
    throw new Error('Google Drive não retornou a URL de sessão retomável (Location).');
  }
  const uploadUrl = await assertSafeExternalUrl(locationRaw);
  if (uploadUrl.protocol !== 'https:' || !uploadUrl.hostname.endsWith('.googleapis.com')) {
    throw new Error('URL de upload retornada pelo Google Drive fora do domínio esperado.');
  }

  const fh = await fs.promises.open(localFilePath, 'r');
  try {
    let offset = 0;
    while (offset < stat.size) {
      const len = Math.min(GDRIVE_CHUNK_SIZE, stat.size - offset);
      const chunk = await readExactFileSlice(fh, offset, len);
      const end = offset + chunk.length - 1;
      const chunkRes = await sendHttpRequest(uploadUrl, {
        method: 'PUT',
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': String(chunk.length),
          'content-range': `bytes ${offset}-${end}/${stat.size}`,
        },
        body: chunk,
      });

      const isFinal = offset + chunk.length >= stat.size;
      if (isFinal) {
        if (chunkRes.statusCode < 200 || chunkRes.statusCode >= 300) {
          throw new Error(`Falha ao finalizar upload no Google Drive (HTTP ${chunkRes.statusCode}).`);
        }
      } else if (chunkRes.statusCode !== 308 && (chunkRes.statusCode < 200 || chunkRes.statusCode >= 300)) {
        throw new Error(`Falha durante envio em partes ao Google Drive (HTTP ${chunkRes.statusCode}).`);
      }
      offset += chunk.length;
    }
  } finally {
    await fh.close();
  }

  return { destination: `gdrive://${folderId || 'root'}/${filename}` };
}

async function pruneGDriveBackups(
  gdrive: StoredRemoteConfig['gdrive'],
  secrets: GDriveSecrets,
  retentionCount: number
): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const accessToken = await getGDriveAccessToken(gdrive, secrets);
  const folderId = validateGDriveId(gdrive.folderId, 'ID da pasta');
  const sharedDriveId = validateGDriveId(gdrive.sharedDriveId, 'ID do Drive Compartilhado');

  const qParts = ["name contains 'sambaguard-backup-'", 'trashed = false'];
  if (folderId) qParts.push(`'${folderId}' in parents`);

  const listUrl = new URL('https://www.googleapis.com/drive/v3/files');
  listUrl.searchParams.set('q', qParts.join(' and '));
  listUrl.searchParams.set('orderBy', 'createdTime desc');
  listUrl.searchParams.set('pageSize', '200');
  listUrl.searchParams.set('fields', 'files(id,name,createdTime)');
  listUrl.searchParams.set('supportsAllDrives', 'true');
  listUrl.searchParams.set('includeItemsFromAllDrives', 'true');
  if (sharedDriveId) {
    listUrl.searchParams.set('corpora', 'drive');
    listUrl.searchParams.set('driveId', sharedDriveId);
  }

  const listRes = await sendHttpRequest(listUrl, {
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}` },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if (listRes.statusCode < 200 || listRes.statusCode >= 300) return 0;

  const parsed = parseJsonSafe<{ files?: Array<{ id: string; name: string }> }>(listRes.body);
  const validFiles = (parsed?.files ?? []).filter((f) => BACKUP_NAME_RE.test(f.name));
  if (validFiles.length <= keep) return 0;

  let removed = 0;
  for (const old of validFiles.slice(keep)) {
    try {
      const delUrl = new URL(
        `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(old.id)}?supportsAllDrives=true`
      );
      const delRes = await sendHttpRequest(delUrl, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${accessToken}` },
        timeoutMs: TEST_TIMEOUT_MS,
      });
      if (delRes.statusCode >= 200 && delRes.statusCode < 300) {
        removed += 1;
      }
    } catch {
      // Ignore individual cleanup errors
    }
  }
  return removed;
}

// --- 6. Microsoft OneDrive / SharePoint Transport (Microsoft Graph Upload Session) ---

interface OneDriveSecrets {
  clientSecret: string;
  refreshToken: string;
}

function validateOneDriveTenant(raw: string): string {
  const val = String(raw || 'common').trim() || 'common';
  if (!/^[a-zA-Z0-9.-]{1,100}$/.test(val)) {
    throw new Error('Tenant ID do Microsoft OneDrive / Entra ID inválido.');
  }
  return val;
}

function buildOneDrivePrefix(driveIdRaw: string): string {
  const driveId = String(driveIdRaw || '').trim();
  if (!driveId) return 'me/drive';
  if (!/^[a-zA-Z0-9!._-]{2,128}$/.test(driveId)) {
    throw new Error('Drive ID (SharePoint / OneDrive for Business) inválido.');
  }
  return `drives/${encodeURIComponent(driveId)}`;
}

async function getOneDriveAccessToken(
  onedrive: StoredRemoteConfig['onedrive'],
  secrets: OneDriveSecrets
): Promise<string> {
  const tenantId = validateOneDriveTenant(onedrive.tenantId);
  if (!onedrive.clientId.trim() || !secrets.refreshToken) {
    throw new Error('Preencha Client ID e Refresh Token para conectar ao Microsoft OneDrive.');
  }
  const params = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: onedrive.clientId.trim(),
    refresh_token: secrets.refreshToken,
    scope: 'Files.ReadWrite offline_access',
  });
  if (secrets.clientSecret) {
    params.set('client_secret', secrets.clientSecret);
  }

  const tokenUrl = new URL(
    `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`
  );
  const bodyBuf = Buffer.from(params.toString(), 'utf-8');
  const res = await sendHttpRequest(tokenUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'content-length': String(bodyBuf.length),
    },
    body: bodyBuf,
    timeoutMs: TEST_TIMEOUT_MS,
  });
  const parsed = parseJsonSafe<{ access_token?: string; error_description?: string; error?: string }>(
    res.body
  );
  if (res.statusCode < 200 || res.statusCode >= 300 || !parsed?.access_token) {
    throw new Error(
      `Falha ao renovar token do OneDrive: ${parsed?.error_description || parsed?.error || `HTTP ${res.statusCode}`}`
    );
  }
  return parsed.access_token;
}

async function testOneDriveConnection(
  onedrive: StoredRemoteConfig['onedrive'],
  secrets: OneDriveSecrets
): Promise<string> {
  const accessToken = await getOneDriveAccessToken(onedrive, secrets);
  const prefix = buildOneDrivePrefix(onedrive.driveId);
  const driveUrl = new URL(`https://graph.microsoft.com/v1.0/${prefix}`);
  const res = await sendHttpRequest(driveUrl, {
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}` },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`Falha ao acessar OneDrive/SharePoint (HTTP ${res.statusCode}).`);
  }
  const data = parseJsonSafe<{
    name?: string;
    driveType?: string;
    owner?: { user?: { displayName?: string } };
  }>(res.body);
  const label = data?.owner?.user?.displayName || data?.name || data?.driveType || 'OneDrive';
  const folder = normalizeCloudFolderPath(onedrive.folderPath, '/SambaGuardBackups');
  return `Microsoft OneDrive conectado com sucesso (${label} · pasta ${folder}).`;
}

async function uploadOneDriveFile(
  onedrive: StoredRemoteConfig['onedrive'],
  secrets: OneDriveSecrets,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const accessToken = await getOneDriveAccessToken(onedrive, secrets);
  const prefix = buildOneDrivePrefix(onedrive.driveId);
  const folder = normalizeCloudFolderPath(onedrive.folderPath, '/SambaGuardBackups');
  const fullCloudPath = `${folder}/${filename}`;
  const encodedPath = fullCloudPath
    .replace(/^\/+/, '')
    .split('/')
    .map(encodeURIComponent)
    .join('/');

  const sessionUrl = new URL(
    `https://graph.microsoft.com/v1.0/${prefix}/root:/${encodedPath}:/createUploadSession`
  );
  const sessionBody = Buffer.from(
    JSON.stringify({
      item: {
        '@microsoft.graph.conflictBehavior': 'replace',
        name: filename,
      },
    }),
    'utf-8'
  );
  const sessionRes = await sendHttpRequest(sessionUrl, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${accessToken}`,
      'content-type': 'application/json',
      'content-length': String(sessionBody.length),
    },
    body: sessionBody,
  });
  if (sessionRes.statusCode < 200 || sessionRes.statusCode >= 300) {
    throw new Error(
      `Falha ao iniciar sessão de upload no OneDrive (HTTP ${sessionRes.statusCode}).`
    );
  }
  const sessionData = parseJsonSafe<{ uploadUrl?: string }>(sessionRes.body);
  if (!sessionData?.uploadUrl) {
    throw new Error('Microsoft Graph não retornou uploadUrl para o envio.');
  }

  const uploadUrl = await assertSafeExternalUrl(sessionData.uploadUrl);
  if (uploadUrl.protocol !== 'https:') {
    throw new Error('URL de upload do OneDrive precisa utilizar HTTPS.');
  }

  const stat = await fs.promises.stat(localFilePath);
  const fh = await fs.promises.open(localFilePath, 'r');
  try {
    let offset = 0;
    while (offset < stat.size) {
      const len = Math.min(ONEDRIVE_CHUNK_SIZE, stat.size - offset);
      const chunk = await readExactFileSlice(fh, offset, len);
      const end = offset + chunk.length - 1;
      const chunkRes = await sendHttpRequest(uploadUrl, {
        method: 'PUT',
        headers: {
          'content-length': String(chunk.length),
          'content-range': `bytes ${offset}-${end}/${stat.size}`,
        },
        body: chunk,
      });
      if (chunkRes.statusCode < 200 || chunkRes.statusCode >= 300) {
        throw new Error(`Falha ao enviar bloco para o OneDrive (HTTP ${chunkRes.statusCode}).`);
      }
      offset += chunk.length;
    }
  } finally {
    await fh.close();
  }

  return { destination: `onedrive://${fullCloudPath.replace(/^\/+/, '')}` };
}

async function pruneOneDriveBackups(
  onedrive: StoredRemoteConfig['onedrive'],
  secrets: OneDriveSecrets,
  retentionCount: number
): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const accessToken = await getOneDriveAccessToken(onedrive, secrets);
  const prefix = buildOneDrivePrefix(onedrive.driveId);
  const folder = normalizeCloudFolderPath(onedrive.folderPath, '/SambaGuardBackups');
  const encodedFolder = folder
    .replace(/^\/+/, '')
    .split('/')
    .map(encodeURIComponent)
    .join('/');

  const listUrl = new URL(
    `https://graph.microsoft.com/v1.0/${prefix}/root:/${encodedFolder}:/children?$select=id,name,lastModifiedDateTime&$top=200`
  );
  const listRes = await sendHttpRequest(listUrl, {
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}` },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if (listRes.statusCode < 200 || listRes.statusCode >= 300) return 0;

  const parsed = parseJsonSafe<{
    value?: Array<{ id: string; name: string; lastModifiedDateTime?: string }>;
  }>(listRes.body);
  const backups = (parsed?.value ?? [])
    .filter((item) => BACKUP_NAME_RE.test(item.name))
    .sort((a, b) => (b.name || '').localeCompare(a.name || ''));

  if (backups.length <= keep) return 0;
  let removed = 0;
  for (const old of backups.slice(keep)) {
    try {
      const delUrl = new URL(
        `https://graph.microsoft.com/v1.0/${prefix}/items/${encodeURIComponent(old.id)}`
      );
      const delRes = await sendHttpRequest(delUrl, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${accessToken}` },
        timeoutMs: TEST_TIMEOUT_MS,
      });
      if (delRes.statusCode >= 200 && delRes.statusCode < 300) {
        removed += 1;
      }
    } catch {
      // Ignore single delete error
    }
  }
  return removed;
}

// --- 7. Dropbox Transport (OAuth Refresh Token + Chunked Upload Session) ---

interface DropboxSecrets {
  appSecret: string;
  refreshToken: string;
  accessToken: string;
}

function encodeDropboxApiArg(value: unknown): string {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (ch) => {
    return `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`;
  });
}

async function getDropboxAccessToken(
  dropbox: StoredRemoteConfig['dropbox'],
  secrets: DropboxSecrets
): Promise<string> {
  if (secrets.refreshToken) {
    if (!dropbox.appKey.trim() || !secrets.appSecret) {
      throw new Error('Informe App Key e App Secret junto com o Refresh Token do Dropbox.');
    }
    const tokenUrl = new URL('https://api.dropboxapi.com/oauth2/token');
    const basic = Buffer.from(`${dropbox.appKey.trim()}:${secrets.appSecret}`, 'utf-8').toString(
      'base64'
    );
    const bodyBuf = Buffer.from(
      new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: secrets.refreshToken,
      }).toString(),
      'utf-8'
    );
    const res = await sendHttpRequest(tokenUrl, {
      method: 'POST',
      headers: {
        authorization: `Basic ${basic}`,
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': String(bodyBuf.length),
      },
      body: bodyBuf,
      timeoutMs: TEST_TIMEOUT_MS,
    });
    const parsed = parseJsonSafe<{ access_token?: string; error_description?: string; error?: string }>(
      res.body
    );
    if (res.statusCode < 200 || res.statusCode >= 300 || !parsed?.access_token) {
      throw new Error(
        `Falha ao renovar token do Dropbox: ${parsed?.error_description || parsed?.error || `HTTP ${res.statusCode}`}`
      );
    }
    return parsed.access_token;
  }

  if (secrets.accessToken) {
    return secrets.accessToken;
  }

  throw new Error(
    'Informe App Key, App Secret e Refresh Token (recomendado para 24/7) ou um Access Token do Dropbox.'
  );
}

async function testDropboxConnection(
  dropbox: StoredRemoteConfig['dropbox'],
  secrets: DropboxSecrets
): Promise<string> {
  const accessToken = await getDropboxAccessToken(dropbox, secrets);
  const url = new URL('https://api.dropboxapi.com/2/users/get_current_account');
  const res = await sendHttpRequest(url, {
    method: 'POST',
    headers: { authorization: `Bearer ${accessToken}` },
    timeoutMs: TEST_TIMEOUT_MS,
  });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`Falha ao validar conta Dropbox (HTTP ${res.statusCode}).`);
  }
  const data = parseJsonSafe<{ email?: string; name?: { display_name?: string } }>(res.body);
  const label = data?.email || data?.name?.display_name || 'conta conectada';
  const folder = normalizeCloudFolderPath(dropbox.folderPath, '/SambaGuardBackups');
  return `Dropbox conectado com sucesso (${label} · pasta ${folder}).`;
}

async function uploadDropboxFile(
  dropbox: StoredRemoteConfig['dropbox'],
  secrets: DropboxSecrets,
  localFilePath: string,
  filename: string
): Promise<{ destination: string }> {
  const accessToken = await getDropboxAccessToken(dropbox, secrets);
  const folder = normalizeCloudFolderPath(dropbox.folderPath, '/SambaGuardBackups');
  const cloudPath = `${folder}/${filename}`;
  const stat = await fs.promises.stat(localFilePath);

  if (stat.size <= DROPBOX_CHUNK_SIZE) {
    const uploadUrl = new URL('https://content.dropboxapi.com/2/files/upload');
    const stream = fs.createReadStream(localFilePath, { highWaterMark: 64 * 1024 });
    const res = await sendHttpRequest(uploadUrl, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/octet-stream',
        'content-length': String(stat.size),
        'dropbox-api-arg': encodeDropboxApiArg({
          path: cloudPath,
          mode: 'overwrite',
          autorename: false,
          mute: true,
        }),
      },
      body: stream,
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`Falha ao enviar backup para o Dropbox (HTTP ${res.statusCode}).`);
    }
    return { destination: `dropbox://${cloudPath.replace(/^\/+/, '')}` };
  }

  // Chunked upload session for large backups (8 MiB sequential chunks)
  const fh = await fs.promises.open(localFilePath, 'r');
  try {
    let offset = 0;
    const firstChunk = await readExactFileSlice(fh, 0, Math.min(DROPBOX_CHUNK_SIZE, stat.size));
    const startUrl = new URL('https://content.dropboxapi.com/2/files/upload_session/start');
    const startRes = await sendHttpRequest(startUrl, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/octet-stream',
        'content-length': String(firstChunk.length),
        'dropbox-api-arg': encodeDropboxApiArg({ close: false }),
      },
      body: firstChunk,
    });
    if (startRes.statusCode < 200 || startRes.statusCode >= 300) {
      throw new Error(`Falha ao iniciar sessão de upload no Dropbox (HTTP ${startRes.statusCode}).`);
    }
    const startData = parseJsonSafe<{ session_id?: string }>(startRes.body);
    if (!startData?.session_id) {
      throw new Error('Dropbox não retornou session_id na sessão de upload.');
    }
    const sessionId = startData.session_id;
    offset += firstChunk.length;

    while (offset < stat.size) {
      const remaining = stat.size - offset;
      const len = Math.min(DROPBOX_CHUNK_SIZE, remaining);
      const chunk = await readExactFileSlice(fh, offset, len);
      const isFinal = offset + chunk.length >= stat.size;

      if (!isFinal) {
        const appendUrl = new URL('https://content.dropboxapi.com/2/files/upload_session/append_v2');
        const appRes = await sendHttpRequest(appendUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${accessToken}`,
            'content-type': 'application/octet-stream',
            'content-length': String(chunk.length),
            'dropbox-api-arg': encodeDropboxApiArg({
              cursor: { session_id: sessionId, offset },
              close: false,
            }),
          },
          body: chunk,
        });
        if (appRes.statusCode < 200 || appRes.statusCode >= 300) {
          throw new Error(`Falha ao enviar parte do backup ao Dropbox (HTTP ${appRes.statusCode}).`);
        }
      } else {
        const finishUrl = new URL('https://content.dropboxapi.com/2/files/upload_session/finish');
        const finRes = await sendHttpRequest(finishUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${accessToken}`,
            'content-type': 'application/octet-stream',
            'content-length': String(chunk.length),
            'dropbox-api-arg': encodeDropboxApiArg({
              cursor: { session_id: sessionId, offset },
              commit: {
                path: cloudPath,
                mode: 'overwrite',
                autorename: false,
                mute: true,
              },
            }),
          },
          body: chunk,
        });
        if (finRes.statusCode < 200 || finRes.statusCode >= 300) {
          throw new Error(`Falha ao concluir upload no Dropbox (HTTP ${finRes.statusCode}).`);
        }
      }
      offset += chunk.length;
    }
  } finally {
    await fh.close();
  }

  return { destination: `dropbox://${cloudPath.replace(/^\/+/, '')}` };
}

async function pruneDropboxBackups(
  dropbox: StoredRemoteConfig['dropbox'],
  secrets: DropboxSecrets,
  retentionCount: number
): Promise<number> {
  const keep = Math.max(1, Math.min(100, Math.floor(retentionCount || 7)));
  const accessToken = await getDropboxAccessToken(dropbox, secrets);
  const folder = normalizeCloudFolderPath(dropbox.folderPath, '/SambaGuardBackups');

  const listBody = Buffer.from(JSON.stringify({ path: folder, recursive: false }), 'utf-8');
  const listRes = await sendHttpRequest(
    new URL('https://api.dropboxapi.com/2/files/list_folder'),
    {
      method: 'POST',
      headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/json',
        'content-length': String(listBody.length),
      },
      body: listBody,
      timeoutMs: TEST_TIMEOUT_MS,
    }
  );
  if (listRes.statusCode < 200 || listRes.statusCode >= 300) return 0;

  const parsed = parseJsonSafe<{
    entries?: Array<{ '.tag'?: string; name: string; path_lower?: string }>;
  }>(listRes.body);
  const backups = (parsed?.entries ?? [])
    .filter((e) => e['.tag'] === 'file' && BACKUP_NAME_RE.test(e.name) && e.path_lower)
    .sort((a, b) => b.name.localeCompare(a.name));

  if (backups.length <= keep) return 0;
  let removed = 0;
  for (const old of backups.slice(keep)) {
    try {
      const delBody = Buffer.from(JSON.stringify({ path: old.path_lower }), 'utf-8');
      const delRes = await sendHttpRequest(
        new URL('https://api.dropboxapi.com/2/files/delete_v2'),
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${accessToken}`,
            'content-type': 'application/json',
            'content-length': String(delBody.length),
          },
          body: delBody,
          timeoutMs: TEST_TIMEOUT_MS,
        }
      );
      if (delRes.statusCode >= 200 && delRes.statusCode < 300) {
        removed += 1;
      }
    } catch {
      // Ignore individual cleanup errors
    }
  }
  return removed;
}

// --- 8. MEGA Transport (MEGA S4 Native Object Storage & MEGA WebDAV / MEGAcmd) ---

function buildMegaS4AsS3Config(mega: StoredRemoteConfig['mega']): StoredRemoteConfig['s3'] {
  const region = (mega.s4Region || 'eu-central-1').trim();
  if (!/^[a-z0-9-]{2,32}$/.test(region)) {
    throw new Error('Região MEGA S4 inválida (ex.: eu-central-1, eu-west-2, ca-central-1).');
  }
  const endpoint = mega.s4Endpoint.trim() || `https://s3.${region}.s4.mega.io`;
  return {
    endpoint,
    region,
    bucket: mega.s4Bucket.trim(),
    prefix: mega.s4Prefix.trim(),
    accessKeyId: mega.s4AccessKeyId.trim(),
    secretAccessKeyEnc: mega.s4SecretAccessKeyEnc,
    forcePathStyle: true,
  };
}

// --- Unified Remote Dispatchers ---

export interface RemoteSecretOverrides {
  gdriveClientSecret?: string;
  gdriveRefreshToken?: string;
  gdriveServiceAccountJson?: string;
  onedriveClientSecret?: string;
  onedriveRefreshToken?: string;
  dropboxAppSecret?: string;
  dropboxRefreshToken?: string;
  dropboxAccessToken?: string;
  megaS4SecretAccessKey?: string;
  megaWebdavPassword?: string;
  s3SecretAccessKey?: string;
  webdavPassword?: string;
  httpBearerToken?: string;
}

export async function testRemoteDestination(
  remote: StoredRemoteConfig,
  overrideSecrets?: RemoteSecretOverrides
): Promise<string> {
  switch (remote.type) {
    case 'gdrive':
      return testGDriveConnection(remote.gdrive, {
        clientSecret:
          overrideSecrets?.gdriveClientSecret ?? decryptStoredSecret(remote.gdrive.clientSecretEnc),
        refreshToken:
          overrideSecrets?.gdriveRefreshToken ?? decryptStoredSecret(remote.gdrive.refreshTokenEnc),
        serviceAccountJson:
          overrideSecrets?.gdriveServiceAccountJson ??
          decryptStoredSecret(remote.gdrive.serviceAccountJsonEnc),
      });
    case 'onedrive':
      return testOneDriveConnection(remote.onedrive, {
        clientSecret:
          overrideSecrets?.onedriveClientSecret ??
          decryptStoredSecret(remote.onedrive.clientSecretEnc),
        refreshToken:
          overrideSecrets?.onedriveRefreshToken ??
          decryptStoredSecret(remote.onedrive.refreshTokenEnc),
      });
    case 'dropbox':
      return testDropboxConnection(remote.dropbox, {
        appSecret:
          overrideSecrets?.dropboxAppSecret ?? decryptStoredSecret(remote.dropbox.appSecretEnc),
        refreshToken:
          overrideSecrets?.dropboxRefreshToken ??
          decryptStoredSecret(remote.dropbox.refreshTokenEnc),
        accessToken:
          overrideSecrets?.dropboxAccessToken ?? decryptStoredSecret(remote.dropbox.accessTokenEnc),
      });
    case 'mega': {
      if (remote.mega.mode === 'webdav') {
        const pass =
          overrideSecrets?.megaWebdavPassword ?? decryptStoredSecret(remote.mega.webdavPasswordEnc);
        const msg = await testWebDavConnection(
          {
            url: remote.mega.webdavUrl,
            username: remote.mega.webdavUsername,
            passwordEnc: remote.mega.webdavPasswordEnc,
          },
          pass
        );
        return `MEGA (WebDAV): ${msg}`;
      }
      const s4AsS3 = buildMegaS4AsS3Config(remote.mega);
      const secret =
        overrideSecrets?.megaS4SecretAccessKey ??
        decryptStoredSecret(remote.mega.s4SecretAccessKeyEnc);
      const msg = await testS3Connection(s4AsS3, secret);
      return msg.replace('S3', 'MEGA S4');
    }
    case 's3': {
      const secret =
        overrideSecrets?.s3SecretAccessKey ?? decryptStoredSecret(remote.s3.secretAccessKeyEnc);
      return testS3Connection(remote.s3, secret);
    }
    case 'webdav': {
      const pass = overrideSecrets?.webdavPassword ?? decryptStoredSecret(remote.webdav.passwordEnc);
      return testWebDavConnection(remote.webdav, pass);
    }
    case 'folder':
      return testFolderConnection(remote.folder.path);
    case 'http': {
      const token =
        overrideSecrets?.httpBearerToken ?? decryptStoredSecret(remote.http.bearerTokenEnc);
      return testHttpConnection(remote.http, token);
    }
    default:
      throw new Error('Selecione e configure um destino remoto antes de testar.');
  }
}

export async function pushFileToRemoteDestination(
  remote: StoredRemoteConfig,
  localFilePath: string,
  filename: string
): Promise<{ destination: string; prunedCount: number }> {
  switch (remote.type) {
    case 'gdrive': {
      const secrets: GDriveSecrets = {
        clientSecret: decryptStoredSecret(remote.gdrive.clientSecretEnc),
        refreshToken: decryptStoredSecret(remote.gdrive.refreshTokenEnc),
        serviceAccountJson: decryptStoredSecret(remote.gdrive.serviceAccountJsonEnc),
      };
      const { destination } = await uploadGDriveFile(remote.gdrive, secrets, localFilePath, filename);
      const prunedCount = await pruneGDriveBackups(remote.gdrive, secrets, remote.retentionCount);
      return { destination, prunedCount };
    }
    case 'onedrive': {
      const secrets: OneDriveSecrets = {
        clientSecret: decryptStoredSecret(remote.onedrive.clientSecretEnc),
        refreshToken: decryptStoredSecret(remote.onedrive.refreshTokenEnc),
      };
      const { destination } = await uploadOneDriveFile(
        remote.onedrive,
        secrets,
        localFilePath,
        filename
      );
      const prunedCount = await pruneOneDriveBackups(
        remote.onedrive,
        secrets,
        remote.retentionCount
      );
      return { destination, prunedCount };
    }
    case 'dropbox': {
      const secrets: DropboxSecrets = {
        appSecret: decryptStoredSecret(remote.dropbox.appSecretEnc),
        refreshToken: decryptStoredSecret(remote.dropbox.refreshTokenEnc),
        accessToken: decryptStoredSecret(remote.dropbox.accessTokenEnc),
      };
      const { destination } = await uploadDropboxFile(
        remote.dropbox,
        secrets,
        localFilePath,
        filename
      );
      const prunedCount = await pruneDropboxBackups(remote.dropbox, secrets, remote.retentionCount);
      return { destination, prunedCount };
    }
    case 'mega': {
      if (remote.mega.mode === 'webdav') {
        const pass = decryptStoredSecret(remote.mega.webdavPasswordEnc);
        const wdCfg: StoredRemoteConfig['webdav'] = {
          url: remote.mega.webdavUrl,
          username: remote.mega.webdavUsername,
          passwordEnc: remote.mega.webdavPasswordEnc,
        };
        const { destination } = await uploadWebDavFile(wdCfg, pass, localFilePath, filename);
        const prunedCount = await pruneWebDavBackups(wdCfg, pass, remote.retentionCount);
        return { destination: `mega-webdav://${destination.replace(/^https?:\/\//i, '')}`, prunedCount };
      }
      const s4AsS3 = buildMegaS4AsS3Config(remote.mega);
      const secret = decryptStoredSecret(remote.mega.s4SecretAccessKeyEnc);
      const { destination, key } = await uploadS3File(s4AsS3, secret, localFilePath, filename);
      const prunedCount = await pruneS3Backups(s4AsS3, secret, remote.retentionCount);
      return { destination: `mega-s4://${s4AsS3.bucket}/${key}` || destination, prunedCount };
    }
    case 's3': {
      const secret = decryptStoredSecret(remote.s3.secretAccessKeyEnc);
      const { destination } = await uploadS3File(remote.s3, secret, localFilePath, filename);
      const prunedCount = await pruneS3Backups(remote.s3, secret, remote.retentionCount);
      return { destination, prunedCount };
    }
    case 'webdav': {
      const pass = decryptStoredSecret(remote.webdav.passwordEnc);
      const { destination } = await uploadWebDavFile(remote.webdav, pass, localFilePath, filename);
      const prunedCount = await pruneWebDavBackups(remote.webdav, pass, remote.retentionCount);
      return { destination, prunedCount };
    }
    case 'folder': {
      const { destination } = await uploadFolderFile(remote.folder.path, localFilePath, filename);
      const prunedCount = await pruneFolderBackups(remote.folder.path, remote.retentionCount);
      return { destination, prunedCount };
    }
    case 'http': {
      const token = decryptStoredSecret(remote.http.bearerTokenEnc);
      const { destination } = await uploadHttpFile(remote.http, token, localFilePath, filename);
      return { destination, prunedCount: 0 };
    }
    default:
      throw new Error('Nenhum destino remoto está configurado no momento.');
  }
}
