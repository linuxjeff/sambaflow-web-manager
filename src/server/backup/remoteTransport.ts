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

// --- Unified Remote Dispatchers ---

export async function testRemoteDestination(
  remote: StoredRemoteConfig,
  overrideSecrets?: {
    s3SecretAccessKey?: string;
    webdavPassword?: string;
    httpBearerToken?: string;
  }
): Promise<string> {
  switch (remote.type) {
    case 's3': {
      const secret = overrideSecrets?.s3SecretAccessKey ?? decryptStoredSecret(remote.s3.secretAccessKeyEnc);
      return testS3Connection(remote.s3, secret);
    }
    case 'webdav': {
      const pass = overrideSecrets?.webdavPassword ?? decryptStoredSecret(remote.webdav.passwordEnc);
      return testWebDavConnection(remote.webdav, pass);
    }
    case 'folder':
      return testFolderConnection(remote.folder.path);
    case 'http': {
      const token = overrideSecrets?.httpBearerToken ?? decryptStoredSecret(remote.http.bearerTokenEnc);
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
