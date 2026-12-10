import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import type { TlsCertificateInfo } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import type { StoredTlsSettings } from '../db/store.ts';

const execFileAsync = promisify(execFile);

const CERT_FILE = 'server.crt';
const KEY_FILE = 'server.key';
const CA_FILE = 'ca.crt';

const MAX_PEM_BYTES = 128 * 1024;
const COMMON_NAME_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$/;
const DNS_SAN_RE =
  /^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export interface RuntimeListenerState {
  protocol: 'http' | 'https';
  port: number;
}

let runtimeListenerState: RuntimeListenerState = {
  protocol: 'http',
  port: serverConfig.port,
};

export function setRuntimeListenerState(protocol: 'http' | 'https', port: number): void {
  runtimeListenerState = { protocol, port };
}

export function getRuntimeListenerState(): RuntimeListenerState {
  return { ...runtimeListenerState };
}

function getTlsFilePaths(): { dir: string; certPath: string; keyPath: string; caPath: string } {
  const dir = serverConfig.tlsDir;
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return {
    dir,
    certPath: path.join(dir, CERT_FILE),
    keyPath: path.join(dir, KEY_FILE),
    caPath: path.join(dir, CA_FILE),
  };
}

function extractCommonName(subject: string): string | null {
  for (const line of subject.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith('CN=')) {
      return trimmed.slice(3).trim() || null;
    }
  }
  const match = subject.match(/(?:^|,\s*)CN=([^,\n]+)/);
  return match ? match[1].trim() : null;
}

export interface ParsedCertMetadata {
  commonName: string | null;
  subject: string;
  issuer: string;
  subjectAltName: string | null;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
}

export function parseCertificatePem(certPem: string): ParsedCertMetadata {
  const x509 = new crypto.X509Certificate(certPem);
  return {
    commonName: extractCommonName(x509.subject),
    subject: x509.subject.replace(/\r?\n/g, ', '),
    issuer: x509.issuer.replace(/\r?\n/g, ', '),
    subjectAltName: x509.subjectAltName ?? null,
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    fingerprint256: x509.fingerprint256,
  };
}

export function validateCertificatePair(
  certPemRaw: string,
  keyPemRaw: string,
  caPemRaw?: string
): { certPem: string; keyPem: string; caPem?: string; metadata: ParsedCertMetadata } {
  const certPem = certPemRaw.trim();
  const keyPem = keyPemRaw.trim();
  const caPem = caPemRaw ? caPemRaw.trim() : '';

  if (!certPem || !keyPem) {
    throw new Error('Informe tanto o certificado (PEM) quanto a chave privada (PEM).');
  }
  if (
    Buffer.byteLength(certPem, 'utf-8') > MAX_PEM_BYTES ||
    Buffer.byteLength(keyPem, 'utf-8') > MAX_PEM_BYTES ||
    Buffer.byteLength(caPem, 'utf-8') > MAX_PEM_BYTES
  ) {
    throw new Error('Arquivo PEM excede o limite máximo permitido (128 KB).');
  }

  if (!certPem.includes('-----BEGIN CERTIFICATE-----')) {
    throw new Error('Certificado inválido: cabeçalho PEM "-----BEGIN CERTIFICATE-----" ausente.');
  }
  if (!/-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/.test(keyPem)) {
    if (keyPem.includes('ENCRYPTED PRIVATE KEY')) {
      throw new Error(
        'Chave privada criptografada com senha não é suportada. Descriptografe a chave antes de enviar.'
      );
    }
    throw new Error('Chave privada inválida: cabeçalho PEM de chave privada ausente.');
  }
  if (caPem && !caPem.includes('-----BEGIN CERTIFICATE-----')) {
    throw new Error('Cadeia CA intermediária inválida: deve estar em formato PEM.');
  }

  let metadata: ParsedCertMetadata;
  try {
    metadata = parseCertificatePem(certPem);
  } catch {
    throw new Error('Não foi possível interpretar o certificado X.509 informado.');
  }

  try {
    tls.createSecureContext({
      cert: certPem,
      key: keyPem,
      ca: caPem || undefined,
      minVersion: 'TLSv1.2',
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : 'par incompatível';
    throw new Error(
      `Falha na validação criptográfica do certificado e chave privada (${detail}). Verifique se a chave corresponde ao certificado.`
    );
  }

  return {
    certPem: `${certPem}\n`,
    keyPem: `${keyPem}\n`,
    caPem: caPem ? `${caPem}\n` : undefined,
    metadata,
  };
}

function writeAtomicFile(targetPath: string, content: string, mode: number): void {
  const tmpPath = `${targetPath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf-8', mode });
  try {
    fs.chmodSync(tmpPath, mode);
  } catch {
    // Ignore chmod issues on restricted filesystems
  }
  fs.renameSync(tmpPath, targetPath);
}

export function saveCustomCertificate(
  certPemRaw: string,
  keyPemRaw: string,
  caPemRaw?: string
): ParsedCertMetadata {
  const validated = validateCertificatePair(certPemRaw, keyPemRaw, caPemRaw);
  const { certPath, keyPath, caPath } = getTlsFilePaths();

  writeAtomicFile(keyPath, validated.keyPem, 0o600);
  writeAtomicFile(certPath, validated.certPem, 0o644);

  if (validated.caPem) {
    writeAtomicFile(caPath, validated.caPem, 0o644);
  } else if (fs.existsSync(caPath)) {
    fs.unlinkSync(caPath);
  }

  return validated.metadata;
}

function detectLocalIpv4s(): string[] {
  const ips: string[] = [];
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const addr of entries ?? []) {
      if (addr.family === 'IPv4' && !addr.internal && !addr.address.startsWith('169.254.')) {
        ips.push(addr.address);
      }
    }
  }
  return Array.from(new Set(ips));
}

export async function generateSelfSignedCertificate(params: {
  commonName: string;
  mdnsName: string;
  extraSans?: string[];
  days?: number;
}): Promise<ParsedCertMetadata> {
  const cn = params.commonName.trim().toLowerCase();
  const cnIsIp = net.isIP(cn) === 4;
  if (!cnIsIp && !COMMON_NAME_RE.test(cn)) {
    throw new Error(
      'Nome comum (CN) inválido. Use um domínio/hostname válido (ex.: sambaguard.local) ou IPv4.'
    );
  }

  const days = params.days === undefined ? 825 : Number(params.days);
  if (!Number.isInteger(days) || days < 30 || days > 3650) {
    throw new Error('A validade do certificado deve estar entre 30 e 3650 dias.');
  }

  const sanSet = new Set<string>();
  const addSan = (rawValue: string): void => {
    const clean = rawValue.trim();
    if (!clean) return;
    const ipType = net.isIP(clean);
    if (ipType === 4 || ipType === 6) {
      sanSet.add(`IP:${clean}`);
      return;
    }
    if (!DNS_SAN_RE.test(clean) || clean.length > 253) {
      throw new Error(`Entrada SAN inválida: "${clean}". Informe apenas hostnames DNS ou endereços IP.`);
    }
    sanSet.add(`DNS:${clean.toLowerCase()}`);
  };

  addSan(cn);
  const cleanMdns = params.mdnsName.trim().toLowerCase().replace(/\.local$/i, '');
  if (cleanMdns && DNS_SAN_RE.test(cleanMdns)) {
    addSan(`${cleanMdns}.local`);
    addSan(cleanMdns);
  }
  sanSet.add('DNS:localhost');
  sanSet.add('IP:127.0.0.1');

  for (const ip of detectLocalIpv4s()) {
    sanSet.add(`IP:${ip}`);
  }

  for (const extra of params.extraSans ?? []) {
    if (sanSet.size >= 32) break;
    addSan(extra);
  }

  const sanExtension = `subjectAltName=${Array.from(sanSet).join(',')}`;
  const { dir, certPath, keyPath, caPath } = getTlsFilePaths();
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpKeyPath = path.join(dir, `.gen-${nonce}.key`);
  const tmpCertPath = path.join(dir, `.gen-${nonce}.crt`);

  try {
    await execFileAsync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-sha256',
        '-days',
        String(days),
        '-nodes',
        '-keyout',
        tmpKeyPath,
        '-out',
        tmpCertPath,
        '-subj',
        `/CN=${cn}`,
        '-addext',
        sanExtension,
      ],
      { timeout: 15_000 }
    );

    const certPem = fs.readFileSync(tmpCertPath, 'utf-8');
    const keyPem = fs.readFileSync(tmpKeyPath, 'utf-8');
    const validated = validateCertificatePair(certPem, keyPem);

    try {
      fs.chmodSync(tmpKeyPath, 0o600);
      fs.chmodSync(tmpCertPath, 0o644);
    } catch {
      // Ignore chmod issues on restricted filesystems
    }

    fs.renameSync(tmpKeyPath, keyPath);
    fs.renameSync(tmpCertPath, certPath);

    if (fs.existsSync(caPath)) {
      fs.unlinkSync(caPath);
    }

    return validated.metadata;
  } catch (err) {
    if (fs.existsSync(tmpKeyPath)) {
      try {
        fs.unlinkSync(tmpKeyPath);
      } catch {
        // ignore cleanup error
      }
    }
    if (fs.existsSync(tmpCertPath)) {
      try {
        fs.unlinkSync(tmpCertPath);
      } catch {
        // ignore cleanup error
      }
    }
    if (err instanceof Error && 'code' in err && (err as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error('Utilitário "openssl" não encontrado no sistema para gerar certificado autoassinado.');
    }
    throw err instanceof Error ? err : new Error('Falha ao gerar certificado autoassinado.');
  }
}

export function removeTlsFiles(): void {
  const { certPath, keyPath, caPath } = getTlsFilePaths();
  for (const file of [keyPath, certPath, caPath]) {
    if (fs.existsSync(file)) {
      try {
        fs.unlinkSync(file);
      } catch {
        // ignore
      }
    }
  }
}

export function loadTlsCredentials(): { key: Buffer; cert: Buffer; ca?: Buffer } | null {
  try {
    const { certPath, keyPath, caPath } = getTlsFilePaths();
    if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
      return null;
    }
    const cert = fs.readFileSync(certPath);
    const key = fs.readFileSync(keyPath);
    const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined;

    // Validate before handing over to https.createServer
    tls.createSecureContext({ cert, key, ca, minVersion: 'TLSv1.2' });
    return { key, cert, ca };
  } catch {
    return null;
  }
}

export function readPublicCertificatePem(): string | null {
  try {
    const { certPath } = getTlsFilePaths();
    if (!fs.existsSync(certPath)) return null;
    return fs.readFileSync(certPath, 'utf-8');
  } catch {
    return null;
  }
}

export function getTlsCertificateInfo(storedTls: StoredTlsSettings): TlsCertificateInfo {
  const { certPath, keyPath } = getTlsFilePaths();
  const hasFiles = fs.existsSync(certPath) && fs.existsSync(keyPath);

  let parsed: ParsedCertMetadata | null = null;
  if (hasFiles) {
    try {
      const certPem = fs.readFileSync(certPath, 'utf-8');
      parsed = parseCertificatePem(certPem);
    } catch {
      parsed = null;
    }
  }

  return {
    enabled: Boolean(storedTls.enabled && hasFiles && parsed),
    mode: hasFiles ? storedTls.mode : 'none',
    hasFiles: Boolean(hasFiles && parsed),
    commonName: parsed?.commonName ?? null,
    subject: parsed?.subject ?? null,
    issuer: parsed?.issuer ?? null,
    subjectAltName: parsed?.subjectAltName ?? null,
    validFrom: parsed?.validFrom ?? null,
    validTo: parsed?.validTo ?? null,
    fingerprint256: parsed?.fingerprint256 ?? null,
    updatedAt: storedTls.updatedAt,
  };
}
