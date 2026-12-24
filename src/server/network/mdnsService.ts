import { type ChildProcess, spawn } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import type { MdnsMode, MdnsStatus } from '../../shared/types.ts';

export const MDNS_MULTICAST_ADDR = '224.0.0.251';
export const MDNS_PORT = 5353;
export const DEFAULT_MDNS_HOSTNAME = 'sambaguard.local';
export const DEFAULT_MDNS_TTL_SECONDS = 120;

const DNS_TYPE_A = 1;
const DNS_TYPE_ANY = 255;
const DNS_CLASS_IN = 0x0001;
const DNS_CLASS_IN_CACHE_FLUSH = 0x8001;
const DNS_QU_MASK = 0x8000;
const DNS_RESPONSE_AUTHORITATIVE_FLAGS = 0x8400; // QR=1, AA=1

const AVAHI_SOCKETS = ['/run/avahi-daemon/socket', '/var/run/avahi-daemon/socket'];
const AVAHI_BINARIES: Array<{ path: string; isAddressOnlyBin: boolean }> = [
  { path: '/usr/bin/avahi-publish', isAddressOnlyBin: false },
  { path: '/bin/avahi-publish', isAddressOnlyBin: false },
  { path: '/usr/bin/avahi-publish-address', isAddressOnlyBin: true },
  { path: '/bin/avahi-publish-address', isAddressOnlyBin: true },
];

const LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface MdnsHostnameValidation {
  valid: boolean;
  hostname: string;
  shortName: string;
  error?: string;
}

/**
 * Strictly normalizes and validates a `.local` mDNS hostname.
 * Blocks invalid characters, empty labels, leading/trailing hyphens,
 * spaces, control chars, and shell/argument injection patterns.
 */
export function normalizeAndValidateMdnsHostname(raw: string): MdnsHostnameValidation {
  if (typeof raw !== 'string') {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Nome mDNS deve ser uma string.',
    };
  }

  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Informe um nome mDNS válido (ex.: sambaguard.local).',
    };
  }

  // Reject any whitespace, control chars, or characters outside [a-z0-9.-]
  if (!/^[a-z0-9.-]+$/.test(trimmed)) {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Nome mDNS contém caracteres inválidos. Use apenas letras minúsculas, números, hífens e pontos.',
    };
  }

  // Strip a single trailing dot (FQDN form), never double dots
  const withoutTrailingDot = trimmed.endsWith('.') && !trimmed.endsWith('..')
    ? trimmed.slice(0, -1)
    : trimmed;

  const fullHost = withoutTrailingDot.endsWith('.local')
    ? withoutTrailingDot
    : `${withoutTrailingDot}.local`;

  if (fullHost.length > 253) {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Nome mDNS excede o limite de 253 caracteres.',
    };
  }

  if (fullHost === '.local' || fullHost.startsWith('.') || fullHost.includes('..')) {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Formato de nome mDNS inválido.',
    };
  }

  const labels = fullHost.split('.');
  if (labels.length < 2 || labels[labels.length - 1] !== 'local') {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Hostname mDNS deve terminar com .local.',
    };
  }

  for (const label of labels) {
    if (!LABEL_REGEX.test(label)) {
      return {
        valid: false,
        hostname: '',
        shortName: '',
        error: `Rótulo "${label}" inválido no hostname mDNS (use letras minúsculas, números e hífens sem iniciar ou terminar com hífen).`,
      };
    }
  }

  // Prevent leading dash on full host (extra guard against CLI option injection)
  if (fullHost.startsWith('-')) {
    return {
      valid: false,
      hostname: '',
      shortName: '',
      error: 'Hostname mDNS não pode iniciar com hífen.',
    };
  }

  const shortName = labels.slice(0, -1).join('.');
  return {
    valid: true,
    hostname: fullHost,
    shortName,
  };
}

/**
 * Formats the accessible `.local` URL, omitting default ports (:80 for HTTP, :443 for HTTPS).
 */
export function formatMdnsUrl(
  protocol: 'http' | 'https',
  hostname: string,
  port: number
): string {
  const safeProtocol = protocol === 'https' ? 'https' : 'http';
  const normalizedPort = Number.isInteger(port) && port >= 1 && port <= 65535
    ? port
    : safeProtocol === 'https'
      ? 443
      : 80;

  if (
    (safeProtocol === 'http' && normalizedPort === 80) ||
    (safeProtocol === 'https' && normalizedPort === 443)
  ) {
    return `${safeProtocol}://${hostname}`;
  }
  return `${safeProtocol}://${hostname}:${normalizedPort}`;
}

export interface DetectedLanIpv4 {
  ip: string;
  iface: string;
}

function scoreInterfaceName(ifaceName: string): number {
  const name = ifaceName.toLowerCase();
  if (name === 'br0') return 0;
  if (/^br(?:\d+|-)/.test(name)) return 1;
  if (/^(?:eth|enp|eno|ens|em|bond|wlan|wlp)/.test(name)) return 2;
  if (/^(?:docker|veth|virbr|cni|flannel|kube|tailscale|wg|tun|tap|zt)/.test(name)) return 10;
  return 5;
}

/**
 * Detects the primary LAN IPv4 address.
 * Ignores loopback (`lo`), internal addresses, and link-local (`169.254.x.x`).
 * Prioritizes primary bridge interfaces (`br0`, `br*`), then physical LAN NICs,
 * then the first remaining active IPv4 address.
 */
export function detectPrimaryLanIpv4(
  interfacesOverride?: NodeJS.Dict<os.NetworkInterfaceInfo[]>
): DetectedLanIpv4 | null {
  const interfaces = interfacesOverride ?? os.networkInterfaces();
  const candidates: Array<{ ip: string; iface: string; priority: number; order: number }> = [];
  let order = 0;

  for (const [ifaceName, entries] of Object.entries(interfaces)) {
    if (!entries || ifaceName === 'lo' || ifaceName.toLowerCase().startsWith('lo')) {
      continue;
    }
    for (const addr of entries) {
      const family = String(addr.family);
      if (family !== 'IPv4' && family !== '4') continue;
      if (addr.internal) continue;
      if (!addr.address || !net.isIPv4(addr.address)) continue;
      if (addr.address.startsWith('127.') || addr.address.startsWith('169.254.')) continue;

      candidates.push({
        ip: addr.address,
        iface: ifaceName,
        priority: scoreInterfaceName(ifaceName),
        order: order++,
      });
    }
  }

  if (candidates.length === 0) {
    return null;
  }

  candidates.sort((a, b) => a.priority - b.priority || a.order - b.order);
  return { ip: candidates[0].ip, iface: candidates[0].iface };
}

/**
 * Encodes a validated domain name into DNS wire-format labels ending with a 0x00 root byte.
 */
export function encodeDnsName(hostname: string): Buffer {
  const cleaned = hostname.trim().toLowerCase().replace(/\.$/, '');
  const labels = cleaned.split('.').filter(Boolean);
  const parts: Buffer[] = [];
  for (const label of labels) {
    const labelBuf = Buffer.from(label, 'ascii');
    if (labelBuf.length === 0 || labelBuf.length > 63) {
      throw new Error(`Rótulo DNS inválido: "${label}"`);
    }
    parts.push(Buffer.from([labelBuf.length]), labelBuf);
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}

/**
 * Builds an authoritative mDNS DNS-A Response packet (RFC 6762):
 * - Header: ID=0, Flags=0x8400 (QR=1, AA=1), QDCOUNT=0, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
 * - Answer: QNAME, TYPE=A (1), CLASS=IN+cache-flush (0x8001), TTL=120s, RDLENGTH=4, IPv4 octets
 */
export function buildMdnsAResponsePacket(
  hostname: string,
  ip: string,
  ttlSeconds: number = DEFAULT_MDNS_TTL_SECONDS
): Buffer {
  if (!net.isIPv4(ip)) {
    throw new Error(`Endereço IPv4 inválido para registro mDNS A: "${ip}"`);
  }
  const octets = ip.split('.').map((n) => Number(n));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    throw new Error(`Octetos IPv4 inválidos: "${ip}"`);
  }

  const safeTtl = Math.max(1, Math.min(86400, Math.floor(ttlSeconds)));
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x0000, 0); // Transaction ID = 0 for mDNS
  header.writeUInt16BE(DNS_RESPONSE_AUTHORITATIVE_FLAGS, 2); // QR=1, AA=1
  header.writeUInt16BE(0, 4); // QDCOUNT
  header.writeUInt16BE(1, 6); // ANCOUNT
  header.writeUInt16BE(0, 8); // NSCOUNT
  header.writeUInt16BE(0, 10); // ARCOUNT

  const nameBuf = encodeDnsName(hostname);
  const rrFixed = Buffer.alloc(14);
  rrFixed.writeUInt16BE(DNS_TYPE_A, 0);
  rrFixed.writeUInt16BE(DNS_CLASS_IN_CACHE_FLUSH, 2);
  rrFixed.writeUInt32BE(safeTtl, 4);
  rrFixed.writeUInt16BE(4, 8); // RDLENGTH
  rrFixed[10] = octets[0];
  rrFixed[11] = octets[1];
  rrFixed[12] = octets[2];
  rrFixed[13] = octets[3];

  return Buffer.concat([header, nameBuf, rrFixed]);
}

export interface ParsedMdnsQuestion {
  name: string;
  qtype: number;
  qclass: number;
  unicastRequested: boolean;
}

export interface ParsedMdnsQuery {
  isQuery: boolean;
  questions: ParsedMdnsQuestion[];
}

/**
 * Safely parses a DNS wire-format domain name with strict bounds checks
 * and compression-pointer loop protection against malformed LAN packets.
 */
function parseDnsNameSafe(
  buf: Buffer,
  startOffset: number
): { name: string; nextOffset: number } | null {
  if (startOffset < 0 || startOffset >= buf.length) return null;

  const labels: string[] = [];
  let offset = startOffset;
  let nextOffset = -1;
  let jumped = false;
  let jumps = 0;
  let totalLength = 0;
  const visitedOffsets = new Set<number>();

  while (offset < buf.length) {
    if (visitedOffsets.has(offset)) {
      return null; // Compression pointer loop
    }
    visitedOffsets.add(offset);

    const len = buf[offset];
    if (len === 0) {
      if (!jumped) {
        nextOffset = offset + 1;
      }
      break;
    }

    // Compression pointer (top two bits = 11)
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) return null;
      jumps += 1;
      if (jumps > 10) return null;

      const pointer = ((len & 0x3f) << 8) | buf[offset + 1];
      if (pointer >= buf.length) return null;

      if (!jumped) {
        nextOffset = offset + 2;
        jumped = true;
      }
      offset = pointer;
      continue;
    }

    // Reject reserved label types (01 or 10)
    if ((len & 0xc0) !== 0) {
      return null;
    }

    const labelStart = offset + 1;
    const labelEnd = labelStart + len;
    if (labelEnd > buf.length) return null;

    totalLength += len + 1;
    if (totalLength > 255) return null;

    labels.push(buf.subarray(labelStart, labelEnd).toString('ascii').toLowerCase());
    offset = labelEnd;
  }

  if (nextOffset < 0 || nextOffset > buf.length) return null;

  return {
    name: labels.join('.'),
    nextOffset,
  };
}

/**
 * Safely parses an incoming UDP mDNS packet and extracts its questions if it is a query (QR=0).
 */
export function parseMdnsQueryPacket(msg: Buffer): ParsedMdnsQuery {
  if (!Buffer.isBuffer(msg) || msg.length < 12) {
    return { isQuery: false, questions: [] };
  }

  const flags = msg.readUInt16BE(2);
  const isResponse = (flags & 0x8000) !== 0;
  if (isResponse) {
    return { isQuery: false, questions: [] };
  }

  const qdCount = Math.min(msg.readUInt16BE(4), 64); // Cap iterations on malformed packets
  const questions: ParsedMdnsQuestion[] = [];
  let offset = 12;

  for (let i = 0; i < qdCount; i++) {
    const parsedName = parseDnsNameSafe(msg, offset);
    if (!parsedName) break;
    offset = parsedName.nextOffset;
    if (offset + 4 > msg.length) break;

    const qtype = msg.readUInt16BE(offset);
    const rawQclass = msg.readUInt16BE(offset + 2);
    offset += 4;

    questions.push({
      name: parsedName.name,
      qtype,
      qclass: rawQclass & 0x7fff,
      unicastRequested: (rawQclass & DNS_QU_MASK) !== 0,
    });
  }

  return { isQuery: true, questions };
}

export interface AvahiRuntimeDetection {
  available: boolean;
  socketPath: string | null;
  publishBin: string | null;
  isAddressOnlyBin: boolean;
}

export function detectAvahiRuntime(): AvahiRuntimeDetection {
  let socketPath: string | null = null;
  for (const sock of AVAHI_SOCKETS) {
    try {
      if (fs.existsSync(sock)) {
        socketPath = sock;
        break;
      }
    } catch {
      // Ignore permission/stat error
    }
  }

  let publishBin: string | null = null;
  let isAddressOnlyBin = false;
  for (const candidate of AVAHI_BINARIES) {
    try {
      if (fs.existsSync(candidate.path)) {
        publishBin = candidate.path;
        isAddressOnlyBin = candidate.isAddressOnlyBin;
        break;
      }
    } catch {
      // Ignore
    }
  }

  return {
    available: Boolean(socketPath && publishBin),
    socketPath,
    publishBin,
    isAddressOnlyBin,
  };
}

export interface MdnsStartOptions {
  hostname: string;
  protocol: 'http' | 'https';
  port: number;
}

export interface MdnsReconfigureOptions {
  hostname?: string;
  protocol?: 'http' | 'https';
  port?: number;
}

export interface MdnsServiceDependencies {
  detectAvahi?: () => AvahiRuntimeDetection;
  detectLanIpv4?: () => DetectedLanIpv4 | null;
  createUdpSocket?: () => dgram.Socket;
  monitorIntervalMs?: number;
}

export class MdnsService {
  private hostname: string = DEFAULT_MDNS_HOSTNAME;
  private protocol: 'http' | 'https' = 'http';
  private port: number = 80;
  private ip: string | null = null;
  private iface: string | null = null;
  private mode: MdnsMode = 'standby';
  private active = false;
  private detail = 'Serviço mDNS ainda não iniciado.';

  private avahiProc: ChildProcess | null = null;
  private udpSocket: dgram.Socket | null = null;
  private monitorTimer: ReturnType<typeof setInterval> | null = null;
  private started = false;
  private stopping = false;
  private refreshInFlight: Promise<void> | null = null;
  private lastMulticastReplyAt = 0;
  private unicastReplyByIp = new Map<string, number>();

  private readonly detectAvahiFn: () => AvahiRuntimeDetection;
  private readonly detectLanIpv4Fn: () => DetectedLanIpv4 | null;
  private readonly createUdpSocketFn: () => dgram.Socket;
  private readonly monitorIntervalMs: number;

  constructor(deps: MdnsServiceDependencies = {}) {
    this.detectAvahiFn = deps.detectAvahi ?? detectAvahiRuntime;
    this.detectLanIpv4Fn = deps.detectLanIpv4 ?? (() => detectPrimaryLanIpv4());
    this.createUdpSocketFn =
      deps.createUdpSocket ?? (() => dgram.createSocket({ type: 'udp4', reuseAddr: true }));
    this.monitorIntervalMs = deps.monitorIntervalMs ?? 30_000;
  }

  public getStatus(): MdnsStatus {
    return {
      hostname: this.hostname,
      url: formatMdnsUrl(this.protocol, this.hostname, this.port),
      ip: this.ip,
      mode: this.mode,
      active: this.active,
      detail: this.detail,
      protocol: this.protocol,
      port: this.port,
    };
  }

  public async start(options: MdnsStartOptions): Promise<MdnsStatus> {
    const validated = normalizeAndValidateMdnsHostname(options.hostname);
    this.hostname = validated.valid ? validated.hostname : DEFAULT_MDNS_HOSTNAME;
    this.protocol = options.protocol === 'https' ? 'https' : 'http';
    this.port = options.port;
    this.started = true;
    this.stopping = false;

    await this.activateBestMode();
    this.ensureMonitorTimer();
    return this.getStatus();
  }

  public updateEndpoint(protocol: 'http' | 'https', port: number): MdnsStatus {
    this.protocol = protocol === 'https' ? 'https' : 'http';
    this.port = port;
    return this.getStatus();
  }

  public async reconfigure(options: MdnsReconfigureOptions): Promise<MdnsStatus> {
    let hostnameChanged = false;

    if (options.hostname !== undefined) {
      const validated = normalizeAndValidateMdnsHostname(options.hostname);
      if (!validated.valid) {
        throw new Error(validated.error || 'Hostname mDNS inválido.');
      }
      if (validated.hostname !== this.hostname) {
        this.hostname = validated.hostname;
        hostnameChanged = true;
      }
    }

    if (options.protocol !== undefined) {
      this.protocol = options.protocol === 'https' ? 'https' : 'http';
    }
    if (options.port !== undefined) {
      this.port = options.port;
    }

    if (this.started && (hostnameChanged || !this.active)) {
      await this.activateBestMode();
    }

    return this.getStatus();
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    this.started = false;

    if (this.monitorTimer) {
      clearInterval(this.monitorTimer);
      this.monitorTimer = null;
    }

    await this.teardownTransports();
    this.active = false;
    this.mode = 'standby';
    this.detail = 'Serviço mDNS encerrado.';
  }

  private ensureMonitorTimer(): void {
    if (this.monitorTimer) return;
    this.monitorTimer = setInterval(() => {
      if (this.stopping || !this.started) return;
      void this.checkNetworkAndDaemonHealth();
    }, this.monitorIntervalMs);
    if (typeof this.monitorTimer.unref === 'function') {
      this.monitorTimer.unref();
    }
  }

  private async checkNetworkAndDaemonHealth(): Promise<void> {
    if (this.refreshInFlight || this.stopping) return;
    this.refreshInFlight = (async () => {
      try {
        const detected = this.detectLanIpv4Fn();
        const nextIp = detected?.ip ?? null;
        const avahi = this.detectAvahiFn();

        // Case 1: LAN IPv4 changed (e.g. DHCP lease renewal)
        if (nextIp !== this.ip) {
          await this.activateBestMode();
          return;
        }

        // Case 2: Avahi daemon became available after startup -> upgrade to Mode 1
        if (avahi.available && this.mode !== 'avahi' && nextIp) {
          await this.activateBestMode();
          return;
        }

        // Case 3: In standby, retry activating if LAN IPv4 is present
        if (this.mode === 'standby' && nextIp) {
          await this.activateBestMode();
        }
      } catch {
        // Never allow monitor ticks to crash the process
      } finally {
        this.refreshInFlight = null;
      }
    })();
    await this.refreshInFlight;
  }

  private async teardownTransports(): Promise<void> {
    if (this.avahiProc) {
      const proc = this.avahiProc;
      this.avahiProc = null;
      try {
        proc.removeAllListeners();
        if (!proc.killed) {
          proc.kill('SIGTERM');
        }
      } catch {
        // Ignore
      }
    }

    if (this.udpSocket) {
      const sock = this.udpSocket;
      this.udpSocket = null;
      await new Promise<void>((resolve) => {
        try {
          sock.removeAllListeners();
          sock.close(() => resolve());
        } catch {
          resolve();
        }
      });
    }
  }

  private async activateBestMode(): Promise<void> {
    await this.teardownTransports();
    if (this.stopping) return;

    const detected = this.detectLanIpv4Fn();
    this.ip = detected?.ip ?? null;
    this.iface = detected?.iface ?? null;

    if (!this.ip) {
      this.mode = 'standby';
      this.active = false;
      this.detail =
        'Em standby: nenhuma interface IPv4 de rede local ativa foi detectada para anunciar via mDNS.';
      return;
    }

    // Mode 1 — Prefer avahi-daemon on Linux/Debian hosts
    const avahi = this.detectAvahiFn();
    if (avahi.available && avahi.publishBin) {
      const avahiStarted = await this.startAvahiPublisher(
        avahi.publishBin,
        avahi.isAddressOnlyBin,
        this.hostname,
        this.ip
      );
      if (avahiStarted) {
        return;
      }
    }

    // Mode 2 — Native Node.js UDP 5353 mDNS responder
    const nativeStarted = await this.startNativeUdpResponder(this.hostname, this.ip);
    if (nativeStarted) {
      return;
    }

    // Mode 3 — Resilient standby (never crashes the app)
    this.mode = 'standby';
    this.active = false;
    this.detail =
      'Em standby: avahi-daemon e porta UDP 5353 indisponíveis neste ambiente (sandbox/contêiner). Em servidor Linux com rede local, o anúncio mDNS ativa automaticamente.';
  }

  private async startAvahiPublisher(
    binaryPath: string,
    isAddressOnlyBin: boolean,
    hostname: string,
    ip: string
  ): Promise<boolean> {
    // Re-validate strictly right before spawn to guarantee zero argument injection
    const hostCheck = normalizeAndValidateMdnsHostname(hostname);
    if (!hostCheck.valid || !net.isIPv4(ip)) {
      return false;
    }

    const args = isAddressOnlyBin
      ? ['-R', hostCheck.hostname, ip]
      : ['-a', '-R', hostCheck.hostname, ip];

    return new Promise<boolean>((resolve) => {
      let settled = false;
      let stderrSnippet = '';

      let child: ChildProcess;
      try {
        child = spawn(binaryPath, args, {
          shell: false,
          stdio: ['ignore', 'ignore', 'pipe'],
        });
      } catch {
        resolve(false);
        return;
      }

      this.avahiProc = child;

      child.stderr?.on('data', (chunk: Buffer) => {
        if (stderrSnippet.length < 240) {
          stderrSnippet += chunk.toString('utf-8');
        }
      });

      const startupTimer = setTimeout(() => {
        if (!settled && this.avahiProc === child && !child.killed && child.exitCode === null) {
          settled = true;
          this.mode = 'avahi';
          this.active = true;
          this.detail = `Anunciando ${hostCheck.hostname} → ${ip} via avahi-daemon (${this.iface || 'LAN'}).`;
          resolve(true);
        }
      }, 350);
      if (typeof startupTimer.unref === 'function') {
        startupTimer.unref();
      }

      child.once('error', () => {
        clearTimeout(startupTimer);
        if (this.avahiProc === child) {
          this.avahiProc = null;
        }
        if (!settled) {
          settled = true;
          resolve(false);
        }
      });

      child.once('exit', () => {
        clearTimeout(startupTimer);
        const wasActiveInstance = this.avahiProc === child;
        if (wasActiveInstance) {
          this.avahiProc = null;
        }
        if (!settled) {
          settled = true;
          resolve(false);
        } else if (wasActiveInstance && !this.stopping && this.started) {
          // Avahi publisher exited unexpectedly after running; fall back gracefully
          this.active = false;
          this.mode = 'standby';
          this.detail = stderrSnippet.trim()
            ? `Publicação Avahi interrompida; tentando reconectar automaticamente.`
            : 'Publicação Avahi encerrada; aguardando reconexão automática.';
          void this.activateBestMode();
        }
      });
    });
  }

  private async startNativeUdpResponder(hostname: string, ip: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      let settled = false;
      let socket: dgram.Socket;

      try {
        socket = this.createUdpSocketFn();
      } catch {
        resolve(false);
        return;
      }

      const failAndClose = () => {
        if (!settled) {
          settled = true;
          try {
            socket.removeAllListeners();
            socket.close();
          } catch {
            // Ignore
          }
          if (this.udpSocket === socket) {
            this.udpSocket = null;
          }
          resolve(false);
        }
      };

      socket.on('error', () => {
        if (!settled) {
          failAndClose();
        }
      });

      // Prebuild authoritative A-record packet once per (hostname, ip) binding
      const cachedResponseBuf = buildMdnsAResponsePacket(
        hostname,
        ip,
        DEFAULT_MDNS_TTL_SECONDS
      );

      socket.on('message', (msg, rinfo) => {
        try {
          if (this.stopping || !this.ip) return;
          const parsed = parseMdnsQueryPacket(msg);
          if (!parsed.isQuery || parsed.questions.length === 0) return;

          const targetLower = this.hostname.toLowerCase();
          let matched = false;
          let preferUnicast = false;

          for (const q of parsed.questions) {
            const qName = q.name.toLowerCase().replace(/\.$/, '');
            const matchesType = q.qtype === DNS_TYPE_A || q.qtype === DNS_TYPE_ANY;
            const matchesClass = q.qclass === DNS_CLASS_IN || q.qclass === 255;
            if (qName === targetLower && matchesType && matchesClass) {
              matched = true;
              if (q.unicastRequested) {
                preferUnicast = true;
              }
            }
          }

          if (!matched) return;

          const now = Date.now();
          if (preferUnicast) {
            const lastForIp = this.unicastReplyByIp.get(rinfo.address) ?? 0;
            if (now - lastForIp < 100) return;
            if (this.unicastReplyByIp.size >= 256) {
              this.unicastReplyByIp.clear();
            }
            this.unicastReplyByIp.set(rinfo.address, now);
          } else {
            if (now - this.lastMulticastReplyAt < 150) return;
            this.lastMulticastReplyAt = now;
          }

          const destPort = preferUnicast ? rinfo.port : MDNS_PORT;
          const destAddr = preferUnicast ? rinfo.address : MDNS_MULTICAST_ADDR;

          socket.send(cachedResponseBuf, destPort, destAddr, () => {
            // Best-effort UDP response
          });
        } catch {
          // Never crash on malformed LAN packets
        }
      });

      try {
        socket.bind(MDNS_PORT, () => {
          try {
            socket.addMembership(MDNS_MULTICAST_ADDR);
            socket.setMulticastTTL(255);
            socket.setMulticastLoopback(true);

            this.udpSocket = socket;
            this.mode = 'native-mdns';
            this.active = true;
            this.detail = `Respondendo mDNS nativo (UDP 5353) para ${hostname} → ${ip} (${this.iface || 'LAN'}).`;

            // Send unsolicited initial A-record announcement
            socket.send(cachedResponseBuf, MDNS_PORT, MDNS_MULTICAST_ADDR, () => {
              // Best-effort initial announcement
            });

            if (!settled) {
              settled = true;
              resolve(true);
            }
          } catch {
            failAndClose();
          }
        });
      } catch {
        failAndClose();
      }
    });
  }
}

export const mdnsService = new MdnsService();
