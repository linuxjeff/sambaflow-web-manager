import fs from 'node:fs';
import path from 'node:path';
import { PassThrough, Transform, type Readable, type Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import zlib from 'node:zlib';

const ZIP_CHUNK_SIZE = 64 * 1024; // 64 KB streaming blocks
const UINT32_MAX = 0xffffffff;
const UINT16_MAX = 0xffff;

const PRECOMPRESSED_EXTENSIONS = new Set([
  '.zip',
  '.gz',
  '.bz2',
  '.xz',
  '.zst',
  '.7z',
  '.rar',
  '.jpg',
  '.jpeg',
  '.png',
  '.webp',
  '.gif',
  '.mp4',
  '.mkv',
  '.avi',
  '.mov',
  '.mp3',
  '.aac',
  '.ogg',
  '.flac',
  '.pdf',
  '.enc',
]);

// IEEE 802.3 CRC32 table (works on all Node versions; uses native zlib.crc32 when available)
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

const nativeCrc32 =
  typeof (zlib as unknown as { crc32?: (buf: Buffer, value?: number) => number }).crc32 ===
  'function'
    ? (zlib as unknown as { crc32: (buf: Buffer, value?: number) => number }).crc32
    : null;

export function updateCrc32(current: number, chunk: Buffer): number {
  if (nativeCrc32) {
    return nativeCrc32(chunk, current) >>> 0;
  }
  let crc = (current ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i++) {
    crc = CRC32_TABLE[(crc ^ chunk[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toDosTimeDate(date: Date): { dosTime: number; dosDate: number } {
  const year = Math.max(1980, Math.min(2107, date.getFullYear()));
  const dosTime =
    ((date.getHours() & 0x1f) << 11) |
    ((date.getMinutes() & 0x3f) << 5) |
    ((date.getSeconds() >> 1) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) |
    (((date.getMonth() + 1) & 0x0f) << 5) |
    (date.getDate() & 0x1f);
  return { dosTime, dosDate };
}

function sanitizeZipEntryName(rawName: string): string {
  const normalized = rawName.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized || normalized.includes('\0')) {
    throw new Error(`Nome de entrada ZIP inválido: "${rawName}"`);
  }
  const parts = normalized.split('/').filter((p) => p.length > 0);
  if (parts.length === 0) {
    throw new Error(`Nome de entrada ZIP vazio: "${rawName}"`);
  }
  for (const part of parts) {
    if (part === '.' || part === '..' || /^[a-zA-Z]:/.test(part)) {
      throw new Error(`Caminho inseguro detectado no arquivo ZIP: "${rawName}"`);
    }
  }
  return parts.join('/');
}

async function writeChunkWithBackpressure(target: Writable, chunk: Buffer): Promise<void> {
  if (chunk.length === 0) return;
  if (!target.write(chunk)) {
    await new Promise<void>((resolve, reject) => {
      const onDrain = () => {
        cleanup();
        resolve();
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const onClose = () => {
        cleanup();
        reject(new Error('Fluxo de saída encerrado prematuramente durante escrita do backup.'));
      };
      const cleanup = () => {
        target.off('drain', onDrain);
        target.off('error', onError);
        target.off('close', onClose);
      };
      target.on('drain', onDrain);
      target.on('error', onError);
      target.on('close', onClose);
    });
  }
}

interface CentralDirEntry {
  nameBuf: Buffer;
  method: number;
  dosTime: number;
  dosDate: number;
  crc32: number;
  compressedSize: bigint;
  uncompressedSize: bigint;
  localHeaderOffset: bigint;
  isZip64: boolean;
}

export class StreamingZipWriter {
  private readonly target: Writable;
  private readonly entries: CentralDirEntry[] = [];
  private offset = 0n;
  private finalized = false;

  constructor(target: Writable) {
    this.target = target;
  }

  public get bytesWritten(): number {
    return Number(this.offset);
  }

  private async emit(buf: Buffer): Promise<void> {
    await writeChunkWithBackpressure(this.target, buf);
    this.offset += BigInt(buf.length);
  }

  public async addBuffer(
    entryName: string,
    data: Buffer,
    options?: { mtime?: Date; compress?: boolean }
  ): Promise<{ crc32: number; uncompressedSize: number; compressedSize: number }> {
    const stream = new PassThrough();
    stream.end(data);
    return this.addStream(entryName, stream, {
      mtime: options?.mtime,
      compress: options?.compress ?? data.length > 64,
      expectedSize: data.length,
    });
  }

  public async addFile(
    entryName: string,
    filePath: string,
    options?: { mtime?: Date; compress?: boolean }
  ): Promise<{ crc32: number; uncompressedSize: number; compressedSize: number }> {
    const stat = await fs.promises.stat(filePath);
    const ext = path.extname(entryName).toLowerCase();
    const shouldCompress =
      options?.compress !== undefined
        ? options.compress
        : stat.size > 64 && !PRECOMPRESSED_EXTENSIONS.has(ext);
    const rs = fs.createReadStream(filePath, { highWaterMark: ZIP_CHUNK_SIZE });
    return this.addStream(entryName, rs, {
      mtime: options?.mtime ?? stat.mtime,
      compress: shouldCompress,
      expectedSize: stat.size,
    });
  }

  public async addStream(
    entryName: string,
    source: Readable,
    options?: { mtime?: Date; compress?: boolean; expectedSize?: number }
  ): Promise<{ crc32: number; uncompressedSize: number; compressedSize: number }> {
    if (this.finalized) {
      throw new Error('StreamingZipWriter já foi finalizado.');
    }

    const safeName = sanitizeZipEntryName(entryName);
    const nameBuf = Buffer.from(safeName, 'utf-8');
    const method = options?.compress === false ? 0 : 8; // 0=STORE, 8=DEFLATE
    const { dosTime, dosDate } = toDosTimeDate(options?.mtime ?? new Date());
    const localHeaderOffset = this.offset;

    // Force ZIP64 data descriptor if file is expected to exceed 4 GiB or current offset already exceeds 4 GiB
    const useZip64Entry =
      localHeaderOffset >= BigInt(UINT32_MAX) ||
      (options?.expectedSize !== undefined && options.expectedSize >= UINT32_MAX - 1024 * 1024);

    // Local File Header (30 bytes + nameBuf + optional ZIP64 extra field)
    // Flags: bit 3 (0x0008 = data descriptor follows), bit 11 (0x0800 = UTF-8 filename)
    const flags = 0x0008 | 0x0800;
    const extraBuf = useZip64Entry ? Buffer.alloc(20) : Buffer.alloc(0);
    if (useZip64Entry) {
      extraBuf.writeUInt16LE(0x0001, 0); // ZIP64 Extended Information Extra Field
      extraBuf.writeUInt16LE(16, 2); // Size of data (uncompressed 8B + compressed 8B)
      extraBuf.writeBigUInt64LE(0n, 4);
      extraBuf.writeBigUInt64LE(0n, 12);
    }

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // Signature
    lfh.writeUInt16LE(useZip64Entry ? 45 : 20, 4); // Version needed (4.5 for ZIP64, 2.0 for DEFLATE)
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(0, 14); // CRC32 in data descriptor
    lfh.writeUInt32LE(useZip64Entry ? UINT32_MAX : 0, 18); // Compressed size
    lfh.writeUInt32LE(useZip64Entry ? UINT32_MAX : 0, 22); // Uncompressed size
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(extraBuf.length, 28);

    await this.emit(lfh);
    await this.emit(nameBuf);
    if (extraBuf.length > 0) {
      await this.emit(extraBuf);
    }

    let crc = 0;
    let uncompressedSize = 0n;
    let compressedSize = 0n;

    const crcCounter = new Transform({
      highWaterMark: ZIP_CHUNK_SIZE,
      transform(chunk: Buffer, _enc, cb) {
        crc = updateCrc32(crc, chunk);
        uncompressedSize += BigInt(chunk.length);
        cb(null, chunk);
      },
    });

    const compressor: Transform =
      method === 8
        ? zlib.createDeflateRaw({ level: 6, chunkSize: ZIP_CHUNK_SIZE })
        : new PassThrough({ highWaterMark: ZIP_CHUNK_SIZE });

    const sink = new Transform({
      highWaterMark: ZIP_CHUNK_SIZE,
      transform: (chunk: Buffer, _enc, cb) => {
        compressedSize += BigInt(chunk.length);
        this.emit(chunk)
          .then(() => cb())
          .catch((err) => cb(err instanceof Error ? err : new Error(String(err))));
      },
    });

    await pipeline(source, crcCounter, compressor, sink);

    const isZip64 =
      useZip64Entry ||
      compressedSize >= BigInt(UINT32_MAX) ||
      uncompressedSize >= BigInt(UINT32_MAX) ||
      localHeaderOffset >= BigInt(UINT32_MAX);

    // Data Descriptor (ZIP64 uses 24 bytes; ZIP32 uses 16 bytes)
    if (useZip64Entry) {
      const dd = Buffer.alloc(24);
      dd.writeUInt32LE(0x08074b50, 0);
      dd.writeUInt32LE(crc >>> 0, 4);
      dd.writeBigUInt64LE(compressedSize, 8);
      dd.writeBigUInt64LE(uncompressedSize, 16);
      await this.emit(dd);
    } else {
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0);
      dd.writeUInt32LE(crc >>> 0, 4);
      dd.writeUInt32LE(Number(compressedSize & 0xffffffffn), 8);
      dd.writeUInt32LE(Number(uncompressedSize & 0xffffffffn), 12);
      await this.emit(dd);
    }

    this.entries.push({
      nameBuf,
      method,
      dosTime,
      dosDate,
      crc32: crc >>> 0,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      isZip64,
    });

    return {
      crc32: crc >>> 0,
      uncompressedSize: Number(uncompressedSize),
      compressedSize: Number(compressedSize),
    };
  }

  public async finalize(): Promise<number> {
    if (this.finalized) {
      return Number(this.offset);
    }
    this.finalized = true;

    const cdStartOffset = this.offset;
    let anyZip64 = false;

    for (const entry of this.entries) {
      const needUncomp64 = entry.uncompressedSize >= BigInt(UINT32_MAX);
      const needComp64 = entry.compressedSize >= BigInt(UINT32_MAX);
      const needOffset64 = entry.localHeaderOffset >= BigInt(UINT32_MAX);
      const needExtra = entry.isZip64 || needUncomp64 || needComp64 || needOffset64;

      let extraBuf = Buffer.alloc(0);
      if (needExtra) {
        anyZip64 = true;
        const fields: Buffer[] = [];
        if (needUncomp64 || entry.isZip64) {
          const b = Buffer.alloc(8);
          b.writeBigUInt64LE(entry.uncompressedSize, 0);
          fields.push(b);
        }
        if (needComp64 || entry.isZip64) {
          const b = Buffer.alloc(8);
          b.writeBigUInt64LE(entry.compressedSize, 0);
          fields.push(b);
        }
        if (needOffset64) {
          const b = Buffer.alloc(8);
          b.writeBigUInt64LE(entry.localHeaderOffset, 0);
          fields.push(b);
        }
        const payload = Buffer.concat(fields);
        const header = Buffer.alloc(4);
        header.writeUInt16LE(0x0001, 0);
        header.writeUInt16LE(payload.length, 2);
        extraBuf = Buffer.concat([header, payload]);
      }

      const cdfh = Buffer.alloc(46);
      cdfh.writeUInt32LE(0x02014b50, 0); // Signature
      cdfh.writeUInt16LE(needExtra ? 45 : 20, 4); // Version made by
      cdfh.writeUInt16LE(needExtra ? 45 : 20, 6); // Version needed
      cdfh.writeUInt16LE(0x0008 | 0x0800, 8); // Flags (data descriptor + UTF-8)
      cdfh.writeUInt16LE(entry.method, 10);
      cdfh.writeUInt16LE(entry.dosTime, 12);
      cdfh.writeUInt16LE(entry.dosDate, 14);
      cdfh.writeUInt32LE(entry.crc32, 16);
      cdfh.writeUInt32LE(
        needComp64 || entry.isZip64 ? UINT32_MAX : Number(entry.compressedSize),
        20
      );
      cdfh.writeUInt32LE(
        needUncomp64 || entry.isZip64 ? UINT32_MAX : Number(entry.uncompressedSize),
        24
      );
      cdfh.writeUInt16LE(entry.nameBuf.length, 28);
      cdfh.writeUInt16LE(extraBuf.length, 30);
      cdfh.writeUInt16LE(0, 32); // Comment length
      cdfh.writeUInt16LE(0, 34); // Disk number start
      cdfh.writeUInt16LE(0, 36); // Internal attributes
      cdfh.writeUInt32LE(0, 38); // External attributes
      cdfh.writeUInt32LE(
        needOffset64 ? UINT32_MAX : Number(entry.localHeaderOffset),
        42
      );

      await this.emit(cdfh);
      await this.emit(entry.nameBuf);
      if (extraBuf.length > 0) {
        await this.emit(extraBuf);
      }
    }

    const cdSize = this.offset - cdStartOffset;
    const entryCount = BigInt(this.entries.length);
    const needZip64Eocd =
      anyZip64 ||
      entryCount >= BigInt(UINT16_MAX) ||
      cdSize >= BigInt(UINT32_MAX) ||
      cdStartOffset >= BigInt(UINT32_MAX);

    if (needZip64Eocd) {
      const zip64EocdOffset = this.offset;
      const z64 = Buffer.alloc(56);
      z64.writeUInt32LE(0x06064b50, 0); // ZIP64 EOCD signature
      z64.writeBigUInt64LE(44n, 4); // Size of remaining record
      z64.writeUInt16LE(45, 12); // Version made by
      z64.writeUInt16LE(45, 14); // Version needed
      z64.writeUInt32LE(0, 16); // Disk number
      z64.writeUInt32LE(0, 20); // Disk where CD starts
      z64.writeBigUInt64LE(entryCount, 24);
      z64.writeBigUInt64LE(entryCount, 32);
      z64.writeBigUInt64LE(cdSize, 40);
      z64.writeBigUInt64LE(cdStartOffset, 48);
      await this.emit(z64);

      const locator = Buffer.alloc(20);
      locator.writeUInt32LE(0x07064b50, 0); // ZIP64 EOCD Locator signature
      locator.writeUInt32LE(0, 4); // Disk containing ZIP64 EOCD
      locator.writeBigUInt64LE(zip64EocdOffset, 8);
      locator.writeUInt32LE(1, 16); // Total disks
      await this.emit(locator);
    }

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(entryCount >= BigInt(UINT16_MAX) ? UINT16_MAX : Number(entryCount), 8);
    eocd.writeUInt16LE(entryCount >= BigInt(UINT16_MAX) ? UINT16_MAX : Number(entryCount), 10);
    eocd.writeUInt32LE(cdSize >= BigInt(UINT32_MAX) ? UINT32_MAX : Number(cdSize), 12);
    eocd.writeUInt32LE(
      cdStartOffset >= BigInt(UINT32_MAX) ? UINT32_MAX : Number(cdStartOffset),
      16
    );
    eocd.writeUInt16LE(0, 20);
    await this.emit(eocd);

    return Number(this.offset);
  }
}

// --- Disk-backed Streaming ZIP / ZIP64 Reader ---

export interface ZipEntryInfo {
  name: string;
  isDirectory: boolean;
  method: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

async function readExact(
  fh: fs.promises.FileHandle,
  buffer: Buffer,
  position: number
): Promise<Buffer> {
  let totalRead = 0;
  while (totalRead < buffer.length) {
    const { bytesRead } = await fh.read(
      buffer,
      totalRead,
      buffer.length - totalRead,
      position + totalRead
    );
    if (bytesRead === 0) {
      throw new Error('Fim inesperado ao ler estrutura interna do arquivo ZIP.');
    }
    totalRead += bytesRead;
  }
  return buffer;
}

export async function readZipDirectory(zipPath: string): Promise<ZipEntryInfo[]> {
  const fh = await fs.promises.open(zipPath, 'r');
  try {
    const stat = await fh.stat();
    if (stat.size < 22) {
      throw new Error('Arquivo muito pequeno para ser um pacote ZIP válido.');
    }

    const tailLen = Math.min(stat.size, 65535 + 22 + 20);
    const tailPos = stat.size - tailLen;
    const tailBuf = await readExact(fh, Buffer.alloc(tailLen), tailPos);

    // Search backwards for EOCD signature 0x06054b50
    let eocdRel = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tailBuf.readUInt32LE(i) === 0x06054b50) {
        const commentLen = tailBuf.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tailLen) {
          eocdRel = i;
          break;
        }
      }
    }

    if (eocdRel < 0) {
      throw new Error('Assinatura ZIP (EOCD) não encontrada. O arquivo pode estar corrompido ou não é um backup ZIP válido.');
    }

    let entryCount = BigInt(tailBuf.readUInt16LE(eocdRel + 10));
    let cdSize = BigInt(tailBuf.readUInt32LE(eocdRel + 12));
    let cdOffset = BigInt(tailBuf.readUInt32LE(eocdRel + 16));

    // Check for ZIP64 EOCD Locator immediately preceding EOCD
    if (
      (entryCount === BigInt(UINT16_MAX) ||
        cdSize === BigInt(UINT32_MAX) ||
        cdOffset === BigInt(UINT32_MAX)) &&
      eocdRel >= 20 &&
      tailBuf.readUInt32LE(eocdRel - 20) === 0x07064b50
    ) {
      const zip64EocdOffset = tailBuf.readBigUInt64LE(eocdRel - 12);
      const z64Buf = await readExact(fh, Buffer.alloc(56), Number(zip64EocdOffset));
      if (z64Buf.readUInt32LE(0) !== 0x06064b50) {
        throw new Error('Registro ZIP64 EOCD inválido.');
      }
      entryCount = z64Buf.readBigUInt64LE(32);
      cdSize = z64Buf.readBigUInt64LE(40);
      cdOffset = z64Buf.readBigUInt64LE(48);
    }

    if (cdOffset < 0n || cdSize < 0n || cdOffset + cdSize > BigInt(stat.size)) {
      throw new Error('Diretório central ZIP fora dos limites do arquivo.');
    }
    if (cdSize > 128n * 1024n * 1024n) {
      throw new Error('Diretório central ZIP excede o limite de segurança.');
    }

    const cdBuf = await readExact(fh, Buffer.alloc(Number(cdSize)), Number(cdOffset));
    const entries: ZipEntryInfo[] = [];
    let pos = 0;

    while (pos < cdBuf.length && BigInt(entries.length) < entryCount) {
      if (pos + 46 > cdBuf.length || cdBuf.readUInt32LE(pos) !== 0x02014b50) {
        throw new Error('Entrada corrompida no diretório central do ZIP.');
      }
      const method = cdBuf.readUInt16LE(pos + 10);
      const crc32 = cdBuf.readUInt32LE(pos + 16);
      let compSize = BigInt(cdBuf.readUInt32LE(pos + 20));
      let uncompSize = BigInt(cdBuf.readUInt32LE(pos + 24));
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      let localOffset = BigInt(cdBuf.readUInt32LE(pos + 42));

      const rawName = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf-8');
      const extraStart = pos + 46 + nameLen;
      const extraEnd = extraStart + extraLen;

      // Parse ZIP64 extra field (0x0001) if needed
      if (
        compSize === BigInt(UINT32_MAX) ||
        uncompSize === BigInt(UINT32_MAX) ||
        localOffset === BigInt(UINT32_MAX)
      ) {
        let ep = extraStart;
        while (ep + 4 <= extraEnd) {
          const headerId = cdBuf.readUInt16LE(ep);
          const dataSize = cdBuf.readUInt16LE(ep + 2);
          ep += 4;
          if (headerId === 0x0001) {
            let fp = ep;
            if (uncompSize === BigInt(UINT32_MAX) && fp + 8 <= ep + dataSize) {
              uncompSize = cdBuf.readBigUInt64LE(fp);
              fp += 8;
            }
            if (compSize === BigInt(UINT32_MAX) && fp + 8 <= ep + dataSize) {
              compSize = cdBuf.readBigUInt64LE(fp);
              fp += 8;
            }
            if (localOffset === BigInt(UINT32_MAX) && fp + 8 <= ep + dataSize) {
              localOffset = cdBuf.readBigUInt64LE(fp);
            }
            break;
          }
          ep += dataSize;
        }
      }

      pos = extraEnd + commentLen;

      const isDirectory = rawName.endsWith('/');
      const cleaned = rawName.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
      if (!cleaned) continue;
      // Validate against path traversal on every entry
      const safeName = sanitizeZipEntryName(cleaned);

      entries.push({
        name: safeName,
        isDirectory,
        method,
        crc32,
        compressedSize: Number(compSize),
        uncompressedSize: Number(uncompSize),
        localHeaderOffset: Number(localOffset),
      });
    }

    return entries;
  } finally {
    await fh.close();
  }
}

async function resolveEntryDataStart(zipPath: string, entry: ZipEntryInfo): Promise<number> {
  const fh = await fs.promises.open(zipPath, 'r');
  try {
    const lfh = await readExact(fh, Buffer.alloc(30), entry.localHeaderOffset);
    if (lfh.readUInt32LE(0) !== 0x04034b50) {
      throw new Error(`Cabeçalho local inválido para "${entry.name}".`);
    }
    const nameLen = lfh.readUInt16LE(26);
    const extraLen = lfh.readUInt16LE(28);
    return entry.localHeaderOffset + 30 + nameLen + extraLen;
  } finally {
    await fh.close();
  }
}

export async function extractZipEntryToFile(
  zipPath: string,
  entry: ZipEntryInfo,
  destFilePath: string
): Promise<{ sizeBytes: number; crc32: number }> {
  if (entry.method !== 0 && entry.method !== 8) {
    throw new Error(`Método de compressão ZIP não suportado (${entry.method}) em "${entry.name}".`);
  }

  await fs.promises.mkdir(path.dirname(destFilePath), { recursive: true });

  if (entry.compressedSize === 0 && entry.uncompressedSize === 0) {
    await fs.promises.writeFile(destFilePath, Buffer.alloc(0));
    if (entry.crc32 !== 0) {
      throw new Error(`Falha de integridade CRC32 no arquivo vazio "${entry.name}".`);
    }
    return { sizeBytes: 0, crc32: 0 };
  }

  const dataStart = await resolveEntryDataStart(zipPath, entry);
  const readStream = fs.createReadStream(zipPath, {
    start: dataStart,
    end: dataStart + entry.compressedSize - 1,
    highWaterMark: ZIP_CHUNK_SIZE,
  });

  const decompressor: Transform =
    entry.method === 8
      ? zlib.createInflateRaw({ chunkSize: ZIP_CHUNK_SIZE })
      : new PassThrough({ highWaterMark: ZIP_CHUNK_SIZE });

  let actualCrc = 0;
  let actualSize = 0;

  const verifier = new Transform({
    highWaterMark: ZIP_CHUNK_SIZE,
    transform(chunk: Buffer, _enc, cb) {
      actualCrc = updateCrc32(actualCrc, chunk);
      actualSize += chunk.length;
      cb(null, chunk);
    },
  });

  const writeStream = fs.createWriteStream(destFilePath, { mode: 0o600 });
  await pipeline(readStream, decompressor, verifier, writeStream);

  if ((actualCrc >>> 0) !== (entry.crc32 >>> 0)) {
    throw new Error(`Checksum CRC32 inválido ao extrair "${entry.name}". O arquivo pode estar corrompido.`);
  }
  if (actualSize !== entry.uncompressedSize) {
    throw new Error(`Tamanho inconsistente ao extrair "${entry.name}".`);
  }

  return { sizeBytes: actualSize, crc32: actualCrc >>> 0 };
}

export async function extractZipEntryToBuffer(
  zipPath: string,
  entry: ZipEntryInfo,
  maxBytes = 16 * 1024 * 1024
): Promise<Buffer> {
  if (entry.uncompressedSize > maxBytes) {
    throw new Error(`Entrada "${entry.name}" excede o limite de leitura direta em memória.`);
  }
  if (entry.method !== 0 && entry.method !== 8) {
    throw new Error(`Método de compressão ZIP não suportado (${entry.method}).`);
  }
  if (entry.compressedSize === 0 && entry.uncompressedSize === 0) {
    return Buffer.alloc(0);
  }

  const dataStart = await resolveEntryDataStart(zipPath, entry);
  const readStream = fs.createReadStream(zipPath, {
    start: dataStart,
    end: dataStart + entry.compressedSize - 1,
    highWaterMark: ZIP_CHUNK_SIZE,
  });

  const decompressor: Transform =
    entry.method === 8
      ? zlib.createInflateRaw({ chunkSize: ZIP_CHUNK_SIZE })
      : new PassThrough({ highWaterMark: ZIP_CHUNK_SIZE });

  const chunks: Buffer[] = [];
  let total = 0;
  let actualCrc = 0;

  const collector = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      total += chunk.length;
      if (total > maxBytes) {
        cb(new Error(`Entrada "${entry.name}" excedeu limite máximo permitido.`));
        return;
      }
      actualCrc = updateCrc32(actualCrc, chunk);
      chunks.push(chunk);
      cb();
    },
  });

  await pipeline(readStream, decompressor, collector);

  if ((actualCrc >>> 0) !== (entry.crc32 >>> 0)) {
    throw new Error(`Checksum CRC32 inválido em "${entry.name}".`);
  }

  return Buffer.concat(chunks, total);
}

export async function extractAllZipToDir(
  zipPath: string,
  destDir: string
): Promise<ZipEntryInfo[]> {
  const resolvedDest = path.resolve(destDir);
  await fs.promises.mkdir(resolvedDest, { recursive: true, mode: 0o700 });
  const entries = await readZipDirectory(zipPath);

  for (const entry of entries) {
    const targetPath = path.resolve(resolvedDest, entry.name);
    if (!targetPath.startsWith(resolvedDest + path.sep)) {
      throw new Error(`Caminho fora do diretório de destino bloqueado: "${entry.name}".`);
    }
    if (entry.isDirectory) {
      await fs.promises.mkdir(targetPath, { recursive: true, mode: 0o700 });
    } else {
      await extractZipEntryToFile(zipPath, entry, targetPath);
    }
  }

  return entries;
}
