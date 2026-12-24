import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  Image as ImageIcon,
  Loader2,
  RotateCw,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type { WebFileEntry } from '../../../shared/types';
import { apiFetchBlob } from '../../services/api';

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function FilePreviewModal({
  shareId,
  entry,
  previewableEntries,
  token,
  onClose,
  onSelectEntry,
  onDownload,
}: {
  shareId: string;
  entry: WebFileEntry;
  previewableEntries: WebFileEntry[];
  token: string;
  onClose: () => void;
  onSelectEntry: (entry: WebFileEntry) => void;
  onDownload: (entry: WebFileEntry) => void;
}) {
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [zoom, setZoom] = useState(100);
  const [rotation, setRotation] = useState(0);

  const currentIndex = useMemo(
    () => previewableEntries.findIndex((item) => item.relativePath === entry.relativePath),
    [previewableEntries, entry.relativePath]
  );

  const hasPrev = currentIndex > 0;
  const hasNext = currentIndex >= 0 && currentIndex < previewableEntries.length - 1;

  useEffect(() => {
    setZoom(100);
    setRotation(0);
    setLoading(true);
    setError(null);

    let active = true;
    let createdUrl: string | null = null;
    const controller = new AbortController();

    const loadPreview = async () => {
      try {
        const params = new URLSearchParams({
          shareId,
          filePath: entry.relativePath,
        });
        const { blob } = await apiFetchBlob(
          `/api/files/preview?${params.toString()}`,
          token,
          controller.signal
        );
        if (!active) return;
        createdUrl = URL.createObjectURL(blob);
        setObjectUrl(createdUrl);
      } catch (err) {
        if (!active || (err instanceof DOMException && err.name === 'AbortError')) return;
        setObjectUrl(null);
        setError(
          err instanceof Error ? err.message : 'Não foi possível carregar a visualização do arquivo.'
        );
      } finally {
        if (active) setLoading(false);
      }
    };

    void loadPreview();

    return () => {
      active = false;
      controller.abort();
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [shareId, entry.relativePath, token]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowLeft' && hasPrev) {
        e.preventDefault();
        onSelectEntry(previewableEntries[currentIndex - 1]);
      } else if (e.key === 'ArrowRight' && hasNext) {
        e.preventDefault();
        onSelectEntry(previewableEntries[currentIndex + 1]);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose, onSelectEntry, previewableEntries, currentIndex, hasPrev, hasNext]);

  const isImage = entry.previewKind === 'image';
  const isPdf = entry.previewKind === 'pdf';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Visualizar ${entry.name}`}
      className="fixed inset-0 z-50 flex flex-col bg-slate-950/85 backdrop-blur-xs"
    >
      {/* Top Toolbar */}
      <header className="flex flex-wrap items-center justify-between gap-3 px-4 sm:px-6 py-3 bg-slate-900 border-b border-slate-800 text-slate-100 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          {isPdf ? (
            <FileText className="h-4 w-4 text-rose-400 shrink-0" />
          ) : (
            <ImageIcon className="h-4 w-4 text-sky-400 shrink-0" />
          )}
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-white truncate max-w-[220px] sm:max-w-md">
              {entry.name}
            </h3>
            <p className="text-[11px] text-slate-400 font-mono tabular-nums">
              {formatBytes(entry.sizeBytes)}
              {previewableEntries.length > 1 && currentIndex >= 0
                ? ` · Arquivo ${currentIndex + 1} de ${previewableEntries.length}`
                : ''}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {isImage && !loading && !error && (
            <div className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 p-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(25, z - 25))}
                title="Diminuir zoom"
                className="rounded p-1 text-slate-300 hover:bg-slate-700 hover:text-white"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setZoom(100);
                  setRotation(0);
                }}
                title="Redefinir visualização"
                className="px-2 py-0.5 text-xs font-mono tabular-nums text-slate-200 hover:text-white"
              >
                {zoom}%
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(300, z + 25))}
                title="Aumentar zoom"
                className="rounded p-1 text-slate-300 hover:bg-slate-700 hover:text-white"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setRotation((r) => (r + 90) % 360)}
                title="Girar 90°"
                className="rounded p-1 text-slate-300 hover:bg-slate-700 hover:text-white border-l border-slate-700 ml-0.5 pl-1.5"
              >
                <RotateCw className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {previewableEntries.length > 1 && (
            <div className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 p-1">
              <button
                type="button"
                disabled={!hasPrev}
                onClick={() => hasPrev && onSelectEntry(previewableEntries[currentIndex - 1])}
                title="Arquivo anterior (←)"
                className="rounded p-1 text-slate-200 hover:bg-slate-700 disabled:opacity-40"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={!hasNext}
                onClick={() => hasNext && onSelectEntry(previewableEntries[currentIndex + 1])}
                title="Próximo arquivo (→)"
                className="rounded p-1 text-slate-200 hover:bg-slate-700 disabled:opacity-40"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => onDownload(entry)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Baixar
          </button>

          <button
            type="button"
            onClick={onClose}
            aria-label="Fechar visualização"
            className="inline-flex items-center justify-center rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 p-1.5 text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </header>

      {/* Main Preview Canvas */}
      <div className="flex-1 min-h-0 relative flex items-center justify-center overflow-auto p-4 sm:p-6">
        {loading ? (
          <div className="flex flex-col items-center gap-3 text-slate-300">
            <Loader2 className="h-7 w-7 animate-spin text-sky-400" />
            <span className="text-sm">Carregando pré-visualização...</span>
          </div>
        ) : error ? (
          <div className="max-w-md rounded-xl border border-red-900/70 bg-slate-900 p-6 text-center space-y-3">
            <AlertTriangle className="h-7 w-7 text-red-400 mx-auto" />
            <div className="text-sm font-medium text-white">Pré-visualização indisponível</div>
            <p className="text-xs text-slate-400">{error}</p>
            <button
              type="button"
              onClick={() => onDownload(entry)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-600 px-3.5 py-2 text-xs font-medium text-white"
            >
              <Download className="h-3.5 w-3.5" />
              Baixar arquivo
            </button>
          </div>
        ) : objectUrl && isImage ? (
          <div className="flex items-center justify-center min-w-full min-h-full">
            <img
              src={objectUrl}
              alt={entry.name}
              style={{
                transform: `scale(${zoom / 100}) rotate(${rotation}deg)`,
              }}
              className="max-h-[82vh] max-w-full object-contain rounded shadow-2xl transition-transform duration-150 select-none"
            />
          </div>
        ) : objectUrl && isPdf ? (
          <div className="w-full h-full max-w-6xl rounded-lg overflow-hidden border border-slate-700 bg-white shadow-2xl flex flex-col">
            <iframe
              src={objectUrl}
              title={entry.name}
              className="w-full flex-1 border-0 bg-white"
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
