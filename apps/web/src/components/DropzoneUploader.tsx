import { useId, useRef, useState, type ChangeEvent, type DragEvent, type KeyboardEvent } from 'react';
import { AlertCircle, FileUp, Lock, ShieldCheck } from 'lucide-react';

export interface DropzoneUploaderProps {
  onFilesSelected: (files: File[]) => void;
  accept?: string[];
  maxSizeBytes?: number;
  multiple?: boolean;
  disabled?: boolean;
  mode?: 'local-only' | 'workspace';
  title?: string;
  subtitle?: string;
  className?: string;
}

const DEFAULT_ACCEPT = ['.pdf', '.docx', '.xlsx', '.csv', '.txt', '.png', '.jpg', '.jpeg'];
const DEFAULT_MAX_BYTES = 50 * 1024 * 1024;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${Math.round(bytes / (1024 * 1024))} MB`;
  }
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function hasAllowedExtension(filename: string, allowed: string[]): boolean {
  const lower = filename.toLowerCase();
  return allowed.some((ext) => lower.endsWith(ext.toLowerCase()));
}

export function DropzoneUploader({
  onFilesSelected,
  accept = DEFAULT_ACCEPT,
  maxSizeBytes = DEFAULT_MAX_BYTES,
  multiple = false,
  disabled = false,
  mode = 'local-only',
  title = 'Drop document to inspect or sanitize',
  subtitle,
  className = '',
}: DropzoneUploaderProps) {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const acceptAttribute = accept.join(',');
  const effectiveSubtitle =
    subtitle ??
    `Supported: ${accept.join(', ')} · Max ${formatBytes(maxSizeBytes)}`;

  const processFiles = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0 || disabled) {
      return;
    }

    const candidates = Array.from(fileList);
    const chosen = multiple ? candidates : [candidates[0]];

    for (const file of chosen) {
      if (!hasAllowedExtension(file.name, accept)) {
        setErrorMessage(
          `Unsupported file type for "${file.name}". Allowed: ${accept.join(', ')}.`,
        );
        return;
      }
      if (file.size > maxSizeBytes) {
        setErrorMessage(
          `"${file.name}" exceeds the ${formatBytes(maxSizeBytes)} limit.`,
        );
        return;
      }
      if (file.size === 0) {
        setErrorMessage(`"${file.name}" is empty (0 bytes).`);
        return;
      }
    }

    setErrorMessage(null);
    onFilesSelected(chosen);
  };

  const handleDragOver = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    if (!disabled) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    processFiles(event.dataTransfer.files);
  };

  const handleChange = (event: ChangeEvent<HTMLInputElement>) => {
    processFiles(event.target.files);
    event.target.value = '';
  };

  const openPicker = () => {
    if (!disabled) {
      inputRef.current?.click();
    }
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openPicker();
    }
  };

  return (
    <div className={`space-y-2 ${className}`.trim()}>
      <div
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-disabled={disabled}
        aria-describedby={`${inputId}-hint`}
        onClick={openPicker}
        onKeyDown={handleKeyDown}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`group flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors ${
          disabled
            ? 'cursor-not-allowed border-border bg-surface-muted/60 opacity-60'
            : isDragging
              ? 'cursor-pointer border-accent bg-accent-soft'
              : 'cursor-pointer border-border-strong bg-surface hover:border-accent hover:bg-accent-soft/40'
        }`}
      >
        <input
          id={inputId}
          ref={inputRef}
          type="file"
          accept={acceptAttribute}
          multiple={multiple}
          disabled={disabled}
          onChange={handleChange}
          className="sr-only"
        />

        <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-border bg-canvas text-accent">
          <FileUp className="h-5 w-5" aria-hidden="true" />
        </div>

        <p className="text-sm font-semibold text-ink">{title}</p>
        <p id={`${inputId}-hint`} className="mt-1 text-xs text-ink-muted">
          {effectiveSubtitle}
        </p>

        <div className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-risk-safe-border bg-risk-safe-bg px-2.5 py-1 text-[11px] font-medium text-risk-safe-fg">
          {mode === 'local-only' ? (
            <>
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>100% Browser-Only · Zero Network Upload</span>
            </>
          ) : (
            <>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Encrypted Zero-Egress Sandbox · IN-BLR1</span>
            </>
          )}
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-lg border border-risk-critical-border bg-risk-critical-bg px-3 py-2 text-xs text-risk-critical-fg"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      ) : null}
    </div>
  );
}
