import type { Field } from './types';

/** Virtual UI kind representing `{ kind: 'concealed', multiline: true }`. */
export const CONCEALED_MULTILINE = 'concealed_multiline';

/** Maximum text file size (256 KB) imported directly into an inline field; larger files belong in attachments. */
export const MAX_INLINE_TEXT_FILE_BYTES = 256 * 1024;

export const FIELD_KINDS: [string, string][] = [
  ['text', '文本'],
  ['multiline', '多行文本'],
  ['concealed', '密文'],
  [CONCEALED_MULTILINE, '多行密文'],
  ['pin', '数字密码（PIN）'],
  ['totp', '一次性密码（TOTP）'],
  ['email', '邮箱'],
  ['phone', '电话'],
  ['url', '网址'],
  ['date', '日期'],
  ['month_year', '年月'],
  ['number', '数字'],
  ['boolean', '是 / 否'],
];

const DEFAULT_LABELS = new Set(['', '文本', '多行文本', '密文', '多行密文']);

export function isMultilineField(f: Pick<Field, 'kind' | 'multiline'>, text?: string): boolean {
  return !!f.multiline || f.kind === 'multiline' || (typeof text === 'string' && /[\r\n]/.test(text));
}

export function uiKindOf(f: Pick<Field, 'kind' | 'multiline'>): string {
  return f.kind === 'concealed' && f.multiline ? CONCEALED_MULTILINE : f.kind;
}

export function applyUiKind(f: Field, uiKind: string): void {
  if (uiKind === CONCEALED_MULTILINE) {
    f.kind = 'concealed';
    f.multiline = true;
  } else {
    f.kind = uiKind;
    delete f.multiline;
  }
}

export function fieldSpecFromUiKind(uiKind: string, label: string): { kind: string; label: string; multiline: boolean } {
  if (uiKind === CONCEALED_MULTILINE) {
    return { kind: 'concealed', label, multiline: true };
  }
  return { kind: uiKind, label, multiline: false };
}

/** True when `text` has at least two lines (ignoring leading/trailing line breaks). */
export function hasMultipleLines(text: string): boolean {
  const trimmed = text.replace(/^(?:\r?\n)+|(?:\r?\n)+$/g, '');
  return /[\r\n]/.test(trimmed);
}

/** Line count for display; ignores a single trailing newline as editors do. */
export function countLines(text: string): number {
  if (!text) return 0;
  return text.replace(/\r?\n$/, '').split(/\r?\n/).length;
}

export function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function spliceText(current: string, pasted: string, start: number | null, end: number | null): string {
  const s = start ?? current.length;
  const e = end ?? s;
  return current.slice(0, s) + pasted + current.slice(e);
}

export type DecodeTextResult = { ok: true; text: string } | { ok: false; reason: 'too_large' | 'binary' };

/** Validates and decodes a local file intended for an inline multiline field. */
export function decodeTextFile(data: Uint8Array, maxBytes = MAX_INLINE_TEXT_FILE_BYTES): DecodeTextResult {
  if (data.byteLength > maxBytes) return { ok: false, reason: 'too_large' };
  for (let i = 0; i < data.byteLength; i++) {
    if (data[i] === 0) return { ok: false, reason: 'binary' };
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
    return { ok: true, text };
  } catch {
    return { ok: false, reason: 'binary' };
  }
}

export function shouldAdoptFileNameAsLabel(currentLabel: string): boolean {
  return DEFAULT_LABELS.has(currentLabel.trim());
}

/** Builds a clean download/save filename and MIME type for exporting a multiline field. */
export function suggestedFileName(label: string, fallbackId: string, content: string): { name: string; mime: string } {
  const clean = (s: string) =>
    s
      .trim()
      .replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '_')
      .replace(/^\.+$/, '')
      .replace(/[.\s]+$/, '');

  let base = clean(label) || clean(fallbackId) || 'secret';
  const hasExt = /\.[a-zA-Z0-9]{1,8}$/.test(base) || /^\.[a-zA-Z0-9._-]+$/.test(base);
  if (!hasExt) {
    const trimmed = content.trim();
    if ((trimmed.startsWith('{') || trimmed.startsWith('[')) && isValidJson(trimmed)) {
      base += '.json';
    } else if (trimmed.includes('-----BEGIN ') && trimmed.includes('-----END ')) {
      base += '.pem';
    } else {
      base += '.txt';
    }
  }
  const mime = base.toLowerCase().endsWith('.json') ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8';
  return { name: base, mime };
}

function isValidJson(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}
