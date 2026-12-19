import { describe, expect, it } from 'vitest';
import type { Field } from './types';
import {
  CONCEALED_MULTILINE,
  MAX_INLINE_TEXT_FILE_BYTES,
  applyUiKind,
  countLines,
  decodeTextFile,
  fieldSpecFromUiKind,
  hasMultipleLines,
  isMultilineField,
  shouldAdoptFileNameAsLabel,
  spliceText,
  suggestedFileName,
  uiKindOf,
  utf8ByteLength,
} from './field-helpers';

describe('field-helpers', () => {
  it('maps concealed + multiline to and from virtual UI kind', () => {
    const f: Field = { id: 'f_1', label: '密文', kind: 'concealed', value: '' };
    expect(uiKindOf(f)).toBe('concealed');

    applyUiKind(f, CONCEALED_MULTILINE);
    expect(f.kind).toBe('concealed');
    expect(f.multiline).toBe(true);
    expect(uiKindOf(f)).toBe(CONCEALED_MULTILINE);

    applyUiKind(f, 'concealed');
    expect(f.kind).toBe('concealed');
    expect(f.multiline).toBeUndefined();
    expect(uiKindOf(f)).toBe('concealed');

    applyUiKind(f, CONCEALED_MULTILINE);
    applyUiKind(f, 'text');
    expect(f.kind).toBe('text');
    expect(f.multiline).toBeUndefined();

    expect(fieldSpecFromUiKind(CONCEALED_MULTILINE, '多行密文')).toEqual({
      kind: 'concealed',
      label: '多行密文',
      multiline: true,
    });
  });

  it('detects multiline fields and multiline pasted text without false positives', () => {
    expect(isMultilineField({ kind: 'concealed' })).toBe(false);
    expect(isMultilineField({ kind: 'concealed', multiline: true })).toBe(true);
    expect(isMultilineField({ kind: 'multiline' })).toBe(true);
    expect(isMultilineField({ kind: 'concealed' }, 'line1\nline2')).toBe(true);

    expect(hasMultipleLines('single-line-password')).toBe(false);
    expect(hasMultipleLines('single-line-password\n')).toBe(false);
    expect(hasMultipleLines('\n  single-line-password\r\n')).toBe(false);
    expect(hasMultipleLines('a\nb')).toBe(true);
    expect(hasMultipleLines('{\n  "type": "service_account"\n}\n')).toBe(true);
  });

  it('counts lines and UTF-8 bytes accurately', () => {
    expect(countLines('')).toBe(0);
    expect(countLines('hello')).toBe(1);
    expect(countLines('a\nb\n')).toBe(2);
    expect(countLines('a\r\nb\r\nc')).toBe(3);
    expect(utf8ByteLength('你好')).toBe(6);
  });

  it('splices pasted text at selection', () => {
    expect(spliceText('abcdef', '1\n2', 2, 4)).toBe('ab1\n2ef');
    expect(spliceText('abc', 'x\ny', null, null)).toBe('abcx\ny');
  });

  it('validates text files and rejects binary or oversized files', () => {
    const jsonBytes = new TextEncoder().encode('{\n  "type": "service_account"\n}\n');
    expect(decodeTextFile(jsonBytes)).toEqual({ ok: true, text: '{\n  "type": "service_account"\n}\n' });

    expect(decodeTextFile(new Uint8Array([0x50, 0x4b, 0x00, 0x04]))).toEqual({ ok: false, reason: 'binary' });
    expect(decodeTextFile(new Uint8Array([0xff, 0xfe, 0x80]))).toEqual({ ok: false, reason: 'binary' });
    expect(decodeTextFile(new Uint8Array(MAX_INLINE_TEXT_FILE_BYTES + 1).fill(0x61))).toEqual({
      ok: false,
      reason: 'too_large',
    });
  });

  it('adopts filename as label only for empty or default labels', () => {
    expect(shouldAdoptFileNameAsLabel('')).toBe(true);
    expect(shouldAdoptFileNameAsLabel('多行密文')).toBe(true);
    expect(shouldAdoptFileNameAsLabel('密文')).toBe(true);
    expect(shouldAdoptFileNameAsLabel('Google Prod Key')).toBe(false);
  });

  it('infers clean export filenames and MIME types', () => {
    expect(suggestedFileName('gcp-prod.json', 'f_1', '{"a":1}')).toEqual({
      name: 'gcp-prod.json',
      mime: 'application/json;charset=utf-8',
    });
    expect(suggestedFileName('Google API 密钥', 'f_1', '{\n  "type": "service_account"\n}')).toEqual({
      name: 'Google API 密钥.json',
      mime: 'application/json;charset=utf-8',
    });
    expect(suggestedFileName('私钥', 'f_1', '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----')).toEqual({
      name: '私钥.pem',
      mime: 'text/plain;charset=utf-8',
    });
    expect(suggestedFileName('恢复码', 'f_1', 'aaaa-bbbb\ncccc-dddd')).toEqual({
      name: '恢复码.txt',
      mime: 'text/plain;charset=utf-8',
    });
    expect(suggestedFileName('.env', 'f_1', 'KEY=1')).toEqual({
      name: '.env',
      mime: 'text/plain;charset=utf-8',
    });
    expect(suggestedFileName('prod/api:key', 'f_1', '{"ok":true}')).toEqual({
      name: 'prod_api_key.json',
      mime: 'application/json;charset=utf-8',
    });
  });
});
