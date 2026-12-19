<script lang="ts">
  import { bytes } from '$lib/i18n';
  import { countLines, isMultilineField, suggestedFileName, utf8ByteLength } from '$lib/field-helpers';
  import { copyValue, isSecret } from '$lib/item-actions';
  import { openExternal } from '$lib/links';
  import { openMenu } from '$lib/menu.svelte';
  import { toast } from '$lib/ui.svelte';
  import { vault } from '$lib/vault.svelte';
  import type { Field } from '$lib/types';
  import TotpCode from './TotpCode.svelte';
  import PwChars from './PwChars.svelte';
  import Modal from './Modal.svelte';

  let { field }: { field: Field } = $props();
  let shown = $state(false);
  let large = $state(false);
  let modalShown = $state(false);

  const secret = $derived(isSecret(field));
  const text = $derived(fieldText(field));
  const multi = $derived(isMultilineField(field, text));
  const lineCount = $derived(countLines(text));
  const byteSize = $derived(utf8ByteLength(text));

  function fieldText(f: Field): string {
    const v = f.value;
    if (v == null) return '';
    if (typeof v === 'string') return v;
    if (f.kind === 'address' && typeof v === 'object') {
      const a = v as Record<string, string>;
      return [a.country, a.province, a.city, a.district, a.street, a.postal_code].filter(Boolean).join(' ');
    }
    return JSON.stringify(v);
  }

  function copy(t: string, label = field.label) {
    return copyValue(field, t, label);
  }

  async function exportFile() {
    try {
      const { name, mime } = suggestedFileName(field.label, field.id, text);
      await vault.bridge.saveFile(name, new TextEncoder().encode(text), mime);
      if (vault.bridge.kind === 'web') toast(`已导出 ${name}`);
    } catch (e) {
      vault.fail(e);
    }
  }

  function openPerLine() {
    modalShown = shown;
    large = true;
  }

  function contextMenu(e: MouseEvent) {
    // selected text keeps the usual menu (copy the selection)
    if (window.getSelection()?.toString()) return;
    openMenu(e, [
      { label: field.kind === 'totp' ? '复制验证码' : multi ? '复制全部' : '复制', run: () => copy(text) },
      isUrl ? { label: '打开链接', run: () => openExternal(text).catch(vault.fail.bind(vault)) } : null,
      secret ? { label: shown ? '隐藏' : '显示', run: () => (shown = !shown) } : null,
      multi ? { label: '导出为文件', run: () => exportFile() } : null,
      multi && lines.length > 1
        ? { label: '按行复制', run: openPerLine }
        : secret && !multi
          ? { label: '大字显示', run: () => (large = true) }
          : null,
    ].filter((x) => x !== null));
  }

  const lines = $derived(text.split(/\r?\n/).filter((l) => l.trim()));
  const isUrl = $derived(field.kind === 'url' && /^https?:\/\//.test(text));
</script>

<div class="field" class:multi-field={multi} role="group" oncontextmenu={contextMenu}>
  <div class="lab">{field.label || field.id}</div>
  <div class="val" class:mono={secret || field.kind === 'totp' || field.kind === 'pin'}>
    {#if field.kind === 'totp'}
      <TotpCode uri={text} />
    {:else if secret && !shown}
      ••••••••••••{#if multi}<span class="faint small">（{lineCount} 行 · {bytes(byteSize)}，已隐藏）</span>{/if}
    {:else if multi}
      <div class="pre-box" class:mono={secret || field.purpose === 'ssh-public-key'}>{text}</div>
    {:else if field.kind === 'concealed'}
      <PwChars {text} />
    {:else if isUrl}
      <a href={text} target="_blank" rel="noreferrer noopener">{text}</a>
    {:else if field.kind === 'reference'}
      <span class="badge acc">引用：{text}</span>
    {:else}
      {text}
    {/if}
  </div>
  <div class="tools">
    {#if secret}<button class="t" onclick={() => (shown = !shown)}>{shown ? '隐藏' : '显示'}</button>{/if}
    <button class="t" onclick={() => copy(text)}>{multi ? '复制全部' : '复制'}</button>
    {#if multi}
      <button class="t" title="另存为文件" onclick={exportFile}>导出</button>
      {#if lines.length > 1}
        <button class="t" onclick={openPerLine}>按行</button>
      {/if}
    {:else if secret}
      <button class="t" onclick={() => (large = true)}>大字</button>
    {/if}
  </div>
</div>

{#if large}
  <Modal title={field.label || field.id} onclose={() => (large = false)} width={640}>
    {#if multi && lines.length > 1}
      {#if secret}
        <div class="row modal-bar">
          <span class="faint small grow">共 {lines.length} 行非空内容</span>
          <button class="btn ghost sm" onclick={() => (modalShown = !modalShown)}>{modalShown ? '隐藏内容' : '显示内容'}</button>
        </div>
      {/if}
      {#each lines as l, i (i)}
        <div class="line"><span class="mono grow line-txt">{secret && !modalShown ? '••••••••' : l}</span><button class="btn sm" onclick={() => copy(l, `第 ${i + 1} 行`)}>复制</button></div>
      {/each}
    {:else}
      <div class="big mono"><PwChars {text} /></div>
    {/if}
  </Modal>
{/if}

<style>
  .field { display: grid; grid-template-columns: 1fr auto; gap: 2px 10px; padding: 9px 14px; border-bottom: 1px solid var(--border); align-items: center; }
  .field.multi-field { align-items: center; gap: 4px 10px; }
  .field.multi-field .lab { grid-row: 1; grid-column: 1; }
  .field.multi-field .tools { grid-row: 1; grid-column: 2; }
  .field.multi-field .val { grid-row: 2; grid-column: 1 / -1; }
  .field:last-child { border-bottom: 0; }
  .field:hover { background: var(--surface-2); }
  .lab { font-size: 12px; color: var(--text-2); grid-column: 1; min-width: 0; overflow-wrap: anywhere; }
  .val { grid-column: 1; word-break: break-all; min-height: 20px; min-width: 0; }
  .pre-box {
    margin-top: 2px; padding: 8px 10px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--surface-2);
    max-height: 260px; overflow: auto;
    white-space: pre-wrap; word-break: normal; overflow-wrap: anywhere;
    line-height: 1.55; font-size: 12.5px;
  }
  .tools { grid-row: 1 / 3; grid-column: 2; display: flex; gap: 2px; flex-wrap: wrap; justify-content: flex-end; opacity: .3; transition: opacity .15s; }
  .field:hover .tools, .field:focus-within .tools { opacity: 1; }
  .t { border: 0; background: transparent; border-radius: 6px; padding: 4px 7px; color: var(--text-2); font-size: 12.5px; white-space: nowrap; }
  .t:hover { background: var(--surface-3); color: var(--accent); }
  .modal-bar { margin-bottom: 6px; }
  .line { display: flex; gap: 10px; align-items: center; padding: 6px 0; border-bottom: 1px solid var(--border); }
  .line-txt { word-break: break-all; }
  .big { font-size: 34px; letter-spacing: .12em; word-break: break-all; text-align: center; padding: 20px 0; }
</style>
