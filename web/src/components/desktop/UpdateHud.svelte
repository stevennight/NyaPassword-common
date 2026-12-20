<script lang="ts">
  // Floating progress window shown while an unattended update replaces the app
  // and relaunches it (launched outside the .app bundle with `--update-hud`).
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import Logo from '../Logo.svelte';

  interface HudStatus {
    from: string;
    to: string;
    progress: number;
    step: string;
    done: boolean;
    ok: boolean;
  }

  let status = $state<HudStatus>({
    from: '',
    to: '',
    progress: 5,
    step: '正在准备更新…',
    done: false,
    ok: true,
  });

  const POLL_MS = 150;
  const SUCCESS_CLOSE_MS = 900;
  const ERROR_CLOSE_MS = 15_000;
  const STALE_TIMEOUT_MS = 180_000;

  function closeHud() {
    void invoke('hud_close').catch(() => window.close());
  }

  onMount(() => {
    let alive = true;
    let finished = false;
    let lastRaw = '';
    let lastChange = Date.now();
    let closeTimer: ReturnType<typeof setTimeout> | undefined;

    async function poll() {
      if (!alive || finished) return;
      try {
        const next = await invoke<HudStatus>('hud_status');
        if (!alive || finished) return;
        const raw = JSON.stringify(next);
        if (raw !== lastRaw) {
          lastRaw = raw;
          lastChange = Date.now();
          status = next;
        }
        if (next.done) {
          finished = true;
          closeTimer = setTimeout(closeHud, next.ok ? SUCCESS_CLOSE_MS : ERROR_CLOSE_MS);
          return;
        }
      } catch {
        // Ignore transient IPC errors while closing.
      }
      if (Date.now() - lastChange > STALE_TIMEOUT_MS) {
        finished = true;
        closeHud();
      }
    }

    void poll();
    const timer = setInterval(() => void poll(), POLL_MS);
    return () => {
      alive = false;
      clearInterval(timer);
      if (closeTimer) clearTimeout(closeTimer);
    };
  });

  const pct = $derived(Math.max(0, Math.min(100, status.done && status.ok ? 100 : status.progress)));
  const versionText = $derived(
    status.from && status.to
      ? `${status.from} → ${status.to}`
      : status.to
        ? `目标版本 ${status.to}`
        : '正在安装新版本',
  );
  const stateClass = $derived(status.done ? (status.ok ? 'ok' : 'bad') : '');
</script>

<div class="hud" data-tauri-drag-region>
  <div class="top" data-tauri-drag-region>
    <Logo size={34} />
    <div class="head" data-tauri-drag-region>
      <div class="title" data-tauri-drag-region>正在更新 NyaPassword</div>
      <div class="ver mono" data-tauri-drag-region>{versionText}</div>
    </div>
  </div>
  <div class="bar" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
    <div class="fill {stateClass}" style="width:{pct}%"></div>
  </div>
  <div class="foot">
    <div class="step {stateClass}" title={status.step}>{status.step}</div>
    {#if status.done && !status.ok}
      <button class="btn sm" type="button" onclick={closeHud}>关闭</button>
    {/if}
  </div>
</div>

<style>
  .hud {
    height: 100vh;
    padding: 16px 18px 14px;
    background: var(--surface);
    border: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    user-select: none;
  }
  .top { display: flex; align-items: center; gap: 12px; }
  .head { min-width: 0; flex: 1; }
  .title { font-weight: 600; font-size: 14.5px; color: var(--text); }
  .ver { font-size: 12px; color: var(--text-2); margin-top: 1px; }
  .bar {
    height: 6px;
    border-radius: 999px;
    background: var(--surface-3);
    overflow: hidden;
  }
  .fill {
    height: 100%;
    border-radius: 999px;
    background: var(--accent);
    transition: width .22s ease;
  }
  .fill.ok { background: var(--ok); }
  .fill.bad { background: var(--bad); }
  .foot { display: flex; align-items: center; gap: 8px; min-height: 24px; }
  .step {
    flex: 1;
    min-width: 0;
    font-size: 12.5px;
    color: var(--text-2);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .step.ok { color: var(--ok); }
  .step.bad { color: var(--bad); }
</style>
