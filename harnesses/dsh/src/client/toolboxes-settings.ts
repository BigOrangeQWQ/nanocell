import { createElement, useEffect, useSyncExternalStore, type ReactElement } from 'react';
import type { ScannedToolboxInfo, ToolboxBilingualText, ToolboxOrigin } from '../protocol.js';
import { createFallbackTranslate, type NanocellTranslate } from './locales.js';
import type { ToolboxesClientStore } from './toolboxes-store.js';

const TOOLBOXES_STYLE_ATTR = 'data-nanocell-dsh-toolboxes-styles';

export const NANOCELL_TOOLBOXES_CSS = `
.nanocell-tb-settings {
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 16px;
  color: var(--dsw-alias-label-primary, inherit);
  font-size: var(--dsh-content-font-size, 13px);
  line-height: 1.5;
}
.nanocell-tb-settings * { box-sizing: border-box; }

.nanocell-tb-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 0.5px solid var(--dsw-alias-border-l3, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.22)));
}
.nanocell-tb-header-text {
  min-width: 0;
  flex: 1;
}
.nanocell-tb-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.nanocell-tb-header h2 {
  margin: 0;
  font-size: 15px;
  font-weight: 500;
  line-height: 1.4;
  color: var(--dsw-alias-label-primary, inherit);
}
.nanocell-tb-header p {
  margin: 4px 0 0;
  font-size: 12.5px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}

.nanocell-tb-rescan {
  flex: none;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 11px;
  border-radius: var(--dsw-radius-md, 7px);
  border: 0.5px solid var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.3));
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary, inherit);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, opacity 140ms ease;
}
.nanocell-tb-rescan:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.1));
}
.nanocell-tb-rescan:disabled {
  cursor: default;
  opacity: 0.55;
}

.nanocell-tb-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nanocell-tb-card {
  border: 0.5px solid var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.24));
  border-radius: var(--dsw-radius-lg, 10px);
  padding: 14px 16px;
  background: var(--dsw-specific-sidebar-fill, var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.04)));
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: border-color 160ms ease, background-color 160ms ease;
}
.nanocell-tb-card[data-enabled="true"] {
  border-color: color-mix(in srgb, var(--dsw-alias-state-business-primary, #3b82f6) 34%, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24)));
}
.nanocell-tb-card[data-available="false"] {
  opacity: 0.84;
}

.nanocell-tb-card-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
}
.nanocell-tb-card-info {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.nanocell-tb-card-head {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.nanocell-tb-card-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--dsw-alias-label-primary, inherit);
}
.nanocell-tb-pkg {
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.8));
}
.nanocell-tb-desc {
  margin: 0;
  font-size: 12.5px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.9));
}

.nanocell-tb-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 10.5px;
  font-weight: 500;
  line-height: 1.3;
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.12));
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-tb-badge[data-tone="success"] {
  color: var(--dsw-alias-state-success-primary, #16a34a);
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 12%, transparent);
}
.nanocell-tb-badge[data-tone="warn"] {
  color: var(--dsw-alias-state-warn-primary, #d97706);
  background: var(--dsw-alias-state-warn-tertiary, color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 14%, transparent));
}

/* Native-feeling toggle switch */
.nanocell-tb-switch {
  flex: none;
  position: relative;
  width: 38px;
  height: 22px;
  border-radius: 999px;
  border: 0;
  padding: 2px;
  cursor: pointer;
  background: var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.36));
  transition: background-color 160ms ease, opacity 140ms ease;
}
.nanocell-tb-switch[aria-checked="true"] {
  background: var(--dsw-alias-state-business-primary, var(--dsw-alias-link, #3b82f6));
}
.nanocell-tb-switch:disabled {
  cursor: not-allowed;
  opacity: 0.45;
}
.nanocell-tb-switch:focus-visible {
  outline: 2px solid var(--dsw-alias-link, #3b82f6);
  outline-offset: 2px;
}
.nanocell-tb-switch-thumb {
  display: block;
  width: 18px;
  height: 18px;
  border-radius: 999px;
  background: #fff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.22);
  transition: transform 160ms cubic-bezier(0.2, 0.8, 0.2, 1);
  transform: translateX(0);
}
.nanocell-tb-switch[aria-checked="true"] .nanocell-tb-switch-thumb {
  transform: translateX(16px);
}

.nanocell-tb-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.nanocell-tb-preset-label {
  font-size: 11.5px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-tb-select {
  font: inherit;
  font-size: 11.5px;
  padding: 3px 8px;
  border-radius: var(--dsw-radius-md, 6px);
  border: 0.5px solid var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.3));
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary, inherit);
}

.nanocell-tb-details > summary {
  cursor: pointer;
  user-select: none;
  font-size: 11.5px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-tb-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 8px;
}
.nanocell-tb-chip {
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  padding: 2px 6px;
  border-radius: 4px;
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.22));
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary, inherit);
}

.nanocell-tb-warn {
  font-size: 11.5px;
  padding: 7px 10px;
  border-radius: var(--dsw-radius-md, 6px);
  color: var(--dsw-alias-state-warn-primary, #d97706);
  background: var(--dsw-alias-state-warn-tertiary, rgba(245, 158, 11, 0.12));
}
.nanocell-tb-error {
  font-size: 12px;
  padding: 9px 11px;
  border-radius: var(--dsw-radius-md, 8px);
  border: 1px solid color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 28%, transparent);
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 6%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
}
.nanocell-tb-empty {
  padding: 18px 16px;
  border-radius: var(--dsw-radius-lg, 10px);
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.22));
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-tb-empty strong {
  display: block;
  color: var(--dsw-alias-label-primary, inherit);
  margin-bottom: 4px;
}
`;

let activeToolboxesStyleRefs = 0;

export function installNanocellToolboxesStyles(): () => void {
  if (typeof document === 'undefined' || !document.head) {
    return () => {};
  }
  activeToolboxesStyleRefs += 1;
  let styleEl = document.head.querySelector(`style[${TOOLBOXES_STYLE_ATTR}]`);
  if (!styleEl) {
    styleEl = document.createElement('style');
    styleEl.setAttribute(TOOLBOXES_STYLE_ATTR, '1');
    styleEl.setAttribute('data-plugin', '@nanocell/dsh-nanocell');
    styleEl.setAttribute('data-plugin-css', 'nanocell-toolboxes');
    styleEl.textContent = NANOCELL_TOOLBOXES_CSS;
    document.head.appendChild(styleEl);
  }
  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    activeToolboxesStyleRefs = Math.max(0, activeToolboxesStyleRefs - 1);
    if (activeToolboxesStyleRefs === 0 && typeof document !== 'undefined' && document.head) {
      document.head.querySelector(`style[${TOOLBOXES_STYLE_ATTR}]`)?.remove();
    }
  };
}

function ensureNanocellToolboxesStyles(): void {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.head.querySelector(`style[${TOOLBOXES_STYLE_ATTR}]`)) return;
  const styleEl = document.createElement('style');
  styleEl.setAttribute(TOOLBOXES_STYLE_ATTR, '1');
  styleEl.setAttribute('data-plugin', '@nanocell/dsh-nanocell');
  styleEl.setAttribute('data-plugin-css', 'nanocell-toolboxes');
  styleEl.textContent = NANOCELL_TOOLBOXES_CSS;
  document.head.appendChild(styleEl);
}

/** Pick Chinese or English text matching the active DSH locale. */
export function pickBilingualText(text: ToolboxBilingualText, t: NanocellTranslate): string {
  return t('langCode') === 'zh' ? text.zh : text.en;
}

/** Format raw WASM byte totals into a compact human-readable label. */
export function formatToolboxBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(0)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

function originLabel(origin: ToolboxOrigin, t: NanocellTranslate): string {
  switch (origin) {
    case 'builtin-optional':
      return t('settingsOriginBuiltin');
    case 'installed-package':
      return t('settingsOriginInstalled');
    case 'user-dir':
      return t('settingsOriginUserDir');
    case 'configured':
      return t('settingsOriginConfigured');
  }
}

export interface ToolboxesSettingsIconProps {
  size?: number;
  active?: boolean;
}

/** Navigation icon for the Nanocell ToolPacks section in DSH Settings. */
export function ToolboxesSettingsIcon({ size = 16 }: ToolboxesSettingsIconProps): ReactElement {
  return createElement(
    'svg',
    {
      width: size,
      height: size,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.8,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': true,
    },
    createElement('path', {
      d: 'M12 2.5L20 7v10l-8 4.5L4 17V7l8-4.5z',
    }),
    createElement('path', { d: 'M12 12l8-5' }),
    createElement('path', { d: 'M12 12v9.5' }),
    createElement('path', { d: 'M12 12L4 7' })
  );
}

export interface ToolboxesSettingsSectionProps {
  store: ToolboxesClientStore;
  t?: NanocellTranslate;
  /** View mode supplied by DSH's `plugins.bundle.config` slot (`'page'` on plugin Settings tab, `'summary'` for one-liners). */
  view?: 'summary' | 'page';
  /** Optional host configuration form handle (unused; ToolPacks persist via `/nanocell-toolboxes` RPC). */
  form?: unknown;
  /** Legacy `settings.section` leave callback (kept optional for backwards compatibility). */
  close?: () => void;
}

/**
 * Plugin Settings view (`plugins.bundle.config`) rendering auto-scanned WASI 0.3 ToolPacks
 * with ZH/EN descriptions, enable/disable toggle switches, preset selection, and command previews.
 */
export function ToolboxesSettingsSection({
  store,
  t: providedT,
  view,
}: ToolboxesSettingsSectionProps): ReactElement {
  const t = providedT ?? createFallbackTranslate();
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);

  useEffect(() => {
    ensureNanocellToolboxesStyles();
  }, []);

  useEffect(() => {
    void store.refresh();
  }, [store]);

  const enabledCount = state.toolboxes.filter((tb) => tb.enabled).length;

  if (view === 'summary') {
    const summaryText =
      state.toolboxes.length > 0
        ? t('settingsCountSummary', {
            enabled: enabledCount,
            total: state.toolboxes.length,
          })
        : t('settingsSubtitle');
    return createElement('span', { className: 'nanocell-tb-summary' }, summaryText);
  }

  const renderCard = (tb: ScannedToolboxInfo): ReactElement => {
    const busy = state.busyIds.has(tb.id);
    const localizedTitle = pickBilingualText(tb.title, t);
    const localizedDesc = pickBilingualText(tb.description, t);
    const canToggleOn = tb.available || tb.enabled;

    return createElement(
      'div',
      {
        key: tb.id,
        className: 'nanocell-tb-card',
        'data-toolbox-id': tb.id,
        'data-enabled': String(tb.enabled),
        'data-available': String(tb.available),
      },
      createElement(
        'div',
        { className: 'nanocell-tb-card-top' },
        createElement(
          'div',
          { className: 'nanocell-tb-card-info' },
          createElement(
            'div',
            { className: 'nanocell-tb-card-head' },
            createElement('span', { className: 'nanocell-tb-card-title' }, localizedTitle),
            createElement('span', { className: 'nanocell-tb-badge' }, `v${tb.version}`),
            createElement(
              'span',
              { className: 'nanocell-tb-badge' },
              originLabel(tb.origin, t)
            ),
            tb.totalBytes > 0
              ? createElement(
                  'span',
                  { className: 'nanocell-tb-badge' },
                  formatToolboxBytes(tb.totalBytes)
                )
              : null,
            !tb.available
              ? createElement(
                  'span',
                  { className: 'nanocell-tb-badge', 'data-tone': 'warn' },
                  t('settingsMissingWasm')
                )
              : createElement(
                  'span',
                  {
                    className: 'nanocell-tb-badge',
                    'data-tone': tb.enabled ? 'success' : 'neutral',
                  },
                  tb.enabled ? t('settingsEnabled') : t('settingsDisabled')
                )
          ),
          createElement('div', { className: 'nanocell-tb-pkg' }, tb.name),
          createElement('p', { className: 'nanocell-tb-desc' }, localizedDesc)
        ),
        createElement(
          'button',
          {
            type: 'button',
            role: 'switch',
            'aria-checked': tb.enabled,
            'aria-label': localizedTitle,
            className: 'nanocell-tb-switch',
            disabled: busy || !canToggleOn,
            onClick: () => {
              void store.setEnabled(tb.id, !tb.enabled, tb.activePreset);
            },
          },
          createElement('span', { className: 'nanocell-tb-switch-thumb' })
        )
      ),
      !tb.available && tb.missingWasm.length > 0
        ? createElement(
            'div',
            { className: 'nanocell-tb-warn' },
            t('settingsMissingWasmHint', { files: tb.missingWasm.join(', ') })
          )
        : null,
      tb.enabled && tb.presets.length > 1
        ? createElement(
            'div',
            { className: 'nanocell-tb-controls' },
            createElement(
              'label',
              {
                className: 'nanocell-tb-preset-label',
                htmlFor: `nanocell-tb-preset-${tb.id}`,
              },
              t('settingsPresetLabel')
            ),
            createElement(
              'select',
              {
                id: `nanocell-tb-preset-${tb.id}`,
                className: 'nanocell-tb-select',
                disabled: busy,
                value: tb.activePreset ?? '',
                onChange: (ev: { target: { value: string } }) => {
                  const nextPreset = ev.target.value || undefined;
                  void store.setEnabled(tb.id, true, nextPreset);
                },
              },
              createElement('option', { value: '' }, t('settingsPresetAll')),
              ...tb.presets.map((preset) =>
                createElement('option', { key: preset, value: preset }, preset)
              )
            )
          )
        : null,
      tb.commands.length > 0
        ? createElement(
            'details',
            { className: 'nanocell-tb-details' },
            createElement(
              'summary',
              null,
              t('settingsCommandsToggle', {
                count: tb.commands.length,
                components: tb.components.length,
              })
            ),
            createElement(
              'div',
              { className: 'nanocell-tb-chips' },
              ...tb.commands.map((cmd) =>
                createElement('span', { key: cmd, className: 'nanocell-tb-chip' }, cmd)
              )
            )
          )
        : null
    );
  };

  return createElement(
    'section',
    { className: 'nanocell-tb-settings' },
    createElement(
      'header',
      { className: 'nanocell-tb-header' },
      createElement(
        'div',
        { className: 'nanocell-tb-header-text' },
        createElement(
          'div',
          { className: 'nanocell-tb-title-row' },
          createElement('h2', null, t('settingsTitle')),
          state.toolboxes.length > 0
            ? createElement(
                'span',
                { className: 'nanocell-tb-badge' },
                t('settingsCountSummary', {
                  enabled: enabledCount,
                  total: state.toolboxes.length,
                })
              )
            : null
        ),
        createElement('p', null, t('settingsSubtitle'))
      ),
      createElement(
        'button',
        {
          type: 'button',
          className: 'nanocell-tb-rescan',
          disabled: state.scanning || state.loading,
          onClick: () => {
            void store.rescan();
          },
        },
        state.scanning ? t('settingsRescanning') : t('settingsRescan')
      )
    ),
    state.error
      ? createElement('div', { className: 'nanocell-tb-error', role: 'alert' }, state.error)
      : null,
    state.toolboxes.length === 0 && !state.loading
      ? createElement(
          'div',
          { className: 'nanocell-tb-empty' },
          createElement('strong', null, t('settingsEmptyTitle')),
          createElement('div', null, t('settingsEmptyHint'))
        )
      : createElement('div', { className: 'nanocell-tb-list' }, ...state.toolboxes.map(renderCard))
  );
}
