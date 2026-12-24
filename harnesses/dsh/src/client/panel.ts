import {
  createElement,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactElement,
} from 'react';
import type {
  HostAccessDecision,
  HostAccessGrant,
  HostAccessKind,
  HostAccessRequest,
} from '@nanocell/harness-runtime';
import type { AccessibleMountInfo, HostSubdirEntry } from '../protocol.js';
import {
  buildCompactFolderTree,
  formatCompactSegments,
  normalizePathSlashes,
  type CompactFolderNode,
} from './folder-tree.js';
import {
  createFallbackTranslate,
  subtitleKeyForMode,
  type NanocellTranslate,
} from './locales.js';
import {
  filterSnapshotForSession,
  type AccessClientStore,
} from './store.js';

export const MAX_VISIBLE_QUEUE_ITEMS = 5;

/** Subset of DSH's `SidebarRightTabInfo` injected via `useTabInfo()` on right-sidebar slots. */
export interface SidebarRightTabInfoLike {
  readonly sidebar?: {
    readonly expanded?: boolean;
    readonly fullscreen?: boolean;
  };
  readonly panel?: {
    readonly id?: string;
    readonly isFloating?: boolean;
  };
  readonly tab?: {
    readonly id?: string;
    readonly visible?: boolean;
    readonly actions?: {
      bindCommands?(commands: { readonly refresh?: () => void }): () => void;
    };
  };
}

export interface AccessPanelProps {
  sessionId?: string;
  store: AccessClientStore;
  t?: NanocellTranslate;
  useTabInfo?: () => SidebarRightTabInfoLike;
  onDecide: (requestId: string, decision: HostAccessDecision) => Promise<boolean>;
  onSetGrant: (sessionId: string, grantDir: string, access: HostAccessKind) => Promise<boolean>;
  onRevoke: (sessionId: string, grantDir: string) => Promise<boolean>;
  onListSubdirs?: (
    dir: string,
    opts?: { force?: boolean; includeHidden?: boolean }
  ) => Promise<readonly HostSubdirEntry[]>;
  onRefresh: () => Promise<void>;
}

export interface AccessTabTitleProps {
  sessionId?: string;
  store: AccessClientStore;
  t?: NanocellTranslate;
}

export interface AccessDockProps {
  sessionId?: string;
  store: AccessClientStore;
  t?: NanocellTranslate;
  onDecide: (requestId: string, decision: HostAccessDecision) => Promise<boolean>;
  isSidebarOpen: () => boolean;
  toggleSidebar: () => void;
}

/** Subset of DSH's `ToolCallViewProps` passed to `tool.call.toolview` registrants. */
export interface AccessToolCardProps {
  sessionId?: string;
  phase?: 'preparing' | 'start' | 'result';
  block?: {
    readonly args?: unknown;
    readonly input?: unknown;
    readonly isError?: boolean;
    readonly content?: ReadonlyArray<{ type?: string; text?: string }>;
  };
  store: AccessClientStore;
  t?: NanocellTranslate;
  onDecide: (requestId: string, decision: HostAccessDecision) => Promise<boolean>;
  openSidebar: () => void;
}

const STYLE_ELEMENT_ATTR = 'data-nanocell-dsh-access-styles';

/**
 * DSH-native stylesheet aligned with `@deepseek-ai/dsh-client-ui-theme` (`--dsw-*`)
 * and `@deepseek-ai/dsh-timeline`'s right-sidebar & inline tool card visual language.
 */
export const NANOCELL_DSH_CSS = `
.nanocell-access {
  box-sizing: border-box;
  height: 100%;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  color: var(--dsw-alias-label-primary, inherit);
  font-size: var(--dsh-content-font-size, 13px);
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.nanocell-access * { box-sizing: border-box; }
.nanocell-access button,
.nanocell-dock button,
.nanocell-tool-card button {
  font: inherit;
  color: inherit;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, opacity 140ms ease;
}
.nanocell-access button:disabled,
.nanocell-dock button:disabled,
.nanocell-tool-card button:disabled { cursor: default; opacity: 0.48; }
.nanocell-access button:focus-visible,
.nanocell-dock button:focus-visible,
.nanocell-tool-card button:focus-visible { outline: 2px solid var(--dsw-alias-link, #3b82f6); outline-offset: 2px; }

.nanocell-access-scroll {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nanocell-access[data-floating="true"] .nanocell-access-scroll { padding: 12px 14px; }

.nanocell-panel-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.22));
}
.nanocell-panel-header strong {
  display: block;
  font-size: 14px;
  font-weight: 500;
  color: var(--dsw-alias-label-primary, inherit);
}
.nanocell-panel-header small {
  display: block;
  margin-top: 2px;
  font-size: 0.84em;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}

.nanocell-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nanocell-section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nanocell-section-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}

.nanocell-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 26px;
  height: 26px;
  padding: 4px;
  border: 0;
  border-radius: var(--dsw-radius-md, 6px);
  background: transparent;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-icon-btn:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.12));
  color: var(--dsw-alias-label-primary, inherit);
}
.nanocell-icon-btn[data-tone="error"]:hover:not(:disabled) {
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 12%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
}

.nanocell-count-pill {
  font-size: 10px;
  line-height: 1;
  padding: 3px 6px;
  border-radius: 999px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.14));
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-count-pill[data-tone="warn"] {
  background: var(--dsw-alias-state-warn-tertiary, rgba(245, 158, 11, 0.18));
  color: var(--dsw-alias-state-warn-primary, #d97706);
}

.nanocell-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nanocell-card {
  border: 0.5px solid var(--dsw-alias-border-l2, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24)));
  border-radius: var(--dsw-radius-md, 8px);
  padding: 10px 12px;
  background: var(--dsw-specific-sidebar-fill, var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.05)));
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.nanocell-card[data-tone="warn"] {
  border-color: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 36%, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24)));
  background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 4%, var(--dsw-alias-bg-base, transparent));
}

.nanocell-folder-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.2));
  border-radius: var(--dsw-radius-md, 8px);
  background: var(--dsw-specific-sidebar-fill, var(--dsw-alias-bg-base, transparent));
  transition: border-color 140ms ease, background-color 140ms ease;
}
.nanocell-folder-row:hover {
  border-color: var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.34));
}
.nanocell-folder-info {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nanocell-folder-head {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.nanocell-folder-icon {
  flex: none;
  display: inline-flex;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-folder-name {
  font-size: 13px;
  font-weight: 500;
  color: var(--dsw-alias-label-primary, inherit);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nanocell-folder-tag {
  flex: none;
  font-size: 10px;
  line-height: 1;
  padding: 2px 5px;
  border-radius: 4px;
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.12));
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-folder-controls {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex: none;
}

/* Unified VS Code-style Compact Folder Tree */
.nanocell-tree-box {
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.2));
  border-radius: var(--dsw-radius-md, 8px);
  background: var(--dsw-specific-sidebar-fill, var(--dsw-alias-bg-base, transparent));
  overflow: hidden;
}
.nanocell-tree {
  padding: 4px;
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.nanocell-tree-branch {
  display: flex;
  flex-direction: column;
}
.nanocell-tree-children {
  margin-left: 11px;
  padding-left: 9px;
  border-left: 1px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.18));
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.nanocell-tree-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-height: 30px;
  padding: 3px 6px;
  border-radius: 6px;
  transition: background-color 120ms ease;
}
.nanocell-tree-row:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.08));
}
.nanocell-tree-row[data-group="true"] {
  cursor: pointer;
}
.nanocell-tree-main {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  flex: 1;
}
.nanocell-tree-chevron {
  flex: none;
  width: 16px;
  height: 16px;
  padding: 0;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.72));
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: transform 140ms ease, color 120ms ease, background-color 120ms ease;
}
.nanocell-tree-chevron:hover {
  color: var(--dsw-alias-label-primary, inherit);
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.12));
}
.nanocell-tree-chevron[data-expanded="true"] {
  transform: rotate(90deg);
}
.nanocell-tree-spacer {
  flex: none;
  width: 16px;
  height: 16px;
}
.nanocell-tree-segments {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 2px;
  min-width: 0;
  flex: 1;
  font-size: 12.5px;
  line-height: 1.35;
}
.nanocell-copyable-path {
  border-radius: 4px;
}
.nanocell-copyable-path:focus-visible {
  outline: 2px solid var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.5));
  outline-offset: 1px;
}
.nanocell-copy-ok {
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  pointer-events: none;
  animation: nanocell-copy-pop 900ms ease both;
}
@keyframes nanocell-copy-pop {
  0% { opacity: 0; transform: scale(0.55) translateY(2px); }
  28% { opacity: 1; transform: scale(1.08) translateY(0); }
  70% { opacity: 1; transform: scale(1); }
  100% { opacity: 0; transform: scale(0.9); }
}
.nanocell-tree-seg {
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  font-weight: 400;
  white-space: nowrap;
}
.nanocell-tree-seg[data-leaf="true"] {
  color: var(--dsw-alias-label-primary, inherit);
  font-weight: 500;
}
.nanocell-tree-sep {
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.55));
  font-size: 11px;
  user-select: none;
}
.nanocell-tree-ellipsis {
  display: inline-flex;
  align-items: center;
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.25));
  border-radius: 4px;
  padding: 0 4px;
  height: 16px;
  font-size: 10.5px;
  line-height: 1;
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.1));
}
.nanocell-tree-ellipsis:hover {
  color: var(--dsw-alias-label-primary, inherit);
  border-color: var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.4));
}
.nanocell-tree-group-count {
  flex: none;
  font-size: 10.5px;
  font-variant-numeric: tabular-nums;
  padding: 1px 5px;
  border-radius: 999px;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.72));
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.08));
}
.nanocell-tree-virtual {
  border-top: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.18));
  padding: 4px;
  display: flex;
  flex-direction: column;
  gap: 1px;
  background: color-mix(in srgb, var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.06)) 65%, transparent);
}
.nanocell-tree-virtual-label {
  font-size: 10px;
  font-weight: 500;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.72));
  padding: 2px 6px;
}
.nanocell-tree-row[data-browsed="true"] .nanocell-tree-seg[data-leaf="true"] {
  font-weight: 400;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.92));
}
.nanocell-tree-row[data-denied="true"] {
  opacity: 0.62;
}
.nanocell-tree-note {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 3px 8px;
  font-size: 11px;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.78));
}
.nanocell-tree-note[data-tone="error"] {
  color: var(--dsw-alias-state-error-primary, #ef4444);
}
.nanocell-tree-browse-btn {
  width: 22px;
  height: 22px;
  padding: 3px;
}
.nanocell-section-toggle {
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24));
  border-radius: 5px;
  background: transparent;
  padding: 2px 6px;
  font-size: 10.5px;
  line-height: 1.3;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-section-toggle:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.1));
  color: var(--dsw-alias-label-primary, inherit);
}
.nanocell-section-toggle[aria-pressed="true"] {
  border-color: color-mix(in srgb, var(--dsw-alias-state-business-primary, #3b82f6) 40%, transparent);
  background: color-mix(in srgb, var(--dsw-alias-state-business-primary, #3b82f6) 10%, transparent);
  color: var(--dsw-alias-state-business-primary, #3b82f6);
}

/* Silky sliding RO <-> RW segmented control */
.nanocell-seg {
  position: relative;
  display: inline-grid;
  grid-template-columns: 1fr 1fr;
  padding: 2px;
  border-radius: 7px;
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.26));
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.1));
  min-width: 78px;
  user-select: none;
}
.nanocell-seg-thumb {
  position: absolute;
  top: 2px;
  bottom: 2px;
  left: 2px;
  width: calc(50% - 2px);
  border-radius: 5px;
  pointer-events: none;
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 18%, var(--dsw-alias-bg-base, #fff));
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
  transition: transform 180ms cubic-bezier(0.2, 0.8, 0.2, 1), background-color 180ms ease;
  transform: translateX(0%);
}
.nanocell-seg[data-value="write"] .nanocell-seg-thumb {
  transform: translateX(100%);
  background: var(--dsw-alias-state-warn-tertiary, color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 22%, var(--dsw-alias-bg-base, #fff)));
}
.nanocell-seg[data-value="none"] {
  background: transparent;
}
.nanocell-seg[data-value="none"] .nanocell-seg-thumb {
  opacity: 0;
}
.nanocell-seg[data-value="none"] > button {
  font-weight: 500;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.78));
}
.nanocell-seg[data-value="none"] > button[data-opt="read"]:hover:not(:disabled) {
  color: var(--dsw-alias-state-success-primary, #16a34a);
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 10%, transparent);
}
.nanocell-seg[data-value="none"] > button[data-opt="write"]:hover:not(:disabled) {
  color: var(--dsw-alias-state-warn-primary, #d97706);
  background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 12%, transparent);
}
.nanocell-seg > button {
  position: relative;
  z-index: 1;
  border: 0;
  background: transparent;
  padding: 3px 8px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.25;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-seg[data-value="read"] > button[data-opt="read"] {
  color: var(--dsw-alias-state-success-primary, #16a34a);
}
.nanocell-seg[data-value="write"] > button[data-opt="write"] {
  color: var(--dsw-alias-state-warn-primary, #d97706);
}

.nanocell-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.nanocell-path {
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  line-height: 1.4;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nanocell-meta {
  font-size: 0.8em;
  color: var(--dsw-alias-label-tertiary, var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.8)));
}
.nanocell-reason {
  font-size: 0.88em;
  color: var(--dsw-alias-label-primary, inherit);
}

.nanocell-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 11px;
  line-height: 1.3;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
}
.nanocell-badge[data-tone="info"] {
  color: var(--dsw-alias-state-business-primary, var(--dsw-alias-link, #3b82f6));
  background: color-mix(in srgb, var(--dsw-alias-state-business-primary, #3b82f6) 10%, transparent);
}
.nanocell-badge[data-tone="warn"] {
  color: var(--dsw-alias-state-warn-primary, #d97706);
  background: var(--dsw-alias-state-warn-tertiary, color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 14%, transparent));
}
.nanocell-badge[data-tone="success"] {
  color: var(--dsw-alias-state-success-primary, #16a34a);
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 10%, transparent);
}
.nanocell-badge[data-tone="error"] {
  color: var(--dsw-alias-state-error-primary, #ef4444);
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 10%, transparent);
}
.nanocell-badge[data-tone="neutral"] {
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.12));
}

.nanocell-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 2px;
}
.nanocell-btn {
  padding: 4px 9px;
  border-radius: var(--dsw-radius-md, 6px);
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.28));
  background: var(--dsw-alias-bg-base, transparent);
  font-size: 11.5px;
  font-weight: 500;
  line-height: 1.3;
}
.nanocell-btn:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(128, 128, 128, 0.1));
}
.nanocell-btn[data-tone="info"] {
  color: var(--dsw-alias-state-business-primary, var(--dsw-alias-link, #3b82f6));
  border-color: color-mix(in srgb, currentColor 30%, transparent);
  background: color-mix(in srgb, currentColor 8%, var(--dsw-alias-bg-base, transparent));
}
.nanocell-btn[data-tone="warn"] {
  color: var(--dsw-alias-state-warn-primary, #d97706);
  border-color: color-mix(in srgb, currentColor 32%, transparent);
  background: color-mix(in srgb, currentColor 8%, var(--dsw-alias-bg-base, transparent));
}
.nanocell-btn[data-tone="error"] {
  color: var(--dsw-alias-state-error-primary, #ef4444);
  border-color: color-mix(in srgb, currentColor 30%, transparent);
  background: color-mix(in srgb, currentColor 7%, var(--dsw-alias-bg-base, transparent));
}

.nanocell-queue-more {
  text-align: center;
  font-size: 11px;
  padding: 4px 8px;
  border-radius: 6px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.08));
}

.nanocell-empty {
  padding: 12px 14px;
  border: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.2));
  border-radius: var(--dsw-radius-md, 8px);
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  font-size: 0.88em;
}
.nanocell-empty small {
  display: block;
  margin-top: 3px;
  color: var(--dsw-alias-label-tertiary, rgba(128, 128, 128, 0.72));
}

.nanocell-error {
  padding: 9px 11px;
  border-radius: var(--dsw-radius-md, 8px);
  border: 1px solid color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 28%, transparent);
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 6%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
  font-size: 0.88em;
}

.nanocell-details {
  border-top: 0.5px solid var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.2));
  padding-top: 10px;
}
.nanocell-details > summary {
  cursor: pointer;
  font-size: 11.5px;
  font-weight: 500;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
  margin-bottom: 8px;
  user-select: none;
}

.nanocell-tab-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
}
.nanocell-tab-chip-label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nanocell-tab-chip-badge {
  flex: none;
  font-size: 10px;
  line-height: 1;
  padding: 2px 5px;
  border-radius: 999px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.nanocell-tab-chip-badge[data-tone="warn"] {
  background: var(--dsw-alias-state-warn-primary, #d97706);
  color: #fff;
}
.nanocell-tab-chip-badge[data-tone="neutral"] {
  background: var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.16));
  color: var(--dsw-alias-label-secondary, inherit);
}

/* Composer dock bar (conversation.input.dock) with inline quick approval */
.nanocell-dock {
  box-sizing: border-box;
  flex: none;
  width: calc(
    100% -
    2 * var(--dsh-composer-side-clearance, 8px) -
    4 * var(--dsh-composer-dock-inset, 8px)
  );
  max-width: calc(
    var(--dsh-composer-card-max-width, 760px) -
    4 * var(--dsh-composer-dock-inset, 8px)
  );
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 7px 12px;
  border: 0.5px solid color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 36%, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24)));
  border-radius: var(--dsw-radius-md, 8px);
  background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 5%, var(--dsw-alias-bg-base, transparent));
  color: var(--dsw-alias-label-primary, inherit);
  font-size: var(--dsh-content-font-size, 12px);
}
.nanocell-dock * { box-sizing: border-box; }
.nanocell-dock-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 160px;
}
.nanocell-dock-icon {
  flex: none;
  color: var(--dsw-alias-state-warn-primary, #d97706);
  display: inline-flex;
}
.nanocell-dock-text {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nanocell-dock-path {
  margin-inline-start: 6px;
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  color: var(--dsw-alias-label-secondary, rgba(128, 128, 128, 0.85));
}
.nanocell-dock-actions {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex: none;
}

/* Inline conversation tool card (tool.call.toolview for nanocell_request_host_access) */
.nanocell-tool-card {
  margin: 6px 0 10px;
  border: 0.5px solid var(--dsw-alias-border-l2, rgba(128, 128, 128, 0.26));
  border-radius: var(--dsw-radius-md, 8px);
  padding: 10px 12px;
  background: var(--dsw-specific-sidebar-fill, var(--dsw-alias-bg-layer-1, rgba(128, 128, 128, 0.05)));
  color: var(--dsw-alias-label-primary, inherit);
  font-size: var(--dsh-content-font-size, 13px);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.nanocell-tool-card[data-pending="true"] {
  border-color: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 38%, var(--dsw-alias-border-l1, rgba(128, 128, 128, 0.24)));
  background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 4%, var(--dsw-alias-bg-base, transparent));
}
`;

let activeStyleRefs = 0;

/**
 * Install Nanocell's stylesheet into `document.head` and return a Cordis-compatible
 * disposer that removes the `<style>` tag when the last owner unloads.
 */
export function installNanocellStyles(): () => void {
  if (typeof document === 'undefined' || !document.head) {
    return () => {};
  }
  activeStyleRefs += 1;
  let styleEl = document.head.querySelector(`style[${STYLE_ELEMENT_ATTR}]`);
  if (!styleEl) {
    styleEl = document.createElement('style');
    styleEl.setAttribute(STYLE_ELEMENT_ATTR, '1');
    styleEl.setAttribute('data-plugin', '@nanocell/dsh-nanocell');
    styleEl.setAttribute('data-plugin-css', 'nanocell-access');
    styleEl.textContent = NANOCELL_DSH_CSS;
    document.head.appendChild(styleEl);
  }
  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    activeStyleRefs = Math.max(0, activeStyleRefs - 1);
    if (activeStyleRefs === 0 && typeof document !== 'undefined' && document.head) {
      document.head.querySelector(`style[${STYLE_ELEMENT_ATTR}]`)?.remove();
    }
  };
}

function ensureNanocellStyles(): void {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.head.querySelector(`style[${STYLE_ELEMENT_ATTR}]`)) return;
  const styleEl = document.createElement('style');
  styleEl.setAttribute(STYLE_ELEMENT_ATTR, '1');
  styleEl.setAttribute('data-plugin', '@nanocell/dsh-nanocell');
  styleEl.setAttribute('data-plugin-css', 'nanocell-access');
  styleEl.textContent = NANOCELL_DSH_CSS;
  document.head.appendChild(styleEl);
}

/** Extract clean display folder basename from a POSIX or Windows host path. */
export function folderDisplayName(rawPath: string): string {
  const trimmed = rawPath.replace(/[\\/]+$/, '');
  if (!trimmed) return rawPath || '/';
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] || trimmed;
}

export interface AccessIconProps {
  size?: number;
  className?: string;
}

/** Compact shield glyph matching DSH `IconProps` (`size`, `className`). */
export function AccessIcon(props: AccessIconProps): ReactElement {
  const size = props?.size ?? 16;
  return createElement(
    'svg',
    {
      width: size,
      height: size,
      className: props?.className,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.25,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', {
      d: 'M8 1.75L13 3.75V7.5C13 10.9 10.75 13.25 8 14.25C5.25 13.25 3 10.9 3 7.5V3.75L8 1.75Z',
    }),
    createElement('path', { d: 'M5.75 8L7.25 9.5L10.25 6.5' })
  );
}

function FolderIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 14,
      height: 14,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.25,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', {
      d: 'M2 4.25A1.25 1.25 0 0 1 3.25 3h3.1l1.35 1.5h5.05A1.25 1.25 0 0 1 14 5.75v6A1.25 1.25 0 0 1 12.75 13h-9.5A1.25 1.25 0 0 1 2 11.75v-7.5Z',
    })
  );
}

function FolderOpenIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 14,
      height: 14,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.25,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', {
      d: 'M2 4.25A1.25 1.25 0 0 1 3.25 3h3.1l1.35 1.5h4.55A1.25 1.25 0 0 1 13.5 5.75V6.5H3.8a1 1 0 0 0-.96.73L2 11.5v-7.25Z',
    }),
    createElement('path', {
      d: 'M2.05 11.75 3.1 7.4A1 1 0 0 1 4.07 6.6h9.68a.75.75 0 0 1 .73.93l-1.08 4.47a1.25 1.25 0 0 1-1.22.95H3.25A1.25 1.25 0 0 1 2.05 11.75Z',
    })
  );
}

function ChevronRightIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 11,
      height: 11,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.6,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', { d: 'M6 4l4 4-4 4' })
  );
}

function RefreshIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 14,
      height: 14,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.35,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', {
      d: 'M13.25 8A5.25 5.25 0 1 1 11.7 4.28L13.25 5.75M13.25 2.75V5.75H10.25',
    })
  );
}

function CloseIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 13,
      height: 13,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.4,
      strokeLinecap: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', { d: 'M4.5 4.5l7 7M11.5 4.5l-7 7' })
  );
}

function CopyIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 13,
      height: 13,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.25,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('rect', { x: 5.5, y: 5.5, width: 8, height: 8, rx: 1.5 }),
    createElement('path', {
      d: 'M10.5 5.5V3.75A1.25 1.25 0 0 0 9.25 2.5h-5A1.25 1.25 0 0 0 3 3.75v5A1.25 1.25 0 0 0 4.25 10H5.5',
    })
  );
}

function OpenSidebarIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 13,
      height: 13,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.35,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', { d: 'M6 4h6v6M12 4L4.5 11.5' })
  );
}

function BrowseSubdirsIcon(): ReactElement {
  return createElement(
    'svg',
    {
      width: 13,
      height: 13,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.3,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': 'true',
    },
    createElement('path', {
      d: 'M2 4.25A1.25 1.25 0 0 1 3.25 3h2.9l1.2 1.35h5.4A1.25 1.25 0 0 1 14 5.6v6.15A1.25 1.25 0 0 1 12.75 13h-9.5A1.25 1.25 0 0 1 2 11.75v-7.5Z',
    }),
    createElement('path', { d: 'M8 7v3.5M6.25 8.75h3.5' })
  );
}

/**
 * Live right-sidebar tab chip & floating panel title (`sidebar.right.pane.tab.title`).
 * Displays pending queue count in amber directly on DSH's right-sidebar tab strip.
 */
export function AccessTabTitle(props: AccessTabTitleProps): ReactElement {
  const { store, sessionId } = props;
  const t = props.t ?? createFallbackTranslate();
  useEffect(() => {
    ensureNanocellStyles();
  }, []);

  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const scoped = filterSnapshotForSession(state.snapshot, sessionId);
  const pendingCount = scoped.pending.length;
  const grantCount = scoped.grants.length;

  return createElement(
    'span',
    {
      className: 'nanocell-tab-chip',
      'data-testid': 'nanocell-tab-title',
      'data-pending-count': pendingCount,
    },
    createElement(AccessIcon, { size: 14 }),
    createElement('span', { className: 'nanocell-tab-chip-label' }, t('title')),
    pendingCount > 0
      ? createElement(
          'span',
          {
            className: 'nanocell-tab-chip-badge',
            'data-tone': 'warn',
            'data-testid': 'nanocell-tab-pending-badge',
          },
          String(pendingCount)
        )
      : grantCount > 0
        ? createElement(
            'span',
            {
              className: 'nanocell-tab-chip-badge',
              'data-tone': 'neutral',
              'data-testid': 'nanocell-tab-grant-badge',
            },
            String(grantCount)
          )
        : null
  );
}

/**
 * Inline approval bar (`conversation.input.dock`) above the chat composer.
 * Visible ONLY when pending Permission Denied requests exist, allowing 1-click RO/RW/Deny
 * right inside the conversation dialog without leaving the chat.
 */
export function AccessDock(props: AccessDockProps): ReactElement | null {
  const { store, sessionId, onDecide, isSidebarOpen, toggleSidebar } = props;
  const t = props.t ?? createFallbackTranslate();
  useEffect(() => {
    ensureNanocellStyles();
  }, []);

  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const scoped = filterSnapshotForSession(state.snapshot, sessionId);
  const count = scoped.pending.length;
  if (count === 0) return null;

  const first = scoped.pending[0]!;
  const busy = state.busyIds.has(first.id);
  const open = isSidebarOpen();
  const label = count === 1 ? t('dockPendingOne') : t('dockPendingMany', { count });

  return createElement(
    'section',
    {
      className: 'nanocell-dock',
      role: 'region',
      'aria-label': t('title'),
      'data-testid': 'nanocell-access-dock',
    },
    createElement(
      'div',
      { className: 'nanocell-dock-left' },
      createElement(
        'span',
        { className: 'nanocell-dock-icon' },
        createElement(AccessIcon, { size: 15 })
      ),
      createElement(
        'span',
        { className: 'nanocell-dock-text', title: first.grantDir },
        createElement('strong', null, label),
        createElement('span', { className: 'nanocell-dock-path' }, first.grantDir)
      )
    ),
    createElement(
      'div',
      { className: 'nanocell-dock-actions' },
      createElement(
        'button',
        {
          type: 'button',
          disabled: busy,
          className: 'nanocell-btn',
          'data-tone': 'info',
          onClick: () => void onDecide(first.id, 'allow-read'),
        },
        t('allowRead')
      ),
      createElement(
        'button',
        {
          type: 'button',
          disabled: busy,
          className: 'nanocell-btn',
          'data-tone': 'warn',
          onClick: () => void onDecide(first.id, 'allow-write'),
        },
        t('allowWrite')
      ),
      createElement(
        'button',
        {
          type: 'button',
          disabled: busy,
          className: 'nanocell-btn',
          'data-tone': 'error',
          onClick: () => void onDecide(first.id, 'deny'),
        },
        t('deny')
      ),
      createElement(
        'button',
        {
          type: 'button',
          className: 'nanocell-btn',
          onClick: () => toggleSidebar(),
        },
        open ? t('dockHide') : t('dockReview')
      )
    )
  );
}

/**
 * Inline conversation tool-call card (`tool.call.toolview` for `nanocell_request_host_access`).
 * Lets the user approve RO / RW or Deny right inside the conversation stream while the tool call
 * is awaiting approval, and collapses into a compact receipt once settled.
 */
export function AccessToolCard(props: AccessToolCardProps): ReactElement {
  const { store, sessionId, phase, block, onDecide, openSidebar } = props;
  const t = props.t ?? createFallbackTranslate();
  useEffect(() => {
    ensureNanocellStyles();
  }, []);

  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const scoped = filterSnapshotForSession(state.snapshot, sessionId);

  const rawArgs = (block?.args ?? block?.input ?? {}) as Partial<{
    path: string;
    access: HostAccessKind;
    reason: string;
  }>;
  const argPath = typeof rawArgs.path === 'string' ? rawArgs.path : undefined;
  const argReason = typeof rawArgs.reason === 'string' ? rawArgs.reason : undefined;

  // Match the live pending request in store (by requestedPath / grantDir or first tool-sourced pending)
  const matchedPending =
    phase !== 'result'
      ? scoped.pending.find(
          (r) =>
            (argPath && (r.requestedPath === argPath || r.grantDir === argPath)) ||
            r.source === 'tool'
        ) ?? scoped.pending[0]
      : undefined;

  const isPending = phase !== 'result' && matchedPending !== undefined;
  const busy = matchedPending ? state.busyIds.has(matchedPending.id) : false;

  const resultText =
    phase === 'result' && Array.isArray(block?.content)
      ? block.content
          .filter((c) => c.type === 'text' && typeof c.text === 'string')
          .map((c) => c.text!)
          .join('\n')
      : '';

  const displayDir = matchedPending?.grantDir ?? argPath ?? '';

  return createElement(
    'section',
    {
      className: 'nanocell-tool-card',
      'data-testid': 'nanocell-tool-card',
      'data-pending': String(isPending),
    },
    createElement(
      'div',
      { className: 'nanocell-row' },
      createElement(
        'span',
        { className: 'nanocell-folder-head' },
        createElement('span', { className: 'nanocell-dock-icon' }, createElement(AccessIcon, { size: 14 })),
        createElement(
          'strong',
          { style: { fontSize: '12.5px', fontWeight: 500 } },
          isPending ? t('toolRequesting') : t('toolResolved')
        ),
        matchedPending
          ? createElement(
              'span',
              {
                className: 'nanocell-badge',
                'data-tone': matchedPending.access === 'write' ? 'warn' : 'info',
              },
              matchedPending.access === 'write' ? t('badgeWrite') : t('badgeRead')
            )
          : phase === 'result'
            ? createElement(
                'span',
                {
                  className: 'nanocell-badge',
                  'data-tone': block?.isError ? 'error' : 'success',
                },
                block?.isError ? t('statusDenied') : t('statusApproved')
              )
            : null
      ),
      createElement(
        'button',
        {
          type: 'button',
          className: 'nanocell-icon-btn',
          title: t('openPanel'),
          'aria-label': t('openPanel'),
          onClick: () => openSidebar(),
        },
        createElement(OpenSidebarIcon)
      )
    ),
    displayDir
      ? createElement(
          'div',
          { className: 'nanocell-path', title: displayDir },
          displayDir
        )
      : null,
    isPending && matchedPending
      ? createElement(
          'div',
          null,
          createElement('div', { className: 'nanocell-reason' }, matchedPending.reason),
          createElement(
            'div',
            { className: 'nanocell-actions', style: { marginTop: '8px' } },
            createElement(
              'button',
              {
                type: 'button',
                disabled: busy,
                className: 'nanocell-btn',
                'data-tone': 'info',
                onClick: () => void onDecide(matchedPending.id, 'allow-read'),
              },
              t('allowReadLong')
            ),
            createElement(
              'button',
              {
                type: 'button',
                disabled: busy,
                className: 'nanocell-btn',
                'data-tone': 'warn',
                onClick: () => void onDecide(matchedPending.id, 'allow-write'),
              },
              t('allowWriteLong')
            ),
            createElement(
              'button',
              {
                type: 'button',
                disabled: busy,
                className: 'nanocell-btn',
                'data-tone': 'error',
                onClick: () => void onDecide(matchedPending.id, 'deny'),
              },
              t('deny')
            )
          )
        )
      : resultText
        ? createElement('div', { className: 'nanocell-meta' }, resultText)
        : argReason
          ? createElement('div', { className: 'nanocell-meta' }, argReason)
          : null
  );
}

/**
 * DSH right-sidebar Panel (`sidebar.right.pane.tab`):
 * 1. Top-5 Permission Denied Queue with 1-click RO / RW / Deny approval
 * 2. Unified Accessible Folders list:
 *    - Dynamic session grants with silky sliding `[ RO ⇄ RW ]` toggle pill + `×` remove
 *    - Default sandbox mounts (workspace, `.dsh`, extra mounts, `/tmp`, `/host` browse)
 * 3. Collapsible Recent History
 */
export function AccessPanel(props: AccessPanelProps): ReactElement {
  const {
    store,
    sessionId,
    useTabInfo,
    onDecide,
    onSetGrant,
    onRevoke,
    onListSubdirs,
    onRefresh,
  } = props;
  const t = props.t ?? createFallbackTranslate();
  const effectiveSessionId = sessionId ?? '__default__';
  const fetchSubdirs =
    onListSubdirs ??
    ((dir: string, opts?: { force?: boolean; includeHidden?: boolean }) =>
      store.listSubdirs(dir, opts));

  useEffect(() => {
    ensureNanocellStyles();
  }, []);

  const tabInfo = useTabInfo ? useTabInfo() : undefined;
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const scoped = filterSnapshotForSession(state.snapshot, sessionId);
  const { pending, grants, history } = scoped;
  const mounts = state.mounts;

  const visibleQueue = pending.slice(0, MAX_VISIBLE_QUEUE_ITEMS);
  const overflowCount = Math.max(0, pending.length - MAX_VISIBLE_QUEUE_ITEMS);

  // Per-node tree collapse state (active parents default expanded),
  // per-node subdirectory browse state (leaf/host folders default collapsed),
  // and per-chain middle-segment expand state.
  const [collapsedFolders, setCollapsedFolders] = useState<ReadonlySet<string>>(() => new Set());
  const [expandedSubdirDirs, setExpandedSubdirDirs] = useState<ReadonlySet<string>>(() => new Set());
  const [showHiddenFolders, setShowHiddenFolders] = useState(false);
  const [expandedChains, setExpandedChains] = useState<ReadonlySet<string>>(() => new Set());
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [copyNonce, setCopyNonce] = useState(0);
  const copyResetRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (copyResetRef.current !== null) clearTimeout(copyResetRef.current);
    },
    []
  );

  // Only feed browsed subdirectory entries for currently-expanded folders into the compact tree
  const activeBrowsedSubdirs = useMemo(() => {
    if (expandedSubdirDirs.size === 0) return undefined;
    const map: Record<string, readonly HostSubdirEntry[]> = {};
    for (const hostKey of expandedSubdirDirs) {
      const entry = state.subdirs[hostKey];
      if (entry && entry.entries.length > 0) {
        map[hostKey] = entry.entries;
      }
    }
    return map;
  }, [expandedSubdirDirs, state.subdirs]);

  const folderTree = useMemo(
    () => buildCompactFolderTree(grants, mounts, activeBrowsedSubdirs),
    [grants, mounts, activeBrowsedSubdirs]
  );

  const openSubdirs = (hostPath: string, force = false): void => {
    const key = normalizePathSlashes(hostPath);
    setCollapsedFolders((prev) => {
      if (!prev.has(hostPath) && !prev.has(key)) return prev;
      const next = new Set(prev);
      next.delete(hostPath);
      next.delete(key);
      return next;
    });
    setExpandedSubdirDirs((prev) => {
      if (prev.has(key)) return prev;
      const next = new Set(prev);
      next.add(key);
      return next;
    });
    void fetchSubdirs(hostPath, { force, includeHidden: showHiddenFolders });
  };

  const toggleNodeExpanded = (node: CompactFolderNode): void => {
    const hostKey = node.hostPath ? normalizePathSlashes(node.hostPath) : undefined;
    const hasActiveChildren = node.children.some((c) => !c.browsed || c.activeCount > 0);
    const isBrowsing = hostKey !== undefined && expandedSubdirDirs.has(hostKey);
    const currentlyExpanded =
      (hasActiveChildren && !collapsedFolders.has(node.id)) || isBrowsing;

    if (currentlyExpanded) {
      if (hasActiveChildren) {
        setCollapsedFolders((prev) => {
          const next = new Set(prev);
          next.add(node.id);
          return next;
        });
      }
      if (hostKey && isBrowsing) {
        setExpandedSubdirDirs((prev) => {
          const next = new Set(prev);
          next.delete(hostKey);
          return next;
        });
      }
      return;
    }

    // Expanding: clear collapsed marker, and if the node has no active children yet,
    // lazily fetch its real host subdirectories.
    setCollapsedFolders((prev) => {
      if (!prev.has(node.id)) return prev;
      const next = new Set(prev);
      next.delete(node.id);
      return next;
    });
    if (!hasActiveChildren && node.hostPath && !node.denied) {
      openSubdirs(node.hostPath);
    }
  };

  const toggleShowHiddenFolders = (): void => {
    const nextHidden = !showHiddenFolders;
    setShowHiddenFolders(nextHidden);
    for (const hostKey of expandedSubdirDirs) {
      void fetchSubdirs(hostKey, { force: true, includeHidden: nextHidden });
    }
  };

  const handleRefreshAll = async (): Promise<void> => {
    await onRefresh();
    if (expandedSubdirDirs.size > 0) {
      await Promise.all(
        Array.from(expandedSubdirDirs).map((hostKey) =>
          fetchSubdirs(hostKey, { force: true, includeHidden: showHiddenFolders })
        )
      );
    }
  };

  const toggleChainExpanded = (nodeId: string) => {
    setExpandedChains((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) {
        next.delete(nodeId);
      } else {
        next.add(nodeId);
      }
      return next;
    });
  };

  const copyPath = (path: string): void => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
    void navigator.clipboard.writeText(path).then(
      () => {
        setCopiedPath(path);
        setCopyNonce((value) => value + 1);
        if (copyResetRef.current !== null) clearTimeout(copyResetRef.current);
        copyResetRef.current = setTimeout(() => {
          copyResetRef.current = null;
          setCopiedPath(null);
        }, 1000);
      },
      () => {
        // Clipboard access can be denied by the host page; leave the UI unchanged.
      }
    );
  };

  const copyPathProps = (fullPath: string) => {
    return {
      className: 'nanocell-tree-segments nanocell-copyable-path',
      title: `${t('copyPath')} · ${fullPath}`,
      role: 'button' as const,
      tabIndex: 0,
      'aria-label': `${t('copyPath')}: ${fullPath}`,
      onClick: (ev: { stopPropagation(): void }) => {
        ev.stopPropagation();
        copyPath(fullPath);
      },
      onKeyDown: (ev: {
        key: string;
        preventDefault(): void;
        stopPropagation(): void;
      }) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          ev.stopPropagation();
          copyPath(fullPath);
        }
      },
    };
  };

  const renderCopyOk = (fullPath: string) =>
    copiedPath === fullPath
      ? createElement(
          'span',
          {
            key: `copy-ok-${copyNonce}`,
            className: 'nanocell-copy-ok',
            role: 'status',
            'aria-label': t('pathCopied'),
          },
          createElement(CopyIcon)
        )
      : null;

  // Bind DSH's native right-sidebar tab refresh command & shortcut
  const refreshRef = useRef(onRefresh);
  refreshRef.current = onRefresh;
  const tabActions = tabInfo?.tab?.actions;
  useEffect(() => {
    if (!tabActions?.bindCommands) return;
    return tabActions.bindCommands({
      refresh: () => {
        void refreshRef.current();
      },
    });
  }, [tabActions]);

  // Refresh immediately when this right-sidebar tab becomes visible
  const visible = tabInfo?.tab?.visible;
  const prevVisibleRef = useRef<boolean | undefined>(visible);
  useEffect(() => {
    if (visible === true && prevVisibleRef.current !== true) {
      void refreshRef.current();
    }
    prevVisibleRef.current = visible;
  }, [visible]);

  const mountKindLabel = (kind: AccessibleMountInfo['kind']): string => {
    switch (kind) {
      case 'workspace':
        return t('mountWorkspace');
      case 'dsh-home':
        return t('mountDshHome');
      case 'tmp':
        return t('mountTmp');
      case 'host-root':
        return t('mountHostBrowse');
      default:
        return t('mountExtra');
    }
  };

  const formatStatus = (status: HostAccessRequest['status']): { label: string; tone: string } => {
    switch (status) {
      case 'approved':
        return { label: t('statusApproved'), tone: 'success' };
      case 'denied':
        return { label: t('statusDenied'), tone: 'error' };
      case 'cancelled':
        return { label: t('statusCancelled'), tone: 'neutral' };
      default:
        return { label: t('statusPending'), tone: 'warn' };
    }
  };

  const renderQueueCard = (req: HostAccessRequest) => {
    const busy = state.busyIds.has(req.id);
    const promoted = req.requestedPath !== req.grantDir;
    const folderName = folderDisplayName(req.grantDir);
    return createElement(
      'div',
      {
        key: req.id,
        className: 'nanocell-card',
        'data-tone': 'warn',
        'data-testid': `pending-${req.id}`,
      },
      createElement(
        'div',
        { className: 'nanocell-row' },
        createElement(
          'div',
          { className: 'nanocell-folder-head' },
          createElement('span', { className: 'nanocell-folder-icon' }, createElement(FolderIcon)),
          createElement('span', { className: 'nanocell-folder-name', title: req.grantDir }, folderName),
          createElement(
            'span',
            {
              className: 'nanocell-badge',
              'data-tone': req.access === 'write' ? 'warn' : 'info',
            },
            req.access === 'write' ? t('badgeWrite') : t('badgeRead')
          )
        ),
        createElement('span', { className: 'nanocell-meta' }, t('sourceVia', { source: req.source }))
      ),
      createElement('div', { className: 'nanocell-path', title: req.grantDir }, req.grantDir),
      promoted
        ? createElement(
            'div',
            { className: 'nanocell-meta', title: req.requestedPath },
            t('promotedFrom', { path: req.requestedPath })
          )
        : null,
      createElement('div', { className: 'nanocell-reason' }, req.reason),
      createElement(
        'div',
        { className: 'nanocell-actions' },
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            className: 'nanocell-btn',
            'data-tone': 'info',
            onClick: () => void onDecide(req.id, 'allow-read'),
          },
          t('allowReadLong')
        ),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            className: 'nanocell-btn',
            'data-tone': 'warn',
            onClick: () => void onDecide(req.id, 'allow-write'),
          },
          t('allowWriteLong')
        ),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            className: 'nanocell-btn',
            'data-tone': 'error',
            onClick: () => void onDecide(req.id, 'deny'),
          },
          t('deny')
        )
      )
    );
  };

  const renderGrantControls = (grant: HostAccessGrant, label: string) => {
    const busyKey = `${grant.sessionId}:${grant.grantDir}`;
    const busy = state.busyIds.has(busyKey);
    return createElement(
      'div',
      { className: 'nanocell-folder-controls' },
      createElement(
        'div',
        {
          className: 'nanocell-seg',
          role: 'group',
          'aria-label': label,
          'data-value': grant.access,
          'data-testid': `seg-${grant.grantDir}`,
        },
        createElement('span', { className: 'nanocell-seg-thumb', 'aria-hidden': 'true' }),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            'data-opt': 'read',
            'aria-pressed': grant.access === 'read',
            onClick: (ev: { stopPropagation(): void }) => {
              ev.stopPropagation();
              if (grant.access !== 'read') {
                void onSetGrant(grant.sessionId, grant.grantDir, 'read');
              }
            },
          },
          t('badgeRo')
        ),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            'data-opt': 'write',
            'aria-pressed': grant.access === 'write',
            onClick: (ev: { stopPropagation(): void }) => {
              ev.stopPropagation();
              if (grant.access !== 'write') {
                void onSetGrant(grant.sessionId, grant.grantDir, 'write');
              }
            },
          },
          t('badgeRw')
        )
      ),
      createElement(
        'button',
        {
          type: 'button',
          disabled: busy,
          className: 'nanocell-icon-btn',
          'data-tone': 'error',
          title: t('removeGrant'),
          'aria-label': t('removeGrant'),
          onClick: (ev: { stopPropagation(): void }) => {
            ev.stopPropagation();
            void onRevoke(grant.sessionId, grant.grantDir);
          },
        },
        createElement(CloseIcon)
      )
    );
  };

  const renderMountBadge = (mount: AccessibleMountInfo) => {
    const badgeLabel =
      mount.access === 'rw'
        ? t('badgeRw')
        : mount.access === 'ro'
          ? t('badgeRo')
          : t('badgeList');
    const badgeTone =
      mount.access === 'rw' ? 'warn' : mount.access === 'ro' ? 'success' : 'neutral';
    return createElement(
      'div',
      { className: 'nanocell-folder-controls' },
      createElement(
        'span',
        { className: 'nanocell-badge', 'data-tone': badgeTone },
        badgeLabel
      )
    );
  };

  const renderBrowseSubdirControls = (hostPath: string, folderLabel: string) => {
    const busyKey = `${effectiveSessionId}:${hostPath}`;
    const busy = state.busyIds.has(busyKey);
    return createElement(
      'div',
      { className: 'nanocell-folder-controls' },
      createElement(
        'div',
        {
          className: 'nanocell-seg',
          role: 'group',
          'aria-label': t('grantSubdirLabel', { folder: folderLabel }),
          'data-value': 'none',
          'data-testid': `seg-browsed-${hostPath}`,
        },
        createElement('span', { className: 'nanocell-seg-thumb', 'aria-hidden': 'true' }),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            'data-opt': 'read',
            'aria-pressed': false,
            onClick: (ev: { stopPropagation(): void }) => {
              ev.stopPropagation();
              void onSetGrant(effectiveSessionId, hostPath, 'read');
            },
          },
          t('badgeRo')
        ),
        createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            'data-opt': 'write',
            'aria-pressed': false,
            onClick: (ev: { stopPropagation(): void }) => {
              ev.stopPropagation();
              void onSetGrant(effectiveSessionId, hostPath, 'write');
            },
          },
          t('badgeRw')
        )
      )
    );
  };

  const renderCompactPath = (node: CompactFolderNode) => {
    const isChainExpanded = expandedChains.has(node.id);
    const display = formatCompactSegments(node.segments, { expanded: isChainExpanded });
    const parts: ReactElement[] = [];

    const appendSeg = (text: string, key: string, isLeaf: boolean) => {
      parts.push(
        createElement(
          'span',
          {
            key,
            className: 'nanocell-tree-seg',
            'data-leaf': isLeaf ? 'true' : undefined,
          },
          text
        )
      );
    };

    const appendSep = (key: string) => {
      parts.push(
        createElement('span', { key, className: 'nanocell-tree-sep', 'aria-hidden': 'true' }, '/')
      );
    };

    if (display.collapsed) {
      display.head.forEach((seg, idx) => {
        if (idx > 0) appendSep(`hsep-${idx}`);
        appendSeg(seg, `h-${idx}`, false);
      });
      appendSep('esep-l');
      parts.push(
        createElement(
          'button',
          {
            key: 'ellipsis',
            type: 'button',
            className: 'nanocell-tree-ellipsis',
            title: t('expandPath', {
              count: display.hidden.length,
              segments: display.hidden.join(' / '),
            }),
            onClick: (ev: { stopPropagation(): void }) => {
              ev.stopPropagation();
              toggleChainExpanded(node.id);
            },
          },
          `…${display.hidden.length > 1 ? display.hidden.length : ''}`
        )
      );
      appendSep('esep-r');
      display.tail.forEach((seg, idx) => {
        if (idx > 0) appendSep(`tsep-${idx}`);
        appendSeg(seg, `t-${idx}`, idx === display.tail.length - 1);
      });
    } else {
      display.head.forEach((seg, idx) => {
        if (idx > 0) appendSep(`sep-${idx}`);
        appendSeg(seg, `s-${idx}`, idx === display.head.length - 1);
      });
      // When user manually expanded a deep chain, offer a subtle collapse pill
      if (isChainExpanded && node.segments.length >= 4) {
        parts.push(
          createElement(
            'button',
            {
              key: 'collapse-chain',
              type: 'button',
              className: 'nanocell-tree-ellipsis',
              title: t('collapsePath'),
              onClick: (ev: { stopPropagation(): void }) => {
                ev.stopPropagation();
                toggleChainExpanded(node.id);
              },
            },
            '‹'
          )
        );
      }
    }

    const copyable = Boolean(node.grant || node.mount || node.browsed);
    const pathProps = copyable
      ? copyPathProps(node.fullPath)
      : { className: 'nanocell-tree-segments', title: node.fullPath };
    return createElement(
      'span',
      pathProps,
      ...parts,
      copyable ? renderCopyOk(node.fullPath) : null,
      node.mount
        ? createElement('span', { key: 'mtag', className: 'nanocell-folder-tag' }, mountKindLabel(node.mount.kind))
        : null
    );
  };

  const renderTreeNode = (node: CompactFolderNode): ReactElement => {
    const hostKey = node.hostPath ? normalizePathSlashes(node.hostPath) : undefined;
    const subdirState = hostKey ? state.subdirs[hostKey] : undefined;
    const isBrowsing = hostKey !== undefined && expandedSubdirDirs.has(hostKey);
    const hasActiveChildren = node.children.some((c) => !c.browsed || c.activeCount > 0);
    const canBrowseHost = Boolean(node.hostPath) && !node.denied && node.hasHostSubdirs !== false;
    const canExpand = hasActiveChildren || canBrowseHost;
    const isExpanded =
      (hasActiveChildren && !collapsedFolders.has(node.id)) || isBrowsing;
    const isPureGroup = !node.grant && !node.mount && !node.browsed;
    const folderLabel = node.segments[node.segments.length - 1] ?? folderDisplayName(node.fullPath);

    const showBrowseButton =
      Boolean(node.hostPath) &&
      !node.denied &&
      hasActiveChildren &&
      !isBrowsing;

    const renderBrowseBtn = () =>
      showBrowseButton && node.hostPath
        ? createElement(
            'button',
            {
              type: 'button',
              className: 'nanocell-icon-btn nanocell-tree-browse-btn',
              title: t('browseSubdirs'),
              'aria-label': t('browseSubdirs'),
              'data-testid': `browse-${node.hostPath}`,
              onClick: (ev: { stopPropagation(): void }) => {
                ev.stopPropagation();
                openSubdirs(node.hostPath!);
              },
            },
            createElement(BrowseSubdirsIcon)
          )
        : null;

    const rightControls = node.grant
      ? createElement(
          'div',
          { className: 'nanocell-folder-controls' },
          renderBrowseBtn(),
          renderGrantControls(node.grant, folderLabel)
        )
      : node.mount
        ? createElement(
            'div',
            { className: 'nanocell-folder-controls' },
            renderBrowseBtn(),
            renderMountBadge(node.mount)
          )
        : node.denied
          ? createElement(
              'div',
              { className: 'nanocell-folder-controls' },
              createElement(
                'span',
                { className: 'nanocell-badge', 'data-tone': 'error' },
                t('badgeDeny')
              )
            )
          : node.browsed && node.hostPath
            ? renderBrowseSubdirControls(node.hostPath, folderLabel)
            : createElement(
                'div',
                { className: 'nanocell-folder-controls' },
                renderBrowseBtn(),
                createElement(
                  'span',
                  { className: 'nanocell-tree-group-count' },
                  String(node.activeCount)
                )
              );

    return createElement(
      'div',
      {
        key: node.id,
        className: 'nanocell-tree-branch',
        role: 'treeitem',
        'aria-expanded': canExpand ? isExpanded : undefined,
        'data-testid': node.grant
          ? `grant-${node.grant.grantDir}`
          : node.mount
            ? `mount-${node.mount.kind}`
            : node.browsed && node.hostPath
              ? `subdir-${node.hostPath}`
              : `group-${node.id}`,
      },
      createElement(
        'div',
        {
          className: 'nanocell-tree-row',
          'data-group': isPureGroup ? 'true' : undefined,
          'data-browsed': node.browsed ? 'true' : undefined,
          'data-denied': node.denied ? 'true' : undefined,
          onClick: isPureGroup && canExpand ? () => toggleNodeExpanded(node) : undefined,
        },
        createElement(
          'div',
          { className: 'nanocell-tree-main' },
          canExpand
            ? createElement(
                'button',
                {
                  type: 'button',
                  className: 'nanocell-tree-chevron',
                  'data-expanded': isExpanded ? 'true' : 'false',
                  title: isExpanded ? t('collapseFolder') : t('expandFolder'),
                  'aria-label': isExpanded ? t('collapseFolder') : t('expandFolder'),
                  onClick: (ev: { stopPropagation(): void }) => {
                    ev.stopPropagation();
                    toggleNodeExpanded(node);
                  },
                },
                createElement(ChevronRightIcon)
              )
            : createElement('span', { className: 'nanocell-tree-spacer', 'aria-hidden': 'true' }),
          createElement(
            'span',
            { className: 'nanocell-folder-icon' },
            createElement(isExpanded ? FolderOpenIcon : FolderIcon)
          ),
          renderCompactPath(node)
        ),
        rightControls
      ),
      isExpanded
        ? createElement(
            'div',
            { className: 'nanocell-tree-children', role: 'group' },
            ...node.children.map(renderTreeNode),
            isBrowsing && subdirState?.status === 'loading'
              ? createElement(
                  'div',
                  { className: 'nanocell-tree-note', 'data-testid': `subdirs-loading-${hostKey}` },
                  t('loadingSubdirs')
                )
              : null,
            isBrowsing && subdirState?.status === 'error'
              ? createElement(
                  'div',
                  {
                    className: 'nanocell-tree-note',
                    'data-tone': 'error',
                    'data-testid': `subdirs-error-${hostKey}`,
                  },
                  createElement('span', null, subdirState.error || t('subdirsError')),
                  node.hostPath
                    ? createElement(
                        'button',
                        {
                          type: 'button',
                          className: 'nanocell-btn',
                          onClick: () => openSubdirs(node.hostPath!, true),
                        },
                        t('retrySubdirs')
                      )
                    : null
                )
              : null,
            isBrowsing &&
              subdirState?.status === 'ready' &&
              node.children.length === 0
              ? createElement(
                  'div',
                  { className: 'nanocell-tree-note', 'data-testid': `subdirs-empty-${hostKey}` },
                  t('emptySubdirs')
                )
              : null,
            isBrowsing && subdirState?.status === 'ready' && subdirState.truncated
              ? createElement(
                  'div',
                  { className: 'nanocell-tree-note' },
                  t('subdirsTruncated', { count: subdirState.entries.length })
                )
              : null
          )
        : null
    );
  };

  const renderVirtualMountRow = (mount: AccessibleMountInfo) => {
    const rawDisplay = mount.guestPath;
    return createElement(
      'div',
      {
        key: `${mount.kind}:${rawDisplay}`,
        className: 'nanocell-tree-row',
        'data-testid': `mount-${mount.kind}`,
      },
      createElement(
        'div',
        { className: 'nanocell-tree-main' },
        createElement('span', { className: 'nanocell-tree-spacer', 'aria-hidden': 'true' }),
        createElement('span', { className: 'nanocell-folder-icon' }, createElement(FolderIcon)),
        createElement(
          'span',
          copyPathProps(rawDisplay),
          createElement('span', { className: 'nanocell-tree-seg', 'data-leaf': 'true' }, rawDisplay),
          renderCopyOk(rawDisplay),
          createElement('span', { className: 'nanocell-folder-tag' }, mountKindLabel(mount.kind))
        )
      ),
      renderMountBadge(mount)
    );
  };

  const totalFoldersCount = grants.length + mounts.length;

  return createElement(
    'div',
    {
      className: 'nanocell-access',
      'data-testid': 'nanocell-access-panel',
      'data-sidebar-expanded':
        tabInfo?.sidebar?.expanded !== undefined ? String(tabInfo.sidebar.expanded) : undefined,
      'data-sidebar-fullscreen':
        tabInfo?.sidebar?.fullscreen !== undefined ? String(tabInfo.sidebar.fullscreen) : undefined,
      'data-floating':
        tabInfo?.panel?.isFloating !== undefined ? String(tabInfo.panel.isFloating) : undefined,
      'data-tab-visible': visible !== undefined ? String(visible) : undefined,
    },
    createElement(
      'div',
      { className: 'nanocell-access-scroll' },
      createElement(
        'header',
        { className: 'nanocell-panel-header' },
        createElement(
          'span',
          null,
          createElement(
            'span',
            { className: 'nanocell-folder-head' },
            createElement('strong', null, t('title')),
            state.mode
              ? createElement(
                  'span',
                  {
                    className: 'nanocell-badge',
                    'data-testid': 'nanocell-sandbox-mode',
                    'data-tone':
                      state.mode === 'danger-full-access'
                        ? 'warn'
                        : state.mode === 'read-only'
                          ? 'neutral'
                          : 'info',
                  },
                  state.mode === 'danger-full-access'
                    ? t('modeFullAccess')
                    : state.mode === 'read-only'
                      ? t('modeReadOnly')
                      : t('modeWorkspaceWrite')
                )
              : null
          ),
          createElement('small', null, t(subtitleKeyForMode(state.mode)))
        ),
        createElement(
          'button',
          {
            type: 'button',
            className: 'nanocell-icon-btn',
            title: t('refresh'),
            'aria-label': t('refresh'),
            onClick: () => void handleRefreshAll(),
          },
          createElement(RefreshIcon)
        )
      ),
      state.error ? createElement('div', { className: 'nanocell-error' }, state.error) : null,

      // 1. Permission Denied Queue (top 5)
      createElement(
        'section',
        { className: 'nanocell-section', 'data-testid': 'nanocell-denied-queue' },
        createElement(
          'div',
          { className: 'nanocell-section-header' },
          createElement(
            'span',
            { className: 'nanocell-section-title' },
            t('queueTitle'),
            createElement(
              'span',
              {
                className: 'nanocell-count-pill',
                'data-tone': pending.length > 0 ? 'warn' : undefined,
              },
              String(pending.length)
            )
          )
        ),
        visibleQueue.length === 0
          ? createElement(
              'div',
              { className: 'nanocell-empty', 'data-testid': 'nanocell-empty-pending' },
              t('emptyPending'),
              createElement('small', null, t('emptyPendingHint'))
            )
          : createElement(
              'div',
              { className: 'nanocell-list' },
              ...visibleQueue.map(renderQueueCard),
              overflowCount > 0
                ? createElement(
                    'div',
                    { className: 'nanocell-queue-more', 'data-testid': 'nanocell-queue-overflow' },
                    t('queueMore', { count: overflowCount })
                  )
                : null
            )
      ),

      // 2. Unified Compact Folder Tree (dynamic session grants + default mounts in one folder-only tree)
      createElement(
        'section',
        { className: 'nanocell-section', 'data-testid': 'nanocell-accessible-folders' },
        createElement(
          'div',
          { className: 'nanocell-section-header' },
          createElement(
            'span',
            { className: 'nanocell-section-title' },
            t('foldersTitle'),
            createElement('span', { className: 'nanocell-count-pill' }, String(totalFoldersCount))
          ),
          folderTree.roots.length > 0
            ? createElement(
                'button',
                {
                  type: 'button',
                  className: 'nanocell-section-toggle',
                  'aria-pressed': showHiddenFolders,
                  'data-testid': 'nanocell-toggle-hidden-folders',
                  onClick: toggleShowHiddenFolders,
                },
                showHiddenFolders ? t('hideHiddenFolders') : t('showHiddenFolders')
              )
            : null
        ),
        totalFoldersCount === 0
          ? createElement('div', { className: 'nanocell-empty' }, t('emptyGrants'))
          : createElement(
              'div',
              { className: 'nanocell-tree-box' },
              folderTree.roots.length > 0
                ? createElement(
                    'div',
                    {
                      className: 'nanocell-tree',
                      role: 'tree',
                      'aria-label': t('foldersTitle'),
                      'data-testid': 'nanocell-folder-tree',
                    },
                    ...folderTree.roots.map(renderTreeNode)
                  )
                : null,
              folderTree.virtualMounts.length > 0
                ? createElement(
                    'div',
                    { className: 'nanocell-tree-virtual', 'data-testid': 'nanocell-virtual-scopes' },
                    createElement('div', { className: 'nanocell-tree-virtual-label' }, t('virtualScopes')),
                    ...folderTree.virtualMounts.map(renderVirtualMountRow)
                  )
                : null
            )
      ),

      // 3. Collapsible Recent History
      history.length > 0
        ? createElement(
            'details',
            { className: 'nanocell-details', 'data-testid': 'nanocell-history-details' },
            createElement('summary', null, t('historyToggle', { count: history.length })),
            createElement(
              'div',
              { className: 'nanocell-list' },
              ...history.slice(0, 15).map((item) => {
                const st = formatStatus(item.status);
                return createElement(
                  'div',
                  { key: item.id, className: 'nanocell-card', 'data-testid': `history-${item.id}` },
                  createElement(
                    'div',
                    { className: 'nanocell-row' },
                    createElement(
                      'span',
                      { className: 'nanocell-badge', 'data-tone': st.tone },
                      st.label
                    ),
                    createElement(
                      'span',
                      { className: 'nanocell-meta' },
                      item.grantedAccess
                        ? t('grantedAccess', {
                            access:
                              item.grantedAccess === 'write' ? t('badgeRw') : t('badgeRo'),
                          })
                        : item.access === 'write'
                          ? t('badgeWrite')
                          : t('badgeRead')
                    )
                  ),
                  createElement(
                    'div',
                    { className: 'nanocell-path', title: item.grantDir },
                    item.grantDir
                  )
                );
              })
            )
          )
        : null
    )
  );
}
