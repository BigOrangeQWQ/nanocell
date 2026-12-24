import type { Context } from '@deepseek-ai/cordis';
import {
  createFallbackTranslate,
  dictionaries,
  type NanocellDictionary,
  type NanocellLocaleKey,
  type NanocellTranslate,
} from './locales.js';
import {
  AccessDock,
  AccessIcon,
  AccessPanel,
  AccessTabTitle,
  AccessToolCard,
  MAX_VISIBLE_QUEUE_ITEMS,
  NANOCELL_DSH_CSS,
  folderDisplayName,
  installNanocellStyles,
  type AccessDockProps,
  type AccessIconProps,
  type AccessPanelProps,
  type AccessTabTitleProps,
  type AccessToolCardProps,
  type SidebarRightTabInfoLike,
} from './panel.js';
import {
  AccessClientStore,
  filterSnapshotForSession,
  type AccessClientState,
  type ClientRpcConnection,
} from './store.js';
import {
  NANOCELL_TOOLBOXES_CSS,
  ToolboxesSettingsIcon,
  ToolboxesSettingsSection,
  formatToolboxBytes,
  installNanocellToolboxesStyles,
  pickBilingualText,
  type ToolboxesSettingsIconProps,
  type ToolboxesSettingsSectionProps,
} from './toolboxes-settings.js';
import {
  ToolboxesClientStore,
  type ToolboxesClientState,
} from './toolboxes-store.js';

export {
  buildCompactFolderTree,
  compactSegmentName,
  formatCompactSegments,
  normalizePathSlashes,
  type CompactFolderNode,
  type CompactFolderTreeResult,
  type CompactPathDisplay,
} from './folder-tree.js';
export {
  AccessClientStore,
  filterSnapshotForSession,
  type AccessClientState,
  type ClientRpcConnection,
  type SubdirBrowseState,
} from './store.js';
export {
  AccessDock,
  AccessIcon,
  AccessPanel,
  AccessTabTitle,
  AccessToolCard,
  MAX_VISIBLE_QUEUE_ITEMS,
  NANOCELL_DSH_CSS,
  folderDisplayName,
  installNanocellStyles,
  type AccessDockProps,
  type AccessIconProps,
  type AccessPanelProps,
  type AccessTabTitleProps,
  type AccessToolCardProps,
  type SidebarRightTabInfoLike,
} from './panel.js';
export {
  createFallbackTranslate,
  dictionaries,
  en as enLocale,
  zh as zhLocale,
  type NanocellDictionary,
  type NanocellLocaleKey,
  type NanocellTranslate,
} from './locales.js';

export {
  NANOCELL_TOOLBOXES_CSS,
  ToolboxesSettingsIcon,
  ToolboxesSettingsSection,
  formatToolboxBytes,
  installNanocellToolboxesStyles,
  pickBilingualText,
  type ToolboxesSettingsIconProps,
  type ToolboxesSettingsSectionProps,
} from './toolboxes-settings.js';
export {
  ToolboxesClientStore,
  type ToolboxesClientState,
} from './toolboxes-store.js';

export const NANOCELL_PANEL_ID = '@nanocell/dsh-nanocell';
export const NANOCELL_PANEL_KIND = 'nanocell-access';
export const NANOCELL_PLUGIN_CONFIG_SLOT = 'plugins.bundle.config';
/** @deprecated Legacy global `settings.section` id retained for backwards compatibility. */
export const NANOCELL_TOOLBOXES_SECTION_ID = 'nanocell-toolboxes';
export const NANOCELL_LOCALE_NS = 'nanocell';
export const NANOCELL_REQUEST_TOOL_NAME = 'nanocell_request_host_access';
export const name = 'dsh-nanocell-client';

// Leave the conversation visible when auto-opening the sidebar would take over a narrow window.
const SIDEBAR_AUTO_OPEN_QUERY = '(width > 768px)';

/** Client services required to mount the Nanocell Host Access panel in DSH Web UI. */
export const inject = [
  'slots',
  'locale',
  'sidebarRightTabs',
  'sidebarRight',
  'connection',
];

interface LocaleServiceLike {
  register(
    namespace: string,
    dicts: Record<string, Record<string, string>>
  ): () => void;
  bind(namespace: string): (key: string, params?: Record<string, string | number>) => string;
}

interface SidebarRightLike {
  readonly mounted: {
    getSnapshot(): string | undefined;
    subscribe(listener: () => void): () => void;
  };
  isExpanded(): boolean;
  toggleExpanded?(): void;
  active(): { kind?: string } | undefined;
  openTabIn(sessionId: string, kind: string): void;
}

interface SidebarRightTabsLike {
  register(tab: {
    id: string;
    kind: string;
    priority: string;
    keepMounted?: boolean;
    title: (address?: string) => string;
    guide?: Array<{
      id: string;
      order: number;
      title: () => string;
      description?: () => string;
      icon?: typeof AccessIcon;
    }>;
  }): () => void;
}

interface SlotsLike {
  inject(name: string, callback: () => () => void): () => void;
  register<TProps>(
    meta: {
      name: string;
      key?: string;
      id?: string;
      order?: number;
      label?: () => string;
      locale?: string;
      inject?: (sessionId?: string) => TProps;
    },
    component: unknown
  ): () => void;
}

function shouldAutoOpenSidebar(): boolean {
  if (typeof matchMedia !== 'function') {
    return true;
  }
  try {
    return matchMedia(SIDEBAR_AUTO_OPEN_QUERY).matches;
  } catch {
    return true;
  }
}

/**
 * Register Nanocell's Host Access integration with DSH's right sidebar & conversation dialog:
 * - `ctx.locale`: bilingual (`en` / `zh`) UI labels synchronized with DSH language switching
 * - `ctx.sidebarRightTabs`: persistent (`keepMounted: true`) right-sidebar tab + guide card
 * - `sidebar.right.pane.tab.title`: live tab chip & floating header with pending/grant count badge
 * - `sidebar.right.pane.tab`: top-5 Permission Denied Queue + Accessible Folders with sliding RO/RW toggle
 * - `tool.call.toolview`: inline conversation approval card for `nanocell_request_host_access`
 * - `conversation.input.dock`: inline quick-approve bar above the composer (hidden when 0 pending)
 */
export function apply(ctx: Context): void {
  const connection = ctx.get('connection') as ClientRpcConnection | undefined;
  const sidebar = ctx.get('sidebarRight') as SidebarRightLike | undefined;
  const sidebarTabs = ctx.get('sidebarRightTabs') as SidebarRightTabsLike | undefined;
  const slots = ctx.get('slots') as SlotsLike | undefined;
  if (!connection || !sidebar || !sidebarTabs || !slots) {
    return;
  }

  // Own injected <style> tags under this Cordis fiber so disable/reload removes them from document.head
  ctx.effect(() => installNanocellStyles(), 'nanocell:styles');
  ctx.effect(() => installNanocellToolboxesStyles(), 'nanocell:toolboxes-styles');

  // Register bilingual dictionaries into DSH's locale service when available
  const localeService = ctx.get('locale') as LocaleServiceLike | undefined;
  let t: NanocellTranslate = createFallbackTranslate();
  if (localeService?.register && localeService?.bind) {
    ctx.effect(
      () =>
        localeService.register(
          NANOCELL_LOCALE_NS,
          dictionaries as unknown as Record<string, Record<string, string>>
        ),
      'nanocell:locale'
    );
    const bound = localeService.bind(NANOCELL_LOCALE_NS);
    t = (key: NanocellLocaleKey, params?: Record<string, string | number>) => bound(key, params);
  }

  const isSidebarOpenFor = (sessionId: string | undefined): boolean => {
    if (!sessionId) return false;
    return (
      sidebar.mounted.getSnapshot() === sessionId &&
      sidebar.isExpanded() &&
      sidebar.active()?.kind === NANOCELL_PANEL_KIND
    );
  };

  const openSidebarFor = (sessionId: string | undefined): void => {
    const targetSession = sessionId ?? sidebar.mounted.getSnapshot();
    if (!targetSession) return;
    sidebar.openTabIn(targetSession, NANOCELL_PANEL_KIND);
  };

  const store = new AccessClientStore(connection, {
    onNewPending: (sessionId) => {
      const targetSession = sessionId !== '__default__' ? sessionId : sidebar.mounted.getSnapshot();
      if (!targetSession) return;
      if (!shouldAutoOpenSidebar()) return;
      if (!isSidebarOpenFor(targetSession)) {
        sidebar.openTabIn(targetSession, NANOCELL_PANEL_KIND);
      }
    },
  });

  ctx.effect(() => store.start(), 'nanocell:access-client-store');

  ctx.effect(
    () =>
      sidebar.mounted.subscribe(() => {
        store.setActiveSession(sidebar.mounted.getSnapshot());
      }),
    'nanocell:access-active-session'
  );
  store.setActiveSession(sidebar.mounted.getSnapshot());

  // 1. Register right-sidebar tab type & guide page entry
  ctx.effect(
    () =>
      sidebarTabs.register({
        id: NANOCELL_PANEL_ID,
        kind: NANOCELL_PANEL_KIND,
        priority: 'extension',
        keepMounted: true,
        title: () => t('title'),
        guide: [
          {
            id: NANOCELL_PANEL_KIND,
            order: 60,
            title: () => t('title'),
            description: () => t('guide'),
            icon: AccessIcon,
          },
        ],
      }),
    'nanocell:sidebar-tab'
  );

  const localeOption = localeService ? { locale: NANOCELL_LOCALE_NS } : {};

  // 2. Register live right-sidebar tab chip & floating header title (with pending badge)
  ctx.effect(
    () =>
      slots.inject('sidebar.right.pane.tab.title', () =>
        slots.register<Omit<AccessTabTitleProps, 'sessionId'>>(
          {
            name: 'sidebar.right.pane.tab.title',
            key: NANOCELL_PANEL_ID,
            ...localeOption,
            inject: () => ({
              store,
              t,
            }),
          },
          AccessTabTitle
        )
      ),
    'nanocell:sidebar-tab-title'
  );

  // 3. Register right-sidebar tab body
  ctx.effect(
    () =>
      slots.inject('sidebar.right.pane.tab', () =>
        slots.register<Omit<AccessPanelProps, 'sessionId' | 'useTabInfo'>>(
          {
            name: 'sidebar.right.pane.tab',
            key: NANOCELL_PANEL_ID,
            ...localeOption,
            inject: (sessionId?: string) => {
              if (sessionId) {
                store.setActiveSession(sessionId);
              }
              return {
                store,
                t,
                onDecide: (requestId, decision) => store.decide(requestId, decision),
                onSetGrant: (sid, dir, access) => store.setGrant(sid, dir, access),
                onRevoke: (sid, dir) => store.revoke(sid, dir),
                onListSubdirs: (dir, opts) => store.listSubdirs(dir, opts),
                onRefresh: () => store.refresh(sessionId),
              };
            },
          },
          AccessPanel
        )
      ),
    'nanocell:sidebar-pane'
  );

  // 4. Register inline conversation tool card for `nanocell_request_host_access`
  ctx.effect(
    () =>
      slots.inject('tool.call.toolview', () =>
        slots.register<Omit<AccessToolCardProps, 'sessionId' | 'phase' | 'block'>>(
          {
            name: 'tool.call.toolview',
            key: NANOCELL_REQUEST_TOOL_NAME,
            ...localeOption,
            inject: (sessionId?: string) => ({
              store,
              t,
              onDecide: (requestId, decision) => store.decide(requestId, decision),
              openSidebar: () => openSidebarFor(sessionId),
            }),
          },
          AccessToolCard
        )
      ),
    'nanocell:tool-card'
  );

  // 5. Register compact composer dock bar with inline quick-approve buttons (visible ONLY when >0 pending)
  ctx.effect(
    () =>
      slots.inject('conversation.input.dock', () =>
        slots.register<Omit<AccessDockProps, 'sessionId'>>(
          {
            name: 'conversation.input.dock',
            id: NANOCELL_PANEL_KIND,
            order: 30,
            ...localeOption,
            inject: (sessionId?: string) => ({
              store,
              t,
              onDecide: (requestId, decision) => store.decide(requestId, decision),
              isSidebarOpen: () => isSidebarOpenFor(sessionId ?? sidebar.mounted.getSnapshot()),
              toggleSidebar: () => {
                const targetSession = sessionId ?? sidebar.mounted.getSnapshot();
                if (!targetSession) return;
                if (isSidebarOpenFor(targetSession) && sidebar.toggleExpanded) {
                  sidebar.toggleExpanded();
                } else {
                  sidebar.openTabIn(targetSession, NANOCELL_PANEL_KIND);
                }
              },
            }),
          },
          AccessDock
        )
      ),
    'nanocell:composer-dock'
  );

  const toolboxesStore = new ToolboxesClientStore(connection);
  ctx.effect(() => toolboxesStore.start(), 'nanocell:toolboxes-client-store');

  // 6. Register WASI ToolPacks inside DSH's unified Plugin Settings page
  // (`plugins.bundle.config`, keyed by this bundle's package name `@nanocell/dsh-nanocell`).
  // Appears in Plugins -> Nanocell Sandbox -> Settings tab without cluttering global Settings.
  ctx.effect(
    () =>
      slots.inject(NANOCELL_PLUGIN_CONFIG_SLOT, () =>
        slots.register<Omit<ToolboxesSettingsSectionProps, 'view' | 'form' | 'close'>>(
          {
            name: NANOCELL_PLUGIN_CONFIG_SLOT,
            key: NANOCELL_PANEL_ID,
            ...localeOption,
            inject: () => ({
              store: toolboxesStore,
              t,
            }),
          },
          ToolboxesSettingsSection
        )
      ),
    'nanocell:plugin-settings'
  );
}

export const dshNanocellClient = {
  name,
  inject,
  apply,
};

export default dshNanocellClient;
