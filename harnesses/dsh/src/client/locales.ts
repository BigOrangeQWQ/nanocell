/** English labels and key set for all Nanocell Host Access panel translations. */
export const en = {
  langCode: 'en',
  title: 'Host Access',
  guide: 'Approve or adjust host folder permissions outside the workspace',
  subtitleReadOnly: 'Read-only mode: workspace, DSH config, fixed mounts, and /tmp are read-only; /host is browse-only.',
  subtitleWorkspaceWrite: 'Browsing /host is open; reads and writes outside the workspace require approval.',
  subtitleFullAccess: 'Full access: files on the host can be read and written without approval.',
  refresh: 'Refresh',
  queueTitle: 'Permission Denied Queue',
  queueMore: '+{count} more in queue',
  foldersTitle: 'Accessible Folders',
  historyToggle: 'Recent History ({count})',
  emptyPending: 'No pending host access requests.',
  emptyPendingHint: 'Permission denied hits from shell or file tools appear here automatically.',
  emptyGrants: 'No extra host folders authorized in this session.',
  emptyHistory: 'No approval decisions recorded yet.',
  mountWorkspace: 'Workspace',
  mountDshHome: 'DSH Config',
  mountExtra: 'Mounted',
  mountTmp: 'Temp',
  mountHostBrowse: 'Host Root',
  sessionGrant: 'Session',
  badgeRead: 'READ',
  badgeWrite: 'WRITE',
  badgeRo: 'RO',
  badgeRw: 'RW',
  badgeList: 'BROWSE',
  badgeDeny: 'DENY',
  browseSubdirs: 'Browse subfolders',
  loadingSubdirs: 'Loading subfolders…',
  emptySubdirs: 'No subfolders',
  subdirsTruncated: 'Showing first {count} subfolders',
  subdirsError: 'Failed to load subfolders',
  retrySubdirs: 'Retry',
  showHiddenFolders: 'Show hidden folders',
  hideHiddenFolders: 'Hide hidden folders',
  grantSubdirLabel: 'Grant access to {folder}',
  sourceVia: 'via {source}',
  promotedFrom: 'Requested: {path}',
  allowRead: 'RO',
  allowWrite: 'RW',
  allowReadLong: 'Allow Read',
  allowWriteLong: 'Allow RW',
  deny: 'Deny',
  revoke: 'Remove',
  removeGrant: 'Remove folder access',
  openPanel: 'Open Host Access panel',
  statusApproved: 'Approved',
  statusDenied: 'Denied',
  statusCancelled: 'Cancelled',
  statusPending: 'Pending',
  grantedAccess: 'granted {access}',
  dockPendingOne: 'Access needed',
  dockPendingMany: '{count} requests pending',
  dockReview: 'Panel',
  dockHide: 'Hide',
  toolRequesting: 'Requesting host access…',
  toolResolved: 'Host access request',
  loadFailed: 'Failed to load host access state',
  decisionFailed: 'Failed to submit decision',
  setGrantFailed: 'Failed to update folder permission',
  revokeFailed: 'Failed to remove folder access',
  expandPath: 'Expand {count} hidden folders: {segments}',
  collapsePath: 'Collapse intermediate folders',
  expandFolder: 'Expand folder',
  collapseFolder: 'Collapse folder',
  copyPath: 'Copy path',
  pathCopied: 'Copied',
  virtualScopes: 'Sandbox Scopes',
  modeReadOnly: 'Read Only',
  modeWorkspaceWrite: 'Workspace Write',
  modeFullAccess: 'Full Access',
  settingsNavTitle: 'Nanocell ToolPacks',
  settingsTitle: 'WASI ToolPacks',
  settingsSubtitle:
    'Auto-discovered WASI 0.3 WebAssembly toolboxes. Toggle packs on or off to expose or hide their CLI tools in the sandbox immediately.',
  settingsRescan: 'Rescan',
  settingsRescanning: 'Scanning…',
  settingsEnabled: 'Enabled',
  settingsDisabled: 'Disabled',
  settingsMissingWasm: 'Missing WASM',
  settingsMissingWasmHint: 'WASM binaries not found on disk: {files}. Run `pnpm toolbox:fetch` or reinstall this package.',
  settingsPresetLabel: 'Preset',
  settingsPresetAll: 'All components',
  settingsCommandsToggle: '{count} CLI commands ({components} components)',
  settingsOriginBuiltin: 'Official',
  settingsOriginInstalled: 'Package',
  settingsOriginUserDir: 'Local',
  settingsOriginConfigured: 'Configured',
  settingsEmptyTitle: 'No optional WASI ToolPacks detected.',
  settingsEmptyHint:
    'Install `@nanocell/toolbox-office` or `@nanocell/toolbox-typst`, or drop a `nanocell-toolbox.toml` pack into `~/.local/share/nanocell/toolboxes/` and click Rescan.',
  settingsLoadFailed: 'Failed to load WASI ToolPacks',
  settingsToggleFailed: 'Failed to update ToolPack state',
  settingsCountSummary: '{enabled} of {total} enabled',
} as const;

export type NanocellLocaleKey = keyof typeof en;
export type NanocellDictionary = Record<NanocellLocaleKey, string>;

/** Chinese (Simplified) labels matching DSH's zh UI language. */
export const zh: NanocellDictionary = {
  langCode: 'zh',
  title: '宿主机权限',
  guide: '审批或切换工作区外宿主机目录的会话级权限',
  subtitleReadOnly: '仅可查看：工作区、DSH 配置、固定挂载与 /tmp 均为只读；/host 仅可浏览。',
  subtitleWorkspaceWrite: '默认可浏览 /host 目录结构；读写工作区外文件需授权。',
  subtitleFullAccess: '完全权限：可直接读写宿主机文件，无需授权。',
  refresh: '刷新',
  queueTitle: '待审批队列',
  queueMore: '队列中还有 {count} 条',
  foldersTitle: '可访问的文件夹',
  historyToggle: '审批历史 ({count})',
  emptyPending: '当前没有待审批的访问请求。',
  emptyPendingHint: '当命令或文件工具触发 Permission denied 时会自动出现在这里。',
  emptyGrants: '当前会话尚未额外授权宿主机目录。',
  emptyHistory: '暂无审批记录。',
  mountWorkspace: '工作区',
  mountDshHome: 'DSH 配置',
  mountExtra: '固定挂载',
  mountTmp: '临时目录',
  mountHostBrowse: '宿主机浏览',
  sessionGrant: '会话授权',
  badgeRead: '只读',
  badgeWrite: '读写',
  badgeRo: 'RO',
  badgeRw: 'RW',
  badgeList: '仅浏览',
  badgeDeny: '禁止',
  browseSubdirs: '浏览子目录',
  loadingSubdirs: '正在加载子目录…',
  emptySubdirs: '无子目录',
  subdirsTruncated: '仅显示前 {count} 个子目录',
  subdirsError: '加载子目录失败',
  retrySubdirs: '重试',
  showHiddenFolders: '显示隐藏目录',
  hideHiddenFolders: '隐藏点目录',
  grantSubdirLabel: '为 {folder} 授予权限',
  sourceVia: '来源：{source}',
  promotedFrom: '试图访问：{path}',
  allowRead: '只读 RO',
  allowWrite: '读写 RW',
  allowReadLong: '允许只读',
  allowWriteLong: '允许读写',
  deny: '拒绝',
  revoke: '移除',
  removeGrant: '移除该目录权限',
  openPanel: '打开宿主机权限面板',
  statusApproved: '已批准',
  statusDenied: '已拒绝',
  statusCancelled: '已取消',
  statusPending: '待审批',
  grantedAccess: '授予 {access}',
  dockPendingOne: '需要访问权限',
  dockPendingMany: '待审批 {count} 项',
  dockReview: '侧栏',
  dockHide: '收起',
  toolRequesting: '正在申请宿主机权限…',
  toolResolved: '宿主机权限申请',
  loadFailed: '加载宿主机权限状态失败',
  decisionFailed: '提交审批结果失败',
  setGrantFailed: '切换目录权限失败',
  revokeFailed: '移除目录权限失败',
  expandPath: '展开省略的 {count} 层目录：{segments}',
  collapsePath: '折叠中间目录',
  expandFolder: '展开目录',
  collapseFolder: '折叠目录',
  copyPath: '复制路径',
  pathCopied: '已复制',
  virtualScopes: '沙箱内置范围',
  modeReadOnly: '仅可查看',
  modeWorkspaceWrite: '工作区内修改',
  modeFullAccess: '完全权限',
  settingsNavTitle: 'Nanocell 工具包',
  settingsTitle: 'WASI 工具包（ToolPacks）',
  settingsSubtitle:
    '自动扫描已安装与本地的 WASI 0.3 WebAssembly 工具包。开启或关闭后立即生效，无需重启即可增减沙箱内可用命令。',
  settingsRescan: '重新扫描',
  settingsRescanning: '扫描中…',
  settingsEnabled: '已启用',
  settingsDisabled: '未启用',
  settingsMissingWasm: '缺少 WASM',
  settingsMissingWasmHint: '本地缺少 WASM 二进制文件：{files}。请运行 `pnpm toolbox:fetch` 或重新安装该包。',
  settingsPresetLabel: '预设',
  settingsPresetAll: '全部组件',
  settingsCommandsToggle: '包含 {count} 个 CLI 命令（{components} 个组件）',
  settingsOriginBuiltin: '官方套件',
  settingsOriginInstalled: '已安装包',
  settingsOriginUserDir: '本地目录',
  settingsOriginConfigured: '已配置',
  settingsEmptyTitle: '未扫描到可选的 WASI 工具包。',
  settingsEmptyHint:
    '安装 `@nanocell/toolbox-office` 或 `@nanocell/toolbox-typst`，或将自定义 `nanocell-toolbox.toml` 放入 `~/.local/share/nanocell/toolboxes/` 后点击「重新扫描」。',
  settingsLoadFailed: '加载 WASI 工具包列表失败',
  settingsToggleFailed: '切换工具包状态失败',
  settingsCountSummary: '已启用 {enabled} / {total}',
};

/** Dictionaries registered into DSH's `ctx.locale` without adding languages to the app selector. */
export const dictionaries = { en, zh } as const;

export type NanocellTranslate = (
  key: NanocellLocaleKey,
  params?: Record<string, string | number>
) => string;

export function formatMessage(
  dict: NanocellDictionary,
  key: NanocellLocaleKey,
  params?: Record<string, string | number>
): string {
  let text = dict[key] ?? en[key];
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}

export function createFallbackTranslate(lang?: string): NanocellTranslate {
  const dict = lang?.toLowerCase().startsWith('zh') ? zh : en;
  return (key, params) => formatMessage(dict, key, params);
}

/** Pick the mode-accurate subtitle shown under the Host Access panel title. */
export function subtitleKeyForMode(
  mode: 'read-only' | 'workspace-write' | 'danger-full-access' | undefined
): 'subtitleReadOnly' | 'subtitleWorkspaceWrite' | 'subtitleFullAccess' {
  if (mode === 'danger-full-access') return 'subtitleFullAccess';
  if (mode === 'read-only') return 'subtitleReadOnly';
  return 'subtitleWorkspaceWrite';
}
