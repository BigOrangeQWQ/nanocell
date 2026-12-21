/** English labels and key set for all Nanocell Host Access panel translations. */
export const en = {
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
} as const;

export type NanocellLocaleKey = keyof typeof en;
export type NanocellDictionary = Record<NanocellLocaleKey, string>;

/** Chinese (Simplified) labels matching DSH's zh UI language. */
export const zh: NanocellDictionary = {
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
