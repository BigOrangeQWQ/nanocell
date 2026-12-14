export {
  AccessGrantStore,
  promoteToGrantDirectory,
  type AccessChangeListener,
  type AccessGrantSnapshot,
  type AccessGrantStoreOptions,
  type AccessRequestHandler,
  type HostAccessDecision,
  type HostAccessGrant,
  type HostAccessKind,
  type HostAccessRequest,
  type HostAccessRequestSource,
  type HostAccessRequestStatus,
  type RequestHostAccessInput,
  type RequestHostAccessResult,
} from './access-grants.js';
export {
  DEFAULT_AGENT_HOME,
  DEFAULT_DSH_MOUNT,
  DEFAULT_HOST_MOUNT_PREFIX,
  DEFAULT_TMP_MOUNT,
  DEFAULT_WORKSPACE_MOUNT,
  MountLayout,
  isSubpathOrEqual,
  resolveExistingHostDir,
  toPosixHostPath,
  type HostMountLayerRequest,
  type ManagedMountEntry,
  type MountLayerKind,
} from './mount-layout.js';
export {
  buildMirroredPolicy,
  resolvePolicyAccess,
  type MirroredPolicySpec,
  type MountAccessLevel,
} from './policy-mirror.js';
export { PathMapper } from './path-mapper.js';
export {
  DEFAULT_DSH_DENY_SUBPATHS,
  DEFAULT_TMP_QUOTA,
  HarnessCell,
  HarnessCellManager,
  type AcquireCellRequest,
  type ExtraHostMountSpec,
  type HarnessCellManagerOptions,
  type HarnessCellOptions,
  type WorkspaceSyncMode,
} from './cell-manager.js';
