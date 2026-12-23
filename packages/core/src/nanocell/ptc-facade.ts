import type { HostMountMode } from '@nanocell/native';
import { PtcReply, type PtcToolBus } from '@nanocell/wasi-host';
import type {
  MountRequestOptions,
  MountRequestOutcome,
  NanocellPtc,
  PtcRenderAllOptions,
} from './types.js';

export function createPtcFacade(ptcBus: PtcToolBus, toolsDir: string): NanocellPtc {
  const facade: NanocellPtc = {
    toolsDir,
    register: (defOrSpecOrName: any, maybeHandler?: any) => {
      if (maybeHandler !== undefined) {
        ptcBus.register(defOrSpecOrName, maybeHandler);
      } else {
        ptcBus.register(defOrSpecOrName);
      }
      return facade;
    },
    registerPreset: (defs) => {
      ptcBus.registerPreset(defs);
      return facade;
    },
    registerMcp: (serverOrJson, handler) => {
      ptcBus.registerMcp(serverOrJson, handler);
      return facade;
    },
    registerJson: (jsonOrValue, handler, parseOpts) => {
      ptcBus.registerJson(jsonOrValue, handler, parseOpts);
      return facade;
    },
    unregister: (name) => ptcBus.unregister(name),
    unregisterNamespace: (namespace) => ptcBus.unregisterNamespace(namespace),
    replace: (defs) => {
      ptcBus.replaceAll(defs);
      return facade;
    },
    clear: () => {
      ptcBus.clear();
      return facade;
    },
    list: ((namespace?: string, language: 'ts' | 'py' = 'ts') => {
      if (namespace === undefined) {
        return ptcBus.list();
      }
      return ptcBus.renderNamespace(namespace, language, '~/nanocell/tools');
    }) as NanocellPtc['list'],
    listNamespaces: () => ptcBus.listNamespaces(),
    listSpecs: (namespace) => ptcBus.listSpecs(namespace),
    all: ((langOrOpts?: 'ts' | 'py' | PtcRenderAllOptions, full?: boolean) => {
      if (typeof langOrOpts === 'object' && langOrOpts !== null) {
        return ptcBus.renderAll(
          langOrOpts.language ?? 'ts',
          langOrOpts.displayToolsDir ?? '~/nanocell/tools',
          Boolean(langOrOpts.full)
        );
      }
      return ptcBus.renderAll(langOrOpts ?? 'ts', '~/nanocell/tools', Boolean(full));
    }) as NanocellPtc['all'],
    listNamespace: (namespace, language = 'ts') =>
      ptcBus.renderNamespace(namespace, language, '~/nanocell/tools'),
    getUsageSnapshot: () => ptcBus.getUsageSnapshot(),
    resetUsage: () => {
      ptcBus.resetUsage();
      return facade;
    },
    generateStubs: (language) => ptcBus.generateStubs(language),
    generateFiles: () => ptcBus.generateFiles(),
    search: (query, opts) => ptcBus.search(query, opts),
    renderSearch: (query, opts) => ptcBus.renderSearch(query, opts),
    schemas: (opts) => ptcBus.schemas(opts),
    searchToolSchema: (strict) => ptcBus.searchToolSchema(strict),
  };

  return facade;
}

export function registerMountPtcTool(
  ptcBus: PtcToolBus,
  requestMount: (req: MountRequestOptions) => Promise<MountRequestOutcome>
): void {
  ptcBus.registerPreset({
    name: 'requestMount',
    description: 'Request host approval to dynamically mount a host directory into the sandbox VFS.',
    parameters: {
      type: 'object',
      properties: {
        hostDir: { type: 'string', description: 'Absolute host directory path to mount' },
        guestPath: { type: 'string', description: 'Optional target VFS mount path' },
        mode: { type: 'string', enum: ['ro', 'cow'], description: 'Mount mode (ro or cow)' },
        ro: { type: 'boolean', description: 'Shorthand for read-only mode' },
        reason: { type: 'string', description: 'Human-readable justification for approval' },
      },
      required: ['hostDir'],
    },
    execute: async (args: {
      hostDir?: string;
      guestPath?: string;
      mode?: HostMountMode;
      ro?: boolean;
      reason?: string;
    }) => {
      if (!args || typeof args.hostDir !== 'string' || !args.hostDir.trim()) {
        return PtcReply.error('Missing required field "hostDir"');
      }
      const outcome = await requestMount({
        hostDir: args.hostDir,
        guestPath: args.guestPath,
        mode: args.mode,
        ro: args.ro,
        reason: args.reason,
      });
      return PtcReply.json(outcome);
    },
  });
}
