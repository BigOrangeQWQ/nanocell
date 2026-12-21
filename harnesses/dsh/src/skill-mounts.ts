import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { expandHomePath } from '@deepseek-ai/dsh-home-paths';

/** Package whose `skills/` folder the Standard/Creator DSH presets register through `skill-filesystem`. */
export const DSH_AGENT_PRESET_PACKAGE = '@deepseek-ai/dsh-agent-preset';

export interface ResolveDshSkillsDirOptions {
  /** Explicit configured host directory (supports `~`). Highest precedence. */
  configured?: string;
  /** Environment map used for `DSH_BUNDLED_SKILL_DIR` and `DSH_INSTALL_DIR`. Default: `process.env`. */
  env?: Record<string, string | undefined>;
  /** Path to the running DSH package.json (`profileContext.installAnchor`). */
  installAnchor?: string;
  /** Additional Node resolution anchors, e.g. `process.argv[1]` and `import.meta.url`. */
  anchors?: ReadonlyArray<string | undefined>;
}

function directoryExists(dir: string): boolean {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Resolve the host directory that contains DSH's built-in skills.
 *
 * Mirrors the Standard preset's own expression:
 * `createRequire(baseUrl).resolve('@deepseek-ai/dsh-agent-preset/package.json')`,
 * but anchors resolution on the live DSH installation (`profileContext.installAnchor`)
 * so nothing is hard-coded and Windows drive paths resolve through Node's own rules.
 */
export function resolveDshSkillsDir(options: ResolveDshSkillsDirOptions = {}): string | undefined {
  const configured = options.configured?.trim();
  if (configured) {
    const dir = path.resolve(expandHomePath(configured));
    return directoryExists(dir) ? dir : undefined;
  }

  const env = options.env ?? process.env;
  const anchors: string[] = [];
  if (options.installAnchor) anchors.push(options.installAnchor);
  const installDir = env.DSH_INSTALL_DIR?.trim();
  if (installDir) anchors.push(path.join(expandHomePath(installDir), 'package.json'));
  for (const anchor of options.anchors ?? []) {
    if (anchor) anchors.push(anchor);
  }

  for (const anchor of anchors) {
    try {
      const req = createRequire(anchor.startsWith('file:') ? anchor : path.resolve(anchor));
      const pkg = req.resolve(`${DSH_AGENT_PRESET_PACKAGE}/package.json`);
      const dir = path.join(path.dirname(pkg), 'skills');
      if (directoryExists(dir)) return dir;
    } catch {
      // Not resolvable from this anchor; try the next one.
    }
  }

  // Packaged apps may point at a different bundled-skill root.
  const bundled = env.DSH_BUNDLED_SKILL_DIR?.trim();
  if (bundled) {
    const dir = path.resolve(expandHomePath(bundled));
    if (directoryExists(dir)) return dir;
  }
  return undefined;
}
