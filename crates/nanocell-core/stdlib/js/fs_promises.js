// Node-compatible fs/promises module (/usr/lib/nanocell/js/fs_promises.js)
import { promises, constants } from './fs.js';

export const readFile = promises.readFile;
export const writeFile = promises.writeFile;
export const appendFile = promises.appendFile;
export const stat = promises.stat;
export const lstat = promises.lstat;
export const readdir = promises.readdir;
export const mkdir = promises.mkdir;
export const rm = promises.rm;
export const unlink = promises.unlink;
export const rmdir = promises.rmdir;
export const rename = promises.rename;
export const symlink = promises.symlink;
export const readlink = promises.readlink;
export const copyFile = promises.copyFile;
export const access = promises.access;
export { constants };

export default promises;
