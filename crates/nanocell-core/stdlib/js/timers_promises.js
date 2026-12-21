// Node-compatible timers/promises module (/usr/lib/nanocell/js/timers_promises.js)
export function setTimeout(delay = 0, value, options = {}) {
  return new Promise((resolve, reject) => {
    const signal = options && options.signal;
    if (signal && signal.aborted) {
      reject(signal.reason || new DOMException('The operation was aborted.', 'AbortError'));
      return;
    }
    const onAbort = () => {
      globalThis.clearTimeout(handle);
      reject(signal.reason || new DOMException('The operation was aborted.', 'AbortError'));
    };
    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', onAbort);
    }
    const handle = globalThis.setTimeout(() => {
      if (signal && typeof signal.removeEventListener === 'function') {
        signal.removeEventListener('abort', onAbort);
      }
      resolve(value);
    }, delay);
    if (options && options.ref === false && handle && typeof handle.unref === 'function') {
      handle.unref();
    }
  });
}

export function setImmediate(value, options = {}) {
  return setTimeout(0, value, options);
}

export default { setTimeout, setImmediate };
