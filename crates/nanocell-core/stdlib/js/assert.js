// Node-compatible assert module (/usr/lib/nanocell/js/assert.js)

export class AssertionError extends Error {
  constructor(options = {}) {
    const msg =
      options.message !== undefined
        ? String(options.message)
        : `Expected values to be ${options.operator || 'equal'}:\nactual: ${formatVal(options.actual)}\nexpected: ${formatVal(options.expected)}`;
    super(msg);
    this.name = 'AssertionError';
    this.code = 'ERR_ASSERTION';
    this.actual = options.actual;
    this.expected = options.expected;
    this.operator = options.operator || '==';
    this.generatedMessage = options.message === undefined;
  }
}

function formatVal(v) {
  if (typeof v === 'string') return JSON.stringify(v);
  if (v === null || v === undefined || typeof v !== 'object') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return Object.prototype.toString.call(v);
  }
}

function isDeepEqual(a, b, strict, seen = new Map()) {
  if (strict ? Object.is(a, b) : a == b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (seen.get(a) === b) return true;
  seen.set(a, b);

  if (a instanceof Date && b instanceof Date) return a.getTime() === b.getTime();
  if (a instanceof RegExp && b instanceof RegExp) return a.source === b.source && a.flags === b.flags;
  if (ArrayBuffer.isView(a) && ArrayBuffer.isView(b)) {
    if (strict && a.constructor !== b.constructor) return false;
    if (a.byteLength !== b.byteLength) return false;
    const ua = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
    const ub = new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    for (let i = 0; i < ua.length; i++) {
      if (ua[i] !== ub[i]) return false;
    }
    return true;
  }
  if (a instanceof Set && b instanceof Set) {
    if (a.size !== b.size) return false;
    for (const v of a) {
      if (!b.has(v)) return false;
    }
    return true;
  }
  if (a instanceof Map && b instanceof Map) {
    if (a.size !== b.size) return false;
    for (const [k, v] of a) {
      if (!b.has(k) || !isDeepEqual(v, b.get(k), strict, seen)) return false;
    }
    return true;
  }
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (strict && Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!isDeepEqual(a[i], b[i], strict, seen)) return false;
    }
    return true;
  }
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!isDeepEqual(a[k], b[k], strict, seen)) return false;
  }
  return true;
}

function checkExpectedError(err, expected, message) {
  if (expected === undefined) return;
  if (expected instanceof RegExp) {
    const text = err && err.message ? String(err.message) : String(err);
    if (!expected.test(text)) {
      throw new AssertionError({ actual: err, expected, operator: 'throws', message });
    }
    return;
  }
  if (typeof expected === 'function') {
    if (err instanceof expected) return;
    if (expected(err) === true) return;
    throw new AssertionError({ actual: err, expected, operator: 'throws', message });
  }
  if (expected && typeof expected === 'object') {
    for (const k of Object.keys(expected)) {
      const expVal = expected[k];
      const actVal = err ? err[k] : undefined;
      if (expVal instanceof RegExp) {
        if (!expVal.test(String(actVal))) {
          throw new AssertionError({ actual: err, expected, operator: 'throws', message });
        }
      } else if (!isDeepEqual(actVal, expVal, true)) {
        throw new AssertionError({ actual: err, expected, operator: 'throws', message });
      }
    }
  }
}

export function ok(value, message) {
  if (!value) {
    throw new AssertionError({
      actual: value,
      expected: true,
      operator: '==',
      message: message !== undefined ? message : 'The expression evaluated to a falsy value',
    });
  }
}

export function fail(message) {
  if (message instanceof Error) throw message;
  throw new AssertionError({ message: message !== undefined ? message : 'Failed', operator: 'fail' });
}

export function equal(actual, expected, message) {
  if (actual != expected) {
    throw new AssertionError({ actual, expected, operator: '==', message });
  }
}

export function notEqual(actual, expected, message) {
  if (actual == expected) {
    throw new AssertionError({ actual, expected, operator: '!=', message });
  }
}

export function strictEqual(actual, expected, message) {
  if (!Object.is(actual, expected)) {
    throw new AssertionError({ actual, expected, operator: 'strictEqual', message });
  }
}

export function notStrictEqual(actual, expected, message) {
  if (Object.is(actual, expected)) {
    throw new AssertionError({ actual, expected, operator: 'notStrictEqual', message });
  }
}

export function deepEqual(actual, expected, message) {
  if (!isDeepEqual(actual, expected, false)) {
    throw new AssertionError({ actual, expected, operator: 'deepEqual', message });
  }
}

export function notDeepEqual(actual, expected, message) {
  if (isDeepEqual(actual, expected, false)) {
    throw new AssertionError({ actual, expected, operator: 'notDeepEqual', message });
  }
}

export function deepStrictEqual(actual, expected, message) {
  if (!isDeepEqual(actual, expected, true)) {
    throw new AssertionError({ actual, expected, operator: 'deepStrictEqual', message });
  }
}

export function notDeepStrictEqual(actual, expected, message) {
  if (isDeepEqual(actual, expected, true)) {
    throw new AssertionError({ actual, expected, operator: 'notDeepStrictEqual', message });
  }
}

export function throws(fn, error, message) {
  if (typeof fn !== 'function') {
    throw new TypeError('The "fn" argument must be of type Function');
  }
  let caught;
  let didThrow = false;
  try {
    fn();
  } catch (e) {
    didThrow = true;
    caught = e;
  }
  if (!didThrow) {
    throw new AssertionError({
      message: message !== undefined ? message : 'Missing expected exception.',
      operator: 'throws',
    });
  }
  checkExpectedError(caught, error, message);
}

export function doesNotThrow(fn, message) {
  if (typeof fn !== 'function') {
    throw new TypeError('The "fn" argument must be of type Function');
  }
  try {
    fn();
  } catch (e) {
    throw new AssertionError({
      actual: e,
      message: message !== undefined ? message : `Got unwanted exception: ${e && e.message ? e.message : String(e)}`,
      operator: 'doesNotThrow',
    });
  }
}

export async function rejects(asyncFn, error, message) {
  let caught;
  let didReject = false;
  try {
    const p = typeof asyncFn === 'function' ? asyncFn() : asyncFn;
    await p;
  } catch (e) {
    didReject = true;
    caught = e;
  }
  if (!didReject) {
    throw new AssertionError({
      message: message !== undefined ? message : 'Missing expected rejection.',
      operator: 'rejects',
    });
  }
  checkExpectedError(caught, error, message);
}

export async function doesNotReject(asyncFn, message) {
  try {
    const p = typeof asyncFn === 'function' ? asyncFn() : asyncFn;
    await p;
  } catch (e) {
    throw new AssertionError({
      actual: e,
      message: message !== undefined ? message : `Got unwanted rejection: ${e && e.message ? e.message : String(e)}`,
      operator: 'doesNotReject',
    });
  }
}

export function match(string, regexp, message) {
  if (!(regexp instanceof RegExp)) {
    throw new TypeError('The "regexp" argument must be an instance of RegExp');
  }
  if (typeof string !== 'string' || !regexp.test(string)) {
    throw new AssertionError({ actual: string, expected: regexp, operator: 'match', message });
  }
}

export function doesNotMatch(string, regexp, message) {
  if (!(regexp instanceof RegExp)) {
    throw new TypeError('The "regexp" argument must be an instance of RegExp');
  }
  if (typeof string === 'string' && regexp.test(string)) {
    throw new AssertionError({ actual: string, expected: regexp, operator: 'doesNotMatch', message });
  }
}

export function ifError(value) {
  if (value !== null && value !== undefined) {
    throw value instanceof Error ? value : new AssertionError({ actual: value, expected: null, operator: 'ifError' });
  }
}

function assert(value, message) {
  ok(value, message);
}

assert.ok = ok;
assert.fail = fail;
assert.equal = equal;
assert.notEqual = notEqual;
assert.strictEqual = strictEqual;
assert.notStrictEqual = notStrictEqual;
assert.deepEqual = deepEqual;
assert.notDeepEqual = notDeepEqual;
assert.deepStrictEqual = deepStrictEqual;
assert.notDeepStrictEqual = notDeepStrictEqual;
assert.throws = throws;
assert.doesNotThrow = doesNotThrow;
assert.rejects = rejects;
assert.doesNotReject = doesNotReject;
assert.match = match;
assert.doesNotMatch = doesNotMatch;
assert.ifError = ifError;
assert.AssertionError = AssertionError;

export function strict(value, message) {
  ok(value, message);
}
strict.ok = ok;
strict.fail = fail;
strict.equal = strictEqual;
strict.notEqual = notStrictEqual;
strict.strictEqual = strictEqual;
strict.notStrictEqual = notStrictEqual;
strict.deepEqual = deepStrictEqual;
strict.notDeepEqual = notDeepStrictEqual;
strict.deepStrictEqual = deepStrictEqual;
strict.notDeepStrictEqual = notDeepStrictEqual;
strict.throws = throws;
strict.doesNotThrow = doesNotThrow;
strict.rejects = rejects;
strict.doesNotReject = doesNotReject;
strict.match = match;
strict.doesNotMatch = doesNotMatch;
strict.ifError = ifError;
strict.AssertionError = AssertionError;
strict.strict = strict;

assert.strict = strict;

export default assert;
