// Node-compatible events module (/usr/lib/nanocell/js/events.js)
export class EventEmitter {
  constructor() {
    this._events = Object.create(null);
    this._maxListeners = EventEmitter.defaultMaxListeners;
  }

  setMaxListeners(n) {
    this._maxListeners = n;
    return this;
  }

  getMaxListeners() {
    return this._maxListeners;
  }

  on(type, listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('The "listener" argument must be of type Function');
    }
    if (!this._events[type]) this._events[type] = [];
    this._events[type].push(listener);
    return this;
  }

  addListener(type, listener) {
    return this.on(type, listener);
  }

  prependListener(type, listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('The "listener" argument must be of type Function');
    }
    if (!this._events[type]) this._events[type] = [];
    this._events[type].unshift(listener);
    return this;
  }

  once(type, listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('The "listener" argument must be of type Function');
    }
    const wrapped = (...args) => {
      this.off(type, wrapped);
      return listener.apply(this, args);
    };
    wrapped.listener = listener;
    return this.on(type, wrapped);
  }

  prependOnceListener(type, listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('The "listener" argument must be of type Function');
    }
    const wrapped = (...args) => {
      this.off(type, wrapped);
      return listener.apply(this, args);
    };
    wrapped.listener = listener;
    return this.prependListener(type, wrapped);
  }

  off(type, listener) {
    const list = this._events[type];
    if (!list) return this;
    const idx = list.findIndex((fn) => fn === listener || fn.listener === listener);
    if (idx !== -1) list.splice(idx, 1);
    if (list.length === 0) delete this._events[type];
    return this;
  }

  removeListener(type, listener) {
    return this.off(type, listener);
  }

  removeAllListeners(type) {
    if (type === undefined) {
      this._events = Object.create(null);
    } else {
      delete this._events[type];
    }
    return this;
  }

  emit(type, ...args) {
    const list = this._events[type];
    if (!list || list.length === 0) {
      if (type === 'error') {
        const err = args[0];
        if (err instanceof Error) throw err;
        throw new Error(`Unhandled error event (${String(err)})`);
      }
      return false;
    }
    for (const fn of list.slice()) {
      fn.apply(this, args);
    }
    return true;
  }

  listeners(type) {
    const list = this._events[type];
    return list ? list.map((fn) => fn.listener || fn) : [];
  }

  rawListeners(type) {
    const list = this._events[type];
    return list ? list.slice() : [];
  }

  listenerCount(type) {
    const list = this._events[type];
    return list ? list.length : 0;
  }

  eventNames() {
    return Object.keys(this._events);
  }
}

EventEmitter.defaultMaxListeners = 10;
EventEmitter.EventEmitter = EventEmitter;

export default EventEmitter;
