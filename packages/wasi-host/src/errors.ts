export class HostTimeoutError extends Error {
  readonly timeoutMs: number;
  constructor(timeoutMs: number) {
    super(`WASI host execution timed out after ${timeoutMs}ms`);
    this.name = 'HostTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export class HostAbortedError extends Error {
  constructor(reason?: unknown) {
    super(
      reason ? `WASI host execution aborted: ${String(reason)}` : 'WASI host execution aborted'
    );
    this.name = 'HostAbortedError';
  }
}
