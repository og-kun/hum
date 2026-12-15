/**
 * Hum TypeScript SDK runtime (v0.4).
 *
 * Dependency-free client for a Hum machine serving envelopes over HTTP:
 *
 *   POST {baseUrl}/hum         one envelope in, one reply envelope out
 *   POST {baseUrl}/hum/stream  one envelope in, NDJSON stream events out
 *
 * Manifests are data, never code: this client only sends declared
 * envelopes to registered tools. The receiving machine runs each tool
 * under its own harness layers (approval, audit, sentinel).
 *
 * Works in browsers and Node >= 18 (global fetch). A custom fetch can be
 * injected for tests or non-standard transports.
 */

export const HUM_ENVELOPE_VERSION = "0.2" as const;

export type HumRegister = ".san" | ".kun" | ".chan" | ".hum";

export const HUM_REGISTERS: readonly HumRegister[] = [
  ".san",
  ".kun",
  ".chan",
  ".hum",
];

export type HumEffect = "read" | "write" | "channel";

/** A v0.2 Hum envelope: the unit machines exchange. */
export interface HumEnvelope {
  hum: typeof HUM_ENVELOPE_VERSION;
  /** Sender machine name. */
  from: string;
  tool: string;
  args: Record<string, unknown>;
  register: HumRegister;
  /** Numeral base the sender speaks (2-36, default 9). */
  base: number;
  /** Lattice cell, 0-80, when the sender declares one. */
  cell?: number;
  /** Sender identity, held externally by the sending machine. */
  identity?: number;
  /** Seconds since the Unix epoch. */
  ts: number;
  nonce: string;
  /** HMAC-SHA256 hex over the canonical envelope, when signed. */
  sig?: string;
}

/**
 * Reply envelope from POST /hum. Exactly one of `result` / `error` is
 * present; failures also carry a stable machine-readable `code` and an
 * optional human `hint`, mirroring the Python HumError shape.
 */
export interface HumReply<T = unknown> {
  hum?: string;
  from?: string;
  tool?: string;
  result?: T;
  error?: string;
  code?: string;
  hint?: string;
  base?: number;
  identity?: number;
  ts?: number;
  nonce?: string;
  sig?: string;
}

/** One NDJSON line from POST /hum/stream. */
export type HumStreamEvent<T = unknown> =
  | {
      event: "item";
      result: T;
      hum?: string;
      from?: string;
      tool?: string;
      ts?: number;
      nonce?: string;
    }
  | {
      event: "end";
      hum?: string;
      from?: string;
      tool?: string;
      ts?: number;
      nonce?: string;
    }
  | {
      event: "error";
      error: string;
      code?: string;
      hint?: string;
      hum?: string;
      from?: string;
      tool?: string;
      ts?: number;
      nonce?: string;
    };

export interface HumErrorOptions {
  code?: string;
  hint?: string;
  cause?: unknown;
}

/**
 * Structured Hum failure. `code` is stable and machine-readable so
 * callers can branch on it without parsing prose; `hint` says what to
 * do next when the peer (or this client) knows.
 */
export class HumError extends Error {
  readonly code: string;
  readonly hint?: string;
  readonly cause?: unknown;

  constructor(message: string, options: HumErrorOptions = {}) {
    super(message);
    this.name = "HumError";
    this.code = options.code ?? "hum_error";
    if (options.hint !== undefined) {
      this.hint = options.hint;
    }
    if (options.cause !== undefined) {
      this.cause = options.cause;
    }
    Object.setPrototypeOf(this, HumError.prototype);
  }
}

export type HumFetch = typeof fetch;

export interface HumClientOptions {
  /** Sender name placed in every envelope. Default "hum-typescript". */
  name?: string;
  /** Default register when a call does not declare one. Default ".kun". */
  register?: HumRegister;
  /** Numeral base declared in every envelope, 2-36. Default 9. */
  base?: number;
  /** Fetch implementation. Default: the global fetch. */
  fetch?: HumFetch;
}

export interface HumCallOptions {
  /** Register for this call; overrides the client default. */
  register?: HumRegister;
  signal?: AbortSignal;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function makeNonce(): string {
  const cryptoObj: Crypto | undefined = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === "function") {
    return cryptoObj.randomUUID().replace(/-/g, "");
  }
  let out = "";
  for (let i = 0; i < 32; i += 1) {
    out += Math.floor(Math.random() * 16).toString(16);
  }
  return out;
}

function errorFromReply(
  reply: Record<string, unknown>,
  fallbackMessage: string,
  fallbackCode: string,
): HumError {
  const message =
    typeof reply.error === "string" && reply.error !== ""
      ? reply.error
      : fallbackMessage;
  return new HumError(message, {
    code: typeof reply.code === "string" ? reply.code : fallbackCode,
    hint: typeof reply.hint === "string" ? reply.hint : undefined,
  });
}

export class HumClient {
  private readonly baseUrl: string;
  private readonly name: string;
  private readonly register: HumRegister;
  private readonly base: number;
  private readonly fetchFn: HumFetch | undefined;

  constructor(baseUrl: string, options: HumClientOptions = {}) {
    if (typeof baseUrl !== "string" || baseUrl.trim() === "") {
      throw new HumError("baseUrl must be a non-empty string", {
        code: "bad_url",
        hint: "Pass the peer machine URL, e.g. http://127.0.0.1:8909.",
      });
    }
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.name = options.name ?? "hum-typescript";
    if (this.name === "") {
      throw new HumError("client name must be a non-empty string", {
        code: "bad_name",
      });
    }
    this.register = options.register ?? ".kun";
    if (!HUM_REGISTERS.includes(this.register)) {
      throw new HumError(`unknown register: ${String(this.register)}`, {
        code: "bad_register",
        hint: `Use one of ${HUM_REGISTERS.join(", ")}.`,
      });
    }
    this.base = options.base ?? 9;
    if (!Number.isInteger(this.base) || this.base < 2 || this.base > 36) {
      throw new HumError(`base out of range: ${String(this.base)}`, {
        code: "bad_base",
        hint: "Base is an integer from 2 to 36; Hum speaks base 9.",
      });
    }
    this.fetchFn = options.fetch;
  }

  private resolveFetch(): HumFetch {
    if (this.fetchFn !== undefined) {
      return this.fetchFn;
    }
    if (typeof globalThis.fetch === "function") {
      return globalThis.fetch.bind(globalThis);
    }
    throw new HumError("no fetch implementation available", {
      code: "no_fetch",
      hint: "Use Node >= 18 / a browser, or pass options.fetch.",
    });
  }

  private envelope<A extends object>(
    tool: string,
    args: A,
    options: HumCallOptions,
  ): HumEnvelope {
    if (typeof tool !== "string" || tool === "") {
      throw new HumError("tool must be a non-empty string", {
        code: "bad_tool",
      });
    }
    const register = options.register ?? this.register;
    if (!HUM_REGISTERS.includes(register)) {
      throw new HumError(`unknown register: ${String(register)}`, {
        code: "bad_register",
        hint: `Use one of ${HUM_REGISTERS.join(", ")}.`,
      });
    }
    return {
      hum: HUM_ENVELOPE_VERSION,
      from: this.name,
      tool,
      // Args interfaces have no index signature; the wire shape does.
      args: { ...args } as Record<string, unknown>,
      register,
      base: this.base,
      ts: Date.now() / 1000,
      nonce: makeNonce(),
    };
  }

  private async post(
    path: string,
    envelope: HumEnvelope,
    accept: string,
    signal: AbortSignal | undefined,
  ): Promise<Response> {
    const fetchFn = this.resolveFetch();
    try {
      return await fetchFn(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: accept,
        },
        body: JSON.stringify(envelope),
        signal,
      });
    } catch (err: unknown) {
      if (err instanceof HumError) {
        throw err;
      }
      const detail = err instanceof Error ? err.message : String(err);
      throw new HumError(`remote call failed: ${detail}`, {
        code: "remote_unreachable",
        hint: "Check the peer is serving and the URL is right, then retry.",
        cause: err,
      });
    }
  }

  /** Read a response body as a JSON object, or throw a HumError. */
  private async readJsonObject(
    response: Response,
    what: string,
  ): Promise<Record<string, unknown>> {
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch (err: unknown) {
      throw new HumError(`${what} was not valid JSON`, {
        code: "bad_reply",
        hint: "The peer did not answer with a Hum reply envelope.",
        cause: err,
      });
    }
    if (!isRecord(parsed)) {
      throw new HumError(`${what} was not a JSON object`, {
        code: "bad_reply",
        hint: "The peer did not answer with a Hum reply envelope.",
      });
    }
    return parsed;
  }

  /**
   * Call one registered tool and return its result.
   * Throws HumError carrying the peer's code/hint on failure.
   */
  async call<T, A extends object = Record<string, unknown>>(
    tool: string,
    args: A = {} as A,
    options: HumCallOptions = {},
  ): Promise<T> {
    const response = await this.post(
      "/hum",
      this.envelope(tool, args, options),
      "application/json",
      options.signal,
    );
    const reply = await this.readJsonObject(response, "reply");
    if (!response.ok || typeof reply.error === "string") {
      throw errorFromReply(
        reply,
        `HTTP ${response.status} from peer`,
        "http_error",
      );
    }
    if (!("result" in reply)) {
      throw new HumError("reply envelope carried no result", {
        code: "bad_reply",
        hint: "A successful Hum reply always carries a result field.",
      });
    }
    return reply.result as T;
  }

  /**
   * Stream a channel tool: yields each item result as it arrives over
   * NDJSON. An error event (or a non-2xx reply) throws HumError after
   * any items already yielded. Breaking out of the loop cancels the
   * underlying response body.
   */
  async *stream<T, A extends object = Record<string, unknown>>(
    tool: string,
    args: A = {} as A,
    options: HumCallOptions = {},
  ): AsyncGenerator<T> {
    const response = await this.post(
      "/hum/stream",
      this.envelope(tool, args, options),
      "application/x-ndjson",
      options.signal,
    );
    if (!response.ok) {
      const reply = await this.readJsonObject(response, "stream reply");
      throw errorFromReply(
        reply,
        `HTTP ${response.status} from peer`,
        "http_error",
      );
    }
    if (response.body === null) {
      // Some fetch implementations buffer instead of streaming; the
      // NDJSON contract is the same, just delivered all at once.
      const text = await response.text();
      for (const line of text.split("\n")) {
        const item = this.parseStreamLine<T>(line);
        if (item.kind === "item") {
          yield item.result;
        } else if (item.kind === "end") {
          return;
        }
      }
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finished = false;
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(chunk.value, { stream: true });
        let newline = buffer.indexOf("\n");
        while (newline !== -1) {
          const line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          const item = this.parseStreamLine<T>(line);
          if (item.kind === "item") {
            yield item.result;
          } else if (item.kind === "end") {
            finished = true;
            return;
          }
          newline = buffer.indexOf("\n");
        }
      }
      // Flush a final line that arrived without a trailing newline.
      const tail = this.parseStreamLine<T>(buffer);
      if (tail.kind === "item") {
        yield tail.result;
      }
      finished = true;
    } finally {
      if (!finished) {
        try {
          await reader.cancel();
        } catch {
          // The peer may already have closed; nothing left to cancel.
        }
      }
      reader.releaseLock();
    }
  }

  private parseStreamLine<T>(
    rawLine: string,
  ): { kind: "item"; result: T } | { kind: "end" } | { kind: "skip" } {
    const line = rawLine.trim();
    if (line === "") {
      return { kind: "skip" };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (err: unknown) {
      throw new HumError("stream line was not valid JSON", {
        code: "bad_stream_event",
        hint: "Each /hum/stream line must be one JSON event object.",
        cause: err,
      });
    }
    if (!isRecord(parsed) || typeof parsed.event !== "string") {
      throw new HumError("stream line carried no event field", {
        code: "bad_stream_event",
        hint: 'Expected {"event":"item"|"end"|"error", ...}.',
      });
    }
    const event = parsed as unknown as HumStreamEvent<T>;
    switch (event.event) {
      case "item":
        return { kind: "item", result: event.result };
      case "end":
        return { kind: "end" };
      case "error":
        throw errorFromReply(
          parsed,
          "stream failed",
          "stream_error",
        );
      default:
        throw new HumError(
          `unknown stream event: ${String(parsed.event)}`,
          {
            code: "bad_stream_event",
            hint: 'Expected {"event":"item"|"end"|"error", ...}.',
          },
        );
    }
  }
}
