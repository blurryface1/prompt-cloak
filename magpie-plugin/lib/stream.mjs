// Non-streaming JSON and SSE TransformStream token restorer for OpenAI Chat Completions.

const TOKEN_PREFIX = "‹PS:";
const TOKEN_SUFFIX = "›";
const MAX_TOKEN_LEN = 32;
const TOKEN_RE = /‹PS:(?:THEME|STYLE|ROLE|SCENE|TAG|NAME|MISC)_\d{3,}›/g;
const TOKEN_FULL_RE = /^‹PS:(?:THEME|STYLE|ROLE|SCENE|TAG|NAME|MISC)_\d{3,}›$/;
const BODY_CHAR_RE = /^[A-Z0-9_]*$/;

function isValidTokenPrefix(segment) {
  if (segment.length > MAX_TOKEN_LEN) return false;
  if (segment.length <= TOKEN_PREFIX.length) {
    return TOKEN_PREFIX.startsWith(segment);
  }
  if (!segment.startsWith(TOKEN_PREFIX)) return false;
  return BODY_CHAR_RE.test(segment.slice(TOKEN_PREFIX.length));
}

export function restoreTextWithMap(text, tokenMap) {
  if (typeof text !== "string" || !text.includes(TOKEN_PREFIX)) {
    return { text, restoredCount: 0, unknownTokens: [] };
  }
  let restoredCount = 0;
  const unknownTokens = [];
  const restored = text.replace(TOKEN_RE, (tok) => {
    if (tokenMap.has(tok)) {
      restoredCount += 1;
      return tokenMap.get(tok);
    }
    unknownTokens.push(tok);
    return tok;
  });
  return { text: restored, restoredCount, unknownTokens };
}

function restoreJsonValue(val, tokenMap, stats) {
  if (typeof val === "string") {
    const res = restoreTextWithMap(val, tokenMap);
    stats.restored += res.restoredCount;
    stats.unknown.push(...res.unknownTokens);
    return res.text;
  }
  if (Array.isArray(val)) {
    return val.map((item) => restoreJsonValue(item, tokenMap, stats));
  }
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = restoreJsonValue(v, tokenMap, stats);
    }
    return out;
  }
  return val;
}

export function restoreJsonArguments(rawArgs, tokenMap) {
  if (typeof rawArgs !== "string" || !rawArgs.includes(TOKEN_PREFIX)) {
    return { text: rawArgs, restoredCount: 0, unknownTokens: [] };
  }
  try {
    const parsed = JSON.parse(rawArgs);
    const stats = { restored: 0, unknown: [] };
    const restoredObj = restoreJsonValue(parsed, tokenMap, stats);
    return {
      text: JSON.stringify(restoredObj),
      restoredCount: stats.restored,
      unknownTokens: stats.unknown,
    };
  } catch {
    return restoreTextWithMap(rawArgs, tokenMap);
  }
}

export function restoreCompletionJson(payload, tokenMap) {
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.choices)) {
    return payload;
  }
  for (const choice of payload.choices) {
    const msg = choice?.message;
    if (!msg || typeof msg !== "object") continue;
    for (const field of ["content", "reasoning_content"]) {
      if (typeof msg[field] === "string") {
        msg[field] = restoreTextWithMap(msg[field], tokenMap).text;
      }
    }
    if (Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        if (typeof tc?.function?.arguments === "string") {
          tc.function.arguments = restoreJsonArguments(tc.function.arguments, tokenMap).text;
        }
      }
    }
  }
  return payload;
}

export class StreamTokenRestorer {
  constructor(tokenMap) {
    this.tokenMap = tokenMap;
    this.buf = "";
  }

  feed(text) {
    if (!text) return "";
    const data = this.buf + text;
    this.buf = "";
    const out = [];
    let pos = 0;
    while (pos < data.length) {
      const start = data.indexOf("‹", pos);
      if (start < 0) {
        out.push(data.slice(pos));
        break;
      }
      if (start > pos) out.push(data.slice(pos, start));
      const tail = data.slice(start);
      const endRel = tail.indexOf(TOKEN_SUFFIX);
      if (endRel >= 0) {
        const candidate = tail.slice(0, endRel + 1);
        if (TOKEN_FULL_RE.test(candidate)) {
          out.push(this.tokenMap.has(candidate) ? this.tokenMap.get(candidate) : candidate);
          pos = start + endRel + 1;
          continue;
        }
        out.push("‹");
        pos = start + 1;
        continue;
      }
      if (isValidTokenPrefix(tail)) {
        this.buf = tail;
        break;
      }
      out.push("‹");
      pos = start + 1;
    }
    return out.join("");
  }

  flush() {
    const rem = this.buf;
    this.buf = "";
    return rem;
  }
}

export function createSseRestoreStream(tokenMap) {
  const decoder = new TextDecoder("utf-8");
  const encoder = new TextEncoder();
  let lineBuf = "";
  const contentRestorers = new Map();
  const reasoningRestorers = new Map();
  const toolBuffers = new Map();
  const toolEmittedMeta = new Set();
  let lastEnvelope = {};

  function getRestorer(map, idx) {
    let r = map.get(idx);
    if (!r) {
      r = new StreamTokenRestorer(tokenMap);
      map.set(idx, r);
    }
    return r;
  }

  function formatSynthetic(choiceIdx, delta) {
    const env = { object: "chat.completion.chunk", ...lastEnvelope };
    env.choices = [{ index: choiceIdx, delta, finish_reason: null }];
    return `data: ${JSON.stringify(env)}\n\n`;
  }

  function flushChoice(choiceIdx) {
    const events = [];
    for (const [field, map] of [
      ["content", contentRestorers],
      ["reasoning_content", reasoningRestorers],
    ]) {
      const r = map.get(choiceIdx);
      if (r) {
        const rem = r.flush();
        if (rem) events.push(formatSynthetic(choiceIdx, { [field]: rem }));
      }
    }
    const keys = [...toolBuffers.keys()]
      .filter((k) => k.startsWith(`${choiceIdx}:`))
      .sort((a, b) => Number(a.split(":")[1]) - Number(b.split(":")[1]));
    for (const key of keys) {
      const rawArgs = (toolBuffers.get(key) || []).join("");
      toolBuffers.delete(key);
      if (!rawArgs) continue;
      const tcIdx = Number(key.split(":")[1]);
      const restored = restoreJsonArguments(rawArgs, tokenMap).text;
      events.push(
        formatSynthetic(choiceIdx, {
          tool_calls: [{ index: tcIdx, function: { arguments: restored } }],
        })
      );
    }
    return events;
  }

  function flushAll() {
    const indices = new Set([
      ...contentRestorers.keys(),
      ...reasoningRestorers.keys(),
      ...[...toolBuffers.keys()].map((k) => Number(k.split(":")[0])),
    ]);
    const events = [];
    for (const idx of [...indices].sort((a, b) => a - b)) {
      events.push(...flushChoice(idx));
    }
    return events.join("");
  }

  function processLine(rawLine) {
    const stripped = rawLine.replace(/\r?\n$/, "");
    if (!stripped.startsWith("data:")) return rawLine;
    const payload = stripped.slice(5).trim();
    if (payload === "[DONE]") {
      return `${flushAll()}data: [DONE]\n`;
    }
    let event;
    try {
      event = JSON.parse(payload);
    } catch {
      return rawLine;
    }
    if (!event || typeof event !== "object") return rawLine;
    for (const k of ["id", "object", "created", "model"]) {
      if (k in event) lastEnvelope[k] = event[k];
    }
    if (!Array.isArray(event.choices)) {
      return `data: ${JSON.stringify(event)}\n`;
    }
    const prefix = [];
    for (const choice of event.choices) {
      if (!choice || typeof choice !== "object") continue;
      const cIdx = Number(choice.index ?? 0);
      const delta = choice.delta;
      if (delta && typeof delta === "object") {
        if (typeof delta.content === "string") {
          delta.content = getRestorer(contentRestorers, cIdx).feed(delta.content);
        }
        if (typeof delta.reasoning_content === "string") {
          delta.reasoning_content = getRestorer(reasoningRestorers, cIdx).feed(
            delta.reasoning_content
          );
        }
        if (Array.isArray(delta.tool_calls)) {
          const forwarded = [];
          for (const tc of delta.tool_calls) {
            if (!tc || typeof tc !== "object") continue;
            const tcIdx = Number(tc.index ?? 0);
            const key = `${cIdx}:${tcIdx}`;
            const piece = tc.function?.arguments;
            if (typeof piece === "string" && piece !== "") {
              if (!toolBuffers.has(key)) toolBuffers.set(key, []);
              toolBuffers.get(key).push(piece);
            }
            if (!toolEmittedMeta.has(key)) {
              toolEmittedMeta.add(key);
              const meta = { ...tc };
              if (tc.function && typeof tc.function === "object") {
                meta.function = { ...tc.function, arguments: "" };
              }
              forwarded.push(meta);
            }
          }
          if (forwarded.length) {
            delta.tool_calls = forwarded;
          } else {
            delete delta.tool_calls;
          }
        }
      }
      if (choice.finish_reason !== null && choice.finish_reason !== undefined) {
        prefix.push(...flushChoice(cIdx));
      }
    }
    prefix.push(`data: ${JSON.stringify(event)}\n`);
    return prefix.join("");
  }

  return new TransformStream({
    transform(chunk, controller) {
      lineBuf += decoder.decode(chunk, { stream: true });
      const out = [];
      let nl = lineBuf.indexOf("\n");
      while (nl >= 0) {
        const line = lineBuf.slice(0, nl + 1);
        lineBuf = lineBuf.slice(nl + 1);
        out.push(processLine(line));
        nl = lineBuf.indexOf("\n");
      }
      if (out.length) controller.enqueue(encoder.encode(out.join("")));
    },
    flush(controller) {
      lineBuf += decoder.decode();
      const parts = [];
      if (lineBuf) {
        parts.push(processLine(lineBuf));
        lineBuf = "";
      }
      const tail = flushAll();
      if (tail) parts.push(tail);
      if (parts.length) controller.enqueue(encoder.encode(parts.join("")));
    },
  });
}
