import assert from "node:assert/strict";
import test from "node:test";

import {
  StreamTokenRestorer,
  createSseRestoreStream,
  restoreCompletionJson,
  restoreJsonArguments,
} from "../lib/stream.mjs";

test("StreamTokenRestorer handles arbitrary single-character splits and unknown tokens", () => {
  const map = new Map([
    ["‹PS:THEME_001›", "星核词A"],
    ["‹PS:NAME_002›", '路径"含引号"\\斜杠\n换行'],
  ]);
  const src = "前缀‹PS:THEME_001›中间‹PS:NAME_002›未知‹PS:MISC_999›尾";
  const r = new StreamTokenRestorer(map);
  let out = "";
  for (const ch of src) {
    out += r.feed(ch);
  }
  out += r.flush();
  assert.equal(out, '前缀星核词A中间路径"含引号"\\斜杠\n换行未知‹PS:MISC_999›尾');
});

test("restoreJsonArguments keeps JSON valid when restored span contains quotes and newlines", () => {
  const map = new Map([["‹PS:NAME_001›", 'dir "A"\\sub\nline']]);
  const raw = JSON.stringify({ path: "/media/‹PS:NAME_001›/v.mp4", count: 2 });
  const res = restoreJsonArguments(raw, map);
  const parsed = JSON.parse(res.text);
  assert.equal(parsed.path, '/media/dir "A"\\sub\nline/v.mp4');
  assert.equal(parsed.count, 2);
  assert.equal(res.restoredCount, 1);
});

test("restoreCompletionJson restores content, reasoning_content, and tool_calls", () => {
  const map = new Map([["‹PS:TAG_001›", "测试标签"]]);
  const body = {
    choices: [
      {
        index: 0,
        message: {
          role: "assistant",
          content: "结果：‹PS:TAG_001›",
          reasoning_content: "思考：‹PS:TAG_001›",
          tool_calls: [
            {
              id: "call_1",
              type: "function",
              function: {
                name: "tag_item",
                arguments: '{"tag":"‹PS:TAG_001›"}',
              },
            },
          ],
        },
      },
    ],
  };
  const out = restoreCompletionJson(body, map);
  assert.equal(out.choices[0].message.content, "结果：测试标签");
  assert.equal(out.choices[0].message.reasoning_content, "思考：测试标签");
  assert.equal(JSON.parse(out.choices[0].message.tool_calls[0].function.arguments).tag, "测试标签");
});

test("createSseRestoreStream restores split UTF-8 content, reasoning, and chunked tool_calls", async () => {
  const map = new Map([["‹PS:THEME_048›", '成人"合集"']]);
  const events = [
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"reasoning_content":"‹PS:THE"},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"reasoning_content":"ME_048›"},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"/media/‹PS:THEME_"},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"048›"},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"mv","arguments":"{\\"dst\\":\\"‹PS:THEME_"}}]},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"048›\\"}"}}]},"finish_reason":null}]}\n\n',
    'data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}\n\n',
    "data: [DONE]\n\n",
  ];
  const fullBytes = new TextEncoder().encode(events.join(""));
  // Split at arbitrary 7-byte boundaries to stress UTF-8 multi-byte + SSE frame splitting.
  const inputStream = new ReadableStream({
    start(controller) {
      for (let i = 0; i < fullBytes.length; i += 7) {
        controller.enqueue(fullBytes.slice(i, i + 7));
      }
      controller.close();
    },
  });
  const outputStream = inputStream.pipeThrough(createSseRestoreStream(map));
  const restoredText = await new Response(outputStream).text();

  const dataLines = restoredText
    .split("\n")
    .filter((l) => l.startsWith("data:") && l.trim() !== "data: [DONE]")
    .map((l) => JSON.parse(l.slice(5).trim()));

  let content = "";
  let reasoning = "";
  let args = "";
  for (const ev of dataLines) {
    const d = ev.choices?.[0]?.delta || {};
    if (typeof d.content === "string") content += d.content;
    if (typeof d.reasoning_content === "string") reasoning += d.reasoning_content;
    if (Array.isArray(d.tool_calls)) {
      for (const tc of d.tool_calls) {
        if (typeof tc.function?.arguments === "string") args += tc.function.arguments;
      }
    }
  }
  assert.equal(reasoning, '成人"合集"');
  assert.equal(content, '/media/成人"合集"');
  assert.equal(JSON.parse(args).dst, '成人"合集"');
});
