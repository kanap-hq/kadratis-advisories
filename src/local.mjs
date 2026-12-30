// A language model on the machine of the person who runs a script, behind a server that speaks the form of OpenAI,
// as most of them do. It is asked the same question as Claude, word for word, and its answer passes the same checks.

/**
 * One function, from a request of `reading.mjs` to a response in the same form as Claude's. One question at a time:
 * such a server has one place, and the time spent in the queue would count as time without an answer.
 */
export function askLocal(server) {
  let last = Promise.resolve();
  return (request) => {
    const answer = last.then(() => send(server, request));
    last = answer.catch(() => {});
    return answer;
  };
}

async function send(server, { model, max_tokens, system, messages, output_config: { effort, format } }) {
  const response = await fetch(new URL('/v1/chat/completions', server), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, max_tokens, reasoning_effort: effort, messages: [{ role: 'system', content: system }, ...messages], response_format: { type: 'json_schema', json_schema: { name: 'answer', strict: true, schema: format.schema } } }),
    signal: AbortSignal.timeout(290_000),
  });
  if (!response.ok) throw new Error(`The local model answered ${response.status}`);
  const { choices: [{ message, finish_reason: end }], usage } = await response.json();
  return {
    stop_reason: end === 'stop' ? 'end_turn' : end,
    content: [{ type: 'text', text: message.content ?? '' }],
    usage: { input_tokens: usage?.prompt_tokens ?? 0, output_tokens: usage?.completion_tokens ?? 0 },
  };
}
