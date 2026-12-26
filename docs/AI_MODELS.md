# AI models

AI is optional. This page says what a model is asked, what it cannot do, and what leaves your network.

It works without one: finding, grouping, ranking, investigating, linking machines and planning the response are done by code and cost no tokens. A model is asked only to explain what code has put together, to judge an incident that the rules leave open, and to translate the rest of a question.

**On your own network** (`triage.mode: local`). Run any server that offers the OpenAI-style chat API with JSON schema output (llama.cpp, vLLM or Ollama), then set `triage.mode: local`, `local_url` and `local_model`. `nabasiem check` tries it and says how fast it is.

The model gets one case file of about 3,000 tokens that code has put together, with aliases instead of real names. It writes down what happened, two or three possible explanations, which steps it would take, and what to find out next. It cannot start anything:

- Every claim must point to stored evidence. Code removes the others and says how many.
- It chooses steps three times, with the list in a different order. Only what it says at least twice counts.
- If the model is down, over budget or gives a bad answer, fixed rules take over.

**What to expect from a small model.** We tried Qwen3-4B (2.5 GB) on a laptop without a graphics card that was busy with other work. An explanation took between three and nine minutes. The model read 800 to 2,000 new tokens, reused 2,400 to 3,000 and wrote 400 to 600. On three staged break-ins, one of them with data theft hidden in noise, and one harmless maintenance job, the most likely cause it named was right or close, though short on detail. Its choice of steps was not useful: it chose every step on offer, even for the maintenance. A note to the AI that we planted in the logs misled one of its three answers. So treat it as a summary, and judge the steps by the plan. To try your own model on the same cases:

```bash
NABASIEM_TEST_MODEL=http://127.0.0.1:8081/v1/chat/completions cargo test a_real_model -- --nocapture
```

**Claude over the internet** (`triage.mode: claude`). Set `claude_model`, such as `claude-opus-5-6`, and `claude_key_file`. Know what this means before you switch it on:

- **What leaves your network:** the case file. Names of machines, accounts and addresses that the server knows are replaced, and passwords and keys that it recognises are removed. A name that it does not know, for example inside a command line, can remain. `local` sends nothing out.
- Anthropic keeps requests to Claude Opus 5.6 for 30 days. An account with zero data retention needs `claude-opus-5-5`.
- If Claude declines a question about an attack, the service may ask another Claude model instead (`fallbacks`). Both are paid for.
- `daily_token_budget` limits the use per tenant. When it is spent, fixed rules take over.
