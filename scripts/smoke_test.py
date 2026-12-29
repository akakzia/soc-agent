import litellm

MODEL = "openrouter/openai/gpt-oss-20b"

# Test 1: does the model answer?
r = litellm.completion(
    model=MODEL,
    messages=[{"role": "user", "content": "Say hello in one sentence."}])
print("Answer:", r.choices[0].message.content)

# Test 2: does it ask for a tool? Your agent depends on this.
tool = {"type": "function", "function": {
    "name": "count_events",
    "description": "Count the security events recorded on a host",
    "parameters": {"type": "object",
                   "properties": {"host": {"type": "string"}},
                   "required": ["host"]}}}
r = litellm.completion(
    model=MODEL, tools=[tool],
    messages=[{"role": "user",
               "content": "How many events were recorded on WORKSTATION5?"}])
calls = r.choices[0].message.tool_calls
print("Tool call:", calls[0].function if calls else "none, try again")
