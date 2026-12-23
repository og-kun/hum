"""Token-efficiency benchmark: .hum manifest vs JSON tool schemas.

A realistic 20-tool agent set (files, web, mail, calendar, data).
Every definition rides in the model's context on every turn, so this
is a recurring per-turn cost, not a one-off. Run:

    python3 benchmarks/token_efficiency.py
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import hum  # noqa: E402

MANIFEST = """
.kun fetch_url(url: string, timeout: number) -> string { fetch a web page as text }
.kun search_web(query: string, limit: integer) -> array { search the web }
.kun read_file(path: string) -> string { read a text file }
.san write_file(path: string, content: string) -> boolean { write a text file }
.kun list_directory(path: string) -> array { list directory entries }
.kun search_files(pattern: string, root: string) -> array { grep file contents }
.kun get_weather(city: string, days: integer) -> object { weather forecast }
.kun search_email(query: string, limit: integer) -> array { search mailbox }
.kun read_email(message_id: string) -> object { read one email }
.san send_email(to: string, subject: string, body: string) -> boolean { send email }
.kun list_events(start: string, end: string) -> array { calendar events in range }
.san create_event(title: string, start: string, end: string) -> object { create calendar event }
.kun query_database(sql: string, limit: integer) -> array { read-only SQL query }
.kun get_stock_price(symbol: string) -> number { latest stock price }
.kun translate_text(text: string, target: string) -> string { translate text }
.kun summarize(text: string, max_words: integer) -> string { summarize text }
.chan subscribe_feed(topic: string) -> object { subscribe to a topic feed }
.kun geocode(address: string) -> object { address to coordinates }
.kun calculate(expression: string) -> number { evaluate arithmetic }
.san schedule_task(name: string, cron: string, command: string) -> boolean { schedule a task }
"""


def main():
    tools = hum.parse_manifest(MANIFEST)
    assert len(tools) == 20, len(tools)
    report = hum.token_report(tools)
    print(f"Tool set: {report['tools']} tools\n")
    print(f"{'dialect':<16}{'chars':>8}{'est. tokens':>14}{'vs .hum':>10}")
    base = report["hum_manifest"]["est_tokens"]
    for label in ("hum_manifest", "json_schema", "openai",
                  "anthropic", "mcp", "openai_lossless",
                  "anthropic_lossless", "mcp_lossless"):
        r = report[label]
        print(f"{label:<16}{r['chars']:>8}{r['est_tokens']:>14}"
              f"{r['est_tokens'] / base:>9.2f}x")
    saved = report["openai"]["est_tokens"] - base
    print(f"\n.hum manifest saves ~{saved} est. tokens per turn vs "
          f"OpenAI schema ({report['hum_vs_openai_ratio']:.1%} of "
          f"the size).")
    print("At 100 turns/day that is "
          f"~{saved * 100:,} tokens/day not spent re-describing tools.")
    # parse speed, for the bottleneck ledger
    text = hum.render_manifest(tools)
    n = 2000
    t0 = time.perf_counter()
    for _ in range(n):
        hum.parse_manifest(text)
    print(f"\nparse_manifest(20 tools): "
          f"{(time.perf_counter() - t0) / n * 1e6:.0f} us/call")
    print("\n--- the .hum manifest itself ---")
    print(text)
    print("--- one tool as OpenAI schema ---")
    print(json.dumps(hum.to_openai_tool(tools[0]), indent=2))


if __name__ == "__main__":
    main()
