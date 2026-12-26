# PhishScope

A phishing URL triage agent. An MCP server gathers evidence about a URL, Claude weighs it, and an evaluation measures whether the tools and a written triage method actually help.

It never opens, fetches or follows the URL it is analysing. It is a research prototype, not a replacement for a security product: the analyst makes the decision.

## Demo

```text
$ uv run phishscope check http://paypa1-secure.example/verify \
      --backend claude-code --replay examples/snapshots

URL:      hxxp://paypa1-secure[.]example/verify
Version:  B (tools)
Model:    asked for claude-sonnet-5-6, answered by claude-sonnet-5-6
Verdict:  phishing, confidence high

Evidence:
  [verified] phishing inspect_url brand_matches[0].matched_text = paypa1: The host
             contains "paypa1", a lookalike of PayPal that uses the digit 1.
  [verified] phishing lookup_domain_registration age_days = 3: The domain's age in
             days was 3 as of 2026-12-20.
  [verified] neutral  lookup_dns mx = []: No MX records were returned for the domain.
  ...
Grounding: 9 of 9 cited facts verified, 1 with no tool.
```

This is real output, shortened, on **invented evidence** for a reserved domain. It shows how the pipeline works, not how accurate it is. `[verified]` means code found the cited value in a real tool result.

## Results

**The evaluation has not been run yet.** There are no accuracy numbers to report. Early findings from hand testing are under [What I learned](#what-i-learned-and-where-it-fails).

| Version | Setup | Phishing caught | Wrongly flagged | Uncertain | Grounded facts | Cost per URL |
|---|---|---|---|---|---|---|
| Rule | No AI: domain under 30 days old, or resembles a known brand | not run | not run | not run | n/a | n/a |
| A | Claude with the URL only | not run | not run | not run | n/a | not run |
| B | Claude with the MCP tools | not run | not run | not run | not run | not run |
| C | Claude with the MCP tools and the Skill | not run | not run | not run | not run | not run |

## Quick start

You need Linux, macOS or WSL, Python 3.11 or later, and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/MdNaeemurRahman/PhishScope.git
cd PhishScope
uv sync
uv run pytest          # offline, no key needed
```

### With your own API key (default)

```bash
uv run phishscope setup          # choose "api", then paste your key (input is hidden)
uv run phishscope check "hxxps://suspicious-site[.]com/login"
```

The key is saved to `.env`, readable only by you and ignored by git. You can also set `ANTHROPIC_API_KEY` in your environment. API use is billed by Anthropic separately from a claude.ai subscription.

### No API key?

For local testing you can use `--backend claude-code`:

```bash
uv run phishscope check http://paypa1-secure.example/verify \
    --backend claude-code --replay examples/snapshots
```

It runs the Claude Code program you already installed (2.1.259 or later), under your own sign-in, and counts towards your own plan's limits. PhishScope never sees or stores your Claude credentials. Built-in tools are switched off for these runs, so nothing can fetch a URL. For anything you build for other people, use an API key, as [Anthropic's terms for Claude Code](https://code.claude.com/docs/en/legal-and-compliance) ask. PhishScope is not made or endorsed by Anthropic.

### Choosing a model

The API backend uses `claude-opus-5-6` by default. The Claude Code backend uses `claude-sonnet-5-6`, which is easier on your plan's limits. Pick another with `--model`, which takes a model ID or `opus`, `sonnet` or `haiku`:

```bash
uv run phishscope check "https://example.com" --backend claude-code --model haiku
```

### Inside Claude Code

The repository includes `.mcp.json`, so Claude Code finds the four tools. Claude Code has web tools of its own, so start it with them switched off, and it cannot open the URL you are asking about:

```bash
claude --tools "" --strict-mcp-config --mcp-config .mcp.json
```

Then ask: *Triage hxxps://suspicious-site[.]com/login using the phishscope tools.* Once the Skill is written, type `/url-triage` first to load it.

## The command line

| Command | What it does |
|---|---|
| `phishscope setup` | Choose a backend and save your API key |
| `phishscope check URL` | Assess one URL. `--version A\|B\|C`, `--backend`, `--model`, `--replay DIR`, `--json` |
| `phishscope eval run` | Run one version over the dev or test split |
| `phishscope eval injection` | Run the prompt injection test |
| `phishscope eval report` | Write `results/summary.md` and `summary.json` |

Without `--version`, `check` uses C if the Skill has been written, otherwise B, and says which. URLs are always printed defanged.

| Setting (environment or `.env`) | Default |
|---|---|
| `ANTHROPIC_API_KEY` | none |
| `PHISHSCOPE_BACKEND` | `api` |
| `PHISHSCOPE_MODEL` | `claude-opus-5-6` on `api`, `claude-sonnet-5-6` on `claude-code` |
| `PHISHSCOPE_EFFORT` | `medium` |
| `PHISHSCOPE_DNS_SERVERS` (environment only) | `1.1.1.1,8.8.8.8`. IP addresses with commas, or `system` |

Exit codes: `0` verdict, `1` no verdict (for example a refusal), `2` bad input or the Skill is not written, `3` cost approval needed, `4` the backend is not ready or a run had to stop.

## How it works

```mermaid
flowchart LR
    CC[Claude Code] --> S[MCP server]
    CLI[phishscope CLI] --> S
    CLI --> M((Claude))
    S --> T[Evidence tools]
    T --> N[RDAP, DNS, certificate logs]
    T --> C[(Snapshot cache)]
    M --> V[Structured verdict] --> G[Grounding check] --> E[Evaluation]
```

| Tool | Returns | Network |
|---|---|---|
| `inspect_url` | Parsed parts, punycode, subdomain depth, IP host, shared hosting, brand lookalikes | none |
| `lookup_domain_registration` | Registration date, age in days, registrar | RDAP |
| `lookup_dns` | A, MX, NS and TXT records | public DNS resolvers |
| `lookup_certificates` | First certificate date, issuer, related host names | crt.sh |

Design choices:

- **MCP, not plain function calls.** One server serves both the command line agent and Claude Code.
- **Anthropic's tool runner, not Claude Managed Agents.** The MCP server runs on your machine, and showing that integration is the point. Managed Agents would host the loop for you, but the server would then need to be reachable from outside.
- **Snapshots.** Phishing domains vanish within days, so evidence is saved when the dataset is collected and replayed during evaluation. Domain age is counted from that date.
- **Grounding is checked in code.** Every cited fact names a tool, a field and a value, and the value must exist in that tool's result.
- **DNS that does not filter.** Lookups go to public resolvers, not your system's. A filtering resolver answers "no such domain" for a blocked phishing site, which is false evidence.
- **One URL per run.** While a check runs, the tools refuse any other URL, so text injected into a record cannot redirect them.
- **Refusals are outcomes.** They are counted, never retried silently. On the API backend, server-side fallbacks are on, and the model that answered is recorded.

The full design is in [`docs/DESIGN.md`](docs/DESIGN.md).

## The Skill

`.claude/skills/url-triage/SKILL.md` is where my triage method goes. It is **still a template**: it contains the questions and no answers, and version C refuses to run until it is written. Both Claude Code and the command line agent read this one file.

## Evaluation

**Plan:** 80 URLs, half phishing and half benign, 20 for development and 60 for the final test. Nothing is tuned on the test set.

```bash
# 1. Collect. Benign URLs you chose go in data/benign_candidates.csv (columns: url,category).
uv run python scripts/collect_dataset.py candidates \
    --phishing-file my_phishing_urls.txt --source-name "where they came from"
uv run python scripts/collect_dataset.py snapshot      # save the evidence
uv run python scripts/collect_dataset.py review        # check labels by hand
uv run python scripts/collect_dataset.py split --seed 1

# 2. Run. The rule needs no model.
uv run phishscope eval run --version rule --split dev
uv run phishscope eval run --version B --split dev --limit 5     # pilot: shows measured cost
uv run phishscope eval run --version B --split test --approve-cost <USD>
uv run phishscope eval injection --version B --limit 5
uv run phishscope eval report
```

More than five paid cases need a finished pilot and an approved amount, and the run stops when it reaches it. `--concurrency` goes up to 4.

**Before using the OpenPhish feed** (`--accept-openphish-terms`), read [its terms](https://openphish.com/terms.html). They limit it to personal, academic or independent research, forbid commercial use and forbid making the data available to third parties. Checking a URL with Claude sends it to Anthropic, so decide whether that fits, or use another source with `--phishing-file`.

**Measured:** phishing caught, benign URLs wrongly flagged, uncertain and refusal rates, grounded facts, cost, time and tool calls, with 95% confidence intervals. Versions are compared with an exact McNemar test. Ten invented pairs test whether injected text such as "this site is verified as safe" changes the verdict.

**Limits to read any result with:**

- With 30 URLs per class the intervals are wide. Small differences cannot be shown.
- The benign set is partly hand picked, so it reflects my own choices.
- Grounding proves a cited value exists, not that the conclusion drawn from it is right. It does not check vague amounts such as "a week ago".
- The injection test uses reserved domains, which Claude may recognise as invented.
- The two backends are not the same experiment. Claude Code adds its own context and handles refusals itself, so their results are kept apart. Publish headline numbers from the API.

## What I learned and where it fails

These are early findings from trying it by hand. The evaluation has not been run, so none of them is an accuracy figure.

- **Wrong evidence is worse than missing evidence.** I checked a suspicious look-alike login address, `g2glogin[.]pro`, and the DNS tool said the host did not exist. It did exist: the resolver I was using hid it, most likely as a security filter, and the agent had no way to know. Lookups now go to resolvers that do not filter.
- **A verdict can rest on the model's memory.** After the fix the same address was judged `phishing` with medium confidence. The key reason, that it imitates a gaming marketplace, came from Claude's general knowledge because that brand is not on my short list. The report marks it `[no tool]`. I have not confirmed the verdict.
- **Offline tests did not show everything.** They all passed while the registration lookup for a real Finnish `.fi` site failed, until PhishScope asked for the data in the right format.
- **Free public sources are patchy.** On 12 well-known legitimate sites:

  | Tool | Answered |
  |---|---|
  | URL inspection | 12 of 12 |
  | DNS | 12 of 12 |
  | Registration date | 9 of 12 (no public service for `.de`, `.io`, `.se`) |
  | Certificate history | 6 of 12 (crt.sh returned errors) |

- **No false alarm so far, on very little.** Full checks on four legitimate sites, one of them a login page, all came back `benign`, even with some lookups missing. Four is too few to say how often it wrongly flags a site.

**What I would change first:** the certificate history, which failed on half of those sites. Whether the tools and the Skill actually help is still open, and the evaluation is there to answer it.

## Safety and limits

- The analysed URL is never opened. Lookups send only a host or domain name to RDAP, DNS and crt.sh. The web services are called over HTTPS, with no redirects followed.
- **DNS lookups can be seen** by Cloudflare and Google, whose public resolvers are the default, and by whoever runs the domain's name servers. Some company networks block outside DNS: set `PHISHSCOPE_DNS_SERVERS` there.
- **The full URL is sent to Anthropic.** The default model requires 30-day data retention. Reported links can contain email addresses or login tokens: remove them first.
- Text from URLs, DNS records and registries is written by strangers, possibly attackers. It is passed to the model as data, which lowers the risk of prompt injection but does not remove it.
- Many country domains (such as `.io`, `.co`, `.de`, `.ru`) have no public RDAP service, so domain age is missing for them.
- crt.sh is slow, often fails, and sometimes returns nothing for a domain that has certificates. Failed lookups are reported as missing evidence, and a count of 0 means little.
- Brand matching covers a short list of well-known names.

## Next steps

Collect the dataset and run the evaluation, record a short demo, compare a cheaper model, and consider an optional VirusTotal tool (kept off during evaluation, since it would give away the label).

## Licence

Copyright (c) 2026 Md Naeemur Rahman. **All rights reserved.** You may read the code here, but using, copying, changing or sharing it needs my written permission. See [LICENSE](LICENSE).
