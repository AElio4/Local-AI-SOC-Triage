# Local AI SOC Triage: Qwen Reads My Wazuh Alerts

A local large language model that reads my home lab's Wazuh alerts every hour and writes a plain-English triage report. In this version the whole pipeline is local: alerts, model and reports stay on my network, and the AI has **read-only access**.

> **Scope:** this write-up documents the current build and its locked-down design. Later phases (see Next Steps) build on it, including phone notifications, which will be the first data deliberately allowed to leave the network.

## The Result

In its first run, Qwen4-35B-A3B triaged 20 Wazuh alerts at level 3+ in **46 seconds**. It grouped them into one incident, reconstructed the timeline, judged it benign, and suggested how to verify that call.

That first run saw less than it claimed. The script fetched only the newest 20 alerts, about six minutes of the 24-hour window, and nothing said so. The script now counts every alert in the window, sends the 40 most severe to the model in detail, and states its coverage at the top of each report. The latest 24-hour run covered **219 alerts** in under a minute.

<img src="screenshots/01-triage-summary.png" width="800">

It also flagged its own noise. Rules 5501/5502 (sudo session open/close pairs) and an AppArmor denial for `who` made up 14 of the 20 alerts, and it suggested how to tune them.

<img src="screenshots/02-noise-table.png" width="800">

It now runs every hour on its own and shows a notification on the Mac mini only when there is something to read.

## How It Works

```text
 Mac mini (M6, 32 GB)                              Wazuh server (192.168.0.203)
┌───────────────────────────────┐                 ┌──────────────────────────────┐
│ wazuh-triage.py  (hourly)     │  SSH tunnel     │ sshd: user qwen-tunnel       │
│   │                           │  port 22 only   │   forward-only, no shell     │
│   ├─► 127.0.0.1:19200 ────────┼────────────────►│   may reach 127.0.0.1:9200   │
│   │      (pinned root CA)     │                 │ Wazuh indexer                │
│   │                           │                 │   user qwen-triage: READ     │
│   │                           │                 │   wazuh-alerts-* only        │
│   └─► Qwen on 127.0.0.1:8080  │                 └──────────────────────────────┘
│        llama.cpp, API key     │
│   report ─► Lab SSD           │
└───────────────────────────────┘
```

## Lab Environment
- Mac mini M6, 32 GB unified memory, external SSD for models and reports
- Qwen4-35B-A3B (Apache 2.0), 3-bit GGUF, served by llama.cpp `llama-server`
- Wazuh 4.14 server on Ubuntu, with agents on a Windows Server 2019 domain controller
- Python 3 standard library only, no third-party packages

## Design Decisions: Least Privilege for an AI

Giving an AI access to security data is a risk in itself, so the design assumes the worst case: the model, the script or a log line is hostile.

| Risk | Control |
|------|---------|
| The AI's account is misused | A dedicated indexer user with a custom role: `read` on `wazuh-alerts-*` only, read-only cluster actions, no dashboard tenant |
| The network path is abused | No new firewall port. A forward-only SSH user (`restrict,port-forwarding,permitopen="127.0.0.1:9200"`) with no shell |
| Someone impersonates the indexer | The Wazuh root CA is pinned in the script; the certificate chain is verified |
| Secrets leak | The indexer password and the model's API key are kept in the macOS Keychain (with a backup in Bitwarden), not in files, scripts or shell history. The tunnel's SSH key has no passphrase so it can run unattended; that is an accepted trade-off, because the key can only open one forwarded port |
| Prompt injection via logs | Alerts contain attacker-controlled text (usernames, command lines). The model is told to treat them as data and has **no tools**, so the worst a poisoned log can do is produce a bad report |
| The model server is exposed | llama-server binds to 127.0.0.1 and requires an API key |
| Alert data leaves the network | Nothing in the pipeline calls out: the indexer, tunnel, model and reports are all on the LAN or localhost |

<img src="screenshots/03-read-only-role.png" width="450">

### Proving It

Controls only count if they are tested. With the tunnel open, the triage user can count alerts (5,406), but listing the cluster's indices is refused with a `403 security_exception`. (The `-k` flag is only for this hand test, because the certificate is issued to the indexer's name rather than 127.0.0.1. The script itself verifies the certificate against the pinned CA.)

<img src="screenshots/04-read-allowed-admin-refused.png" width="900">

And the tunnel user cannot get a shell on the Wazuh server:

<img src="screenshots/05-tunnel-user-no-shell.png" width="600">

## The Model Drafts, the Analyst Verifies

The first real report covered my own setup work: an SSH login from the Mac mini, copying the indexer's root CA certificate to `/tmp` so the Mac could fetch it (it is a public certificate, used to verify the server), and cleaning it up. Qwen got the big call right (benign, routine admin work, key-based login from a known LAN host) and quoted the exact SSH key fingerprint to check. A fingerprint is a public identifier of a key, not the key itself, so it is safe to show.

It also got details wrong:
- It called the activity "certificate rotation". It was a one-time copy of the CA certificate.
- Its timeline lists a 21:17:15 event after 21:17:25.
- It guessed the second `rm -f` was "a retry or second shell". It was me confirming the cleanup.

<img src="screenshots/06-triage-timeline.png" width="800">

None of these changed the verdict, but they show why the report is a starting point for an analyst, not a replacement. The model saves the reading time; I still check the facts.

## Curveball: The Model That "Didn't Fit"

My first plan was LM Studio. It refused to load the model, estimating it needed about 32 GB on a 32 GB machine:

<img src="screenshots/07-lmstudio-refused.png" width="450">

The numbers didn't add up. Qwen4's file includes a large n-gram lookup table that is designed to stay on the SSD and be read on demand, not loaded into GPU memory. LM Studio's estimator was counting it anyway (a known bug, LM Studio issue #2703).

**Resolution:** I switched to running llama.cpp's `llama-server` directly with lazy loading and that table pinned to the CPU/SSD (`--load-mode mmap --lazy-mode on -ot per_layer_token_embd=CPU`). The model loaded using about 18 GB, memory pressure stayed green, and it generates at about 39 tokens per second.

<img src="screenshots/08-memory-with-qwen.png" width="800">

## Automation

A LaunchAgent runs the triage at 7 minutes past every hour through a small ad-hoc-signed helper app, because macOS privacy controls block background scripts from reading the external drive. The run:
- skips itself when I have switched Qwen off to free the Mac's memory for other work,
- covers the gap since the last successful run (up to 24 hours), so skipped hours are not lost,
- sends a notification only when a new report is written.

## Skills Demonstrated
- SIEM operations and alert triage (Wazuh / OpenSearch)
- Role-based access control and least privilege design
- SSH hardening and port-forward-only accounts
- TLS certificate pinning
- Threat modeling for AI, including prompt injection
- Running and tuning local LLMs (llama.cpp, quantization, memory planning)
- Python automation and macOS launchd scheduling
- Troubleshooting by reading logs instead of trusting error messages

## Lessons Learned
- An AI with access to security data needs the same least-privilege thinking as any service account, plus a plan for hostile input.
- Test that what should be refused is refused. A permission list is a claim; a `403` is proof.
- LLM output is a draft. It was right on the verdict and wrong on several details.
- When a tool says something won't fit, check its math. The fix came from understanding the model's file layout, not from buying more RAM.

## Next Steps
- Tune the noisy rules (5501/5502, AppArmor `who`) and measure the drop in alert volume
- Add Pi-hole and honeypot alerts to the triage
- Compare report quality against a second model
- Phone alerts for future cameras and motion sensors. This crosses the "stays local" line on purpose, so the plan is to send only a short summary (what, when, severity) through a push service, never raw logs, and to treat it as a new trust boundary with its own threat model
- Send a daily summary instead of hourly notifications

## Repository
- `scripts/wazuh-triage.py`: fetches recent alerts over the tunnel and asks Qwen for the report
- `scripts/start-qwen.sh`: starts llama-server with the settings above
- `scripts/install-hourly-triage.sh`: installs the hourly schedule

---

<sub>AI use: Claude (Anthropic's AI assistant) drafted the scripts, the setup guide and this write-up with me. I chose the least-privilege approach, ran every step on my own lab, tested the controls and checked each result.</sub>
